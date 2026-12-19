use anyhow::{bail, Context, Result};
use goblin::elf::dynamic;
use goblin::elf::header;
use goblin::elf::note;
use goblin::elf::program_header;
use goblin::elf::section_header;
use goblin::elf::Elf;
use goblin::Object;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::model::{ChecksecReport, FeatureMarkerStatus, PieStatus, RelroStatus, Status};

const MAX_ELF_FILE_SIZE: u64 = 512 * 1024 * 1024;
const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GnuPropertyLookup {
    Found(u32),
    NotDeclared,
    Malformed,
}

fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

pub(crate) fn has_elf_magic(path: &Path) -> bool {
    let Ok(mut file) = open_nonblocking(path) else {
        return false;
    };
    let Ok(metadata) = file.metadata() else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).is_ok() && magic == *b"\x7fELF"
}

pub(crate) fn analyze(path: impl AsRef<Path>) -> Result<ChecksecReport> {
    let path = path.as_ref().to_path_buf();
    let file =
        open_nonblocking(&path).with_context(|| format!("failed to open {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("failed to inspect {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if metadata.len() > MAX_ELF_FILE_SIZE {
        bail!(
            "{} is too large ({} bytes, limit {} bytes)",
            path.display(),
            metadata.len(),
            MAX_ELF_FILE_SIZE
        );
    }

    let mut data = Vec::with_capacity(metadata.len().min(MAX_ELF_FILE_SIZE) as usize);
    file.take(MAX_ELF_FILE_SIZE + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if data.len() as u64 > MAX_ELF_FILE_SIZE {
        bail!(
            "{} exceeds maximum supported size ({} bytes)",
            path.display(),
            MAX_ELF_FILE_SIZE
        );
    }

    let elf = match Object::parse(&data)
        .with_context(|| format!("failed to parse {}", path.display()))?
    {
        Object::Elf(elf) => elf,
        _ => bail!("{} is not an ELF file", path.display()),
    };
    let (shstk, ibt) = detect_x86_cet(&elf, &data);
    let (pac, bti) = detect_aarch64_pac_bti(&elf, &data);

    Ok(ChecksecReport {
        path,
        arch: describe_arch(elf.header.e_machine, elf.is_64, elf.little_endian),
        relro: detect_relro(&elf),
        shstk,
        ibt,
        pac,
        bti,
        canary: detect_canary(&elf),
        nx: detect_nx(&elf),
        pie: detect_pie(&elf),
        fortify: detect_fortify(&elf),
        rpath: detect_rpath(&elf),
        runpath: detect_runpath(&elf),
        stripped: detect_stripped(&elf),
        rwx: detect_rwx(&elf),
        pie_base: detect_base_address(&elf),
    })
}

fn describe_arch(machine: u16, is_64: bool, little_endian: bool) -> String {
    let bits = if is_64 { "64" } else { "32" };
    let endian = if little_endian { "little" } else { "big" };
    let arch = match machine {
        header::EM_X86_64 => "amd64",
        header::EM_386 => "i386",
        header::EM_AARCH64 => "aarch64",
        header::EM_ARM => "arm",
        header::EM_RISCV => "riscv",
        _ => header::machine_to_str(machine),
    };

    format!("{arch}-{bits}-{endian}")
}

fn detect_relro(elf: &Elf<'_>) -> RelroStatus {
    let has_gnu_relro = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == program_header::PT_GNU_RELRO);
    if !has_gnu_relro {
        return RelroStatus::None;
    }

    let bind_now = elf.dynamic.as_ref().is_some_and(|dynamic_section| {
        dynamic_section.info.flags & dynamic::DF_BIND_NOW != 0
            || dynamic_section.info.flags_1 & dynamic::DF_1_NOW != 0
            || dynamic_section
                .dyns
                .iter()
                .any(|entry| entry.d_tag == dynamic::DT_BIND_NOW)
    });

    if bind_now {
        RelroStatus::Full
    } else {
        RelroStatus::Partial
    }
}

fn has_no_dynamic_symbols(elf: &Elf<'_>) -> bool {
    !elf.dynsyms.iter().any(|sym| sym.st_name != 0)
}

fn has_no_static_symbols(elf: &Elf<'_>) -> bool {
    !elf.syms.iter().any(|sym| sym.st_name != 0)
}

fn has_no_symbols(elf: &Elf<'_>) -> bool {
    has_no_dynamic_symbols(elf) && has_no_static_symbols(elf)
}

fn is_statically_linked(elf: &Elf<'_>) -> bool {
    if elf.dynamic.is_none() {
        return true;
    }
    let has_interp = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == program_header::PT_INTERP);
    !has_interp && elf.libraries.is_empty() && has_no_dynamic_symbols(elf)
}

fn detect_canary(elf: &Elf<'_>) -> Status {
    if has_no_symbols(elf) {
        return Status::Unknown;
    }

    let has_canary = referenced_dyn_symbol_names(elf).any(is_canary_symbol)
        || (is_statically_linked(elf) && defined_symbol_names(elf).any(is_canary_symbol))
        || (defined_symbol_names(elf).any(|name| name == "__stack_chk_fail")
            && defined_symbol_names(elf).any(|name| name == "__stack_chk_fail_local"));

    if has_canary {
        Status::Enabled
    } else {
        Status::Disabled
    }
}

fn align_up(value: usize, alignment: usize) -> Option<usize> {
    debug_assert!(alignment == 4 || alignment == 8);
    let rem = value % alignment;
    if rem == 0 {
        Some(value)
    } else {
        value.checked_add(alignment - rem)
    }
}

fn resolve_note_alignment(
    raw_align: u64,
    is_64: bool,
    dedicated_gnu_property: bool,
) -> Option<usize> {
    match raw_align {
        0 | 1 => Some(if dedicated_gnu_property && is_64 {
            8
        } else {
            4
        }),
        4 => Some(4),
        8 => Some(8),
        _ => None,
    }
}

struct GnuPropertyScanState {
    target_property: u32,
    is_64: bool,
    little_endian: bool,
    features: Option<u32>,
    gnu_prop_malformed: bool,
    other_note_malformed: bool,
    seen_regions: HashMap<(u64, u64, u64), bool>,
    seen_notes: HashSet<(usize, usize)>,
}

impl GnuPropertyScanState {
    fn new(target_property: u32, is_64: bool, little_endian: bool) -> Self {
        Self {
            target_property,
            is_64,
            little_endian,
            features: None,
            gnu_prop_malformed: false,
            other_note_malformed: false,
            seen_regions: HashMap::new(),
            seen_notes: HashSet::new(),
        }
    }

    fn mark_region_malformed(&mut self, dedicated_gnu_property: bool) {
        if dedicated_gnu_property {
            self.gnu_prop_malformed = true;
        } else {
            self.other_note_malformed = true;
        }
    }

    fn scan_region(
        &mut self,
        data: &[u8],
        region_offset: u64,
        region_size: u64,
        raw_align: u64,
        dedicated_gnu_property: bool,
    ) {
        let key = (region_offset, region_size, raw_align);
        if let Some(&was_malformed) = self.seen_regions.get(&key) {
            if was_malformed && dedicated_gnu_property {
                self.gnu_prop_malformed = true;
            }
            return;
        }

        let (Ok(start), Ok(size)) = (usize::try_from(region_offset), usize::try_from(region_size))
        else {
            self.seen_regions.insert(key, true);
            self.mark_region_malformed(dedicated_gnu_property);
            return;
        };
        let Some(end) = start.checked_add(size) else {
            self.seen_regions.insert(key, true);
            self.mark_region_malformed(dedicated_gnu_property);
            return;
        };
        if end > data.len() {
            self.seen_regions.insert(key, true);
            self.mark_region_malformed(dedicated_gnu_property);
            return;
        }
        if size == 0 {
            self.seen_regions.insert(key, false);
            return;
        }

        let Some(note_align) =
            resolve_note_alignment(raw_align, self.is_64, dedicated_gnu_property)
        else {
            self.seen_regions.insert(key, true);
            self.mark_region_malformed(dedicated_gnu_property);
            return;
        };

        let region = &data[start..end];
        let prop_align = if self.is_64 { 8 } else { 4 };
        let mut pos = 0usize;
        let mut region_malformed = false;

        while pos < region.len() {
            let note_abs_start = start + pos;
            let Some(hdr_end) = pos.checked_add(12) else {
                region_malformed = true;
                break;
            };
            if hdr_end > region.len() {
                region_malformed = true;
                break;
            }

            let namesz = read_u32(&region[pos..pos + 4], self.little_endian) as usize;
            let descsz = read_u32(&region[pos + 4..pos + 8], self.little_endian) as usize;
            let n_type = read_u32(&region[pos + 8..hdr_end], self.little_endian);

            let Some(name_end) = hdr_end.checked_add(namesz) else {
                region_malformed = true;
                break;
            };
            if name_end > region.len() {
                region_malformed = true;
                break;
            }
            let name_bytes = &region[hdr_end..name_end];

            let Some(desc_start) = align_up(name_end, note_align) else {
                region_malformed = true;
                break;
            };
            if desc_start > region.len() {
                region_malformed = true;
                break;
            }

            let Some(desc_end) = desc_start.checked_add(descsz) else {
                region_malformed = true;
                break;
            };
            if desc_end > region.len() {
                region_malformed = true;
                break;
            }

            let next_pos = if desc_end == region.len() {
                region.len()
            } else {
                let Some(aligned) = align_up(desc_end, note_align) else {
                    region_malformed = true;
                    break;
                };
                if aligned > region.len() {
                    region_malformed = true;
                    break;
                }
                aligned
            };

            if name_bytes == b"GNU\0" && n_type == note::NT_GNU_PROPERTY_TYPE_0 {
                let note_abs_end = start + desc_end;
                if self.seen_notes.insert((note_abs_start, note_abs_end)) {
                    let desc = &region[desc_start..desc_end];
                    self.parse_gnu_properties(desc, prop_align);
                }
            }

            pos = next_pos;
        }

        self.seen_regions.insert(key, region_malformed);
        if region_malformed {
            self.mark_region_malformed(dedicated_gnu_property);
        }
    }

    fn parse_gnu_properties(&mut self, desc: &[u8], prop_align: usize) {
        let mut offset = 0usize;
        while offset < desc.len() {
            let Some(header_end) = offset.checked_add(8) else {
                self.gnu_prop_malformed = true;
                break;
            };
            if header_end > desc.len() {
                self.gnu_prop_malformed = true;
                break;
            }
            let property_type = read_u32(&desc[offset..offset + 4], self.little_endian);
            let data_size = read_u32(&desc[offset + 4..header_end], self.little_endian) as usize;
            offset = header_end;

            let Some(data_end) = offset.checked_add(data_size) else {
                self.gnu_prop_malformed = true;
                break;
            };
            if data_end > desc.len() {
                self.gnu_prop_malformed = true;
                break;
            }

            if property_type == self.target_property {
                if data_size != 4 {
                    self.gnu_prop_malformed = true;
                    break;
                }
                let value = read_u32(&desc[offset..offset + 4], self.little_endian);
                self.features = Some(match self.features {
                    Some(current) => current & value,
                    None => value,
                });
            }

            if data_end == desc.len() {
                offset = desc.len();
            } else {
                let Some(aligned) = align_up(data_end, prop_align) else {
                    self.gnu_prop_malformed = true;
                    break;
                };
                if aligned > desc.len() {
                    self.gnu_prop_malformed = true;
                    break;
                }
                offset = aligned;
            }
        }
    }

    fn finish(self) -> GnuPropertyLookup {
        if self.gnu_prop_malformed {
            GnuPropertyLookup::Malformed
        } else if let Some(bits) = self.features {
            GnuPropertyLookup::Found(bits)
        } else if self.other_note_malformed {
            GnuPropertyLookup::Malformed
        } else {
            GnuPropertyLookup::NotDeclared
        }
    }
}

fn read_gnu_property_and_feature(
    elf: &Elf<'_>,
    data: &[u8],
    target_property: u32,
) -> GnuPropertyLookup {
    let mut state = GnuPropertyScanState::new(target_property, elf.is_64, elf.little_endian);

    for ph in &elf.program_headers {
        if ph.p_type == program_header::PT_GNU_PROPERTY {
            state.scan_region(data, ph.p_offset, ph.p_filesz, ph.p_align, true);
        }
    }

    for ph in &elf.program_headers {
        if ph.p_type == program_header::PT_NOTE {
            state.scan_region(data, ph.p_offset, ph.p_filesz, ph.p_align, false);
        }
    }

    for sh in &elf.section_headers {
        if sh.sh_type == section_header::SHT_NOTE
            && elf.shdr_strtab.get_at(sh.sh_name) == Some(".note.gnu.property")
        {
            state.scan_region(data, sh.sh_offset, sh.sh_size, sh.sh_addralign, true);
        }
    }

    state.finish()
}

fn detect_x86_cet(elf: &Elf<'_>, data: &[u8]) -> (FeatureMarkerStatus, FeatureMarkerStatus) {
    if elf.header.e_machine != header::EM_X86_64 && elf.header.e_machine != header::EM_386 {
        return (
            FeatureMarkerStatus::NotApplicable,
            FeatureMarkerStatus::NotApplicable,
        );
    }

    const GNU_PROPERTY_X86_FEATURE_1_IBT: u32 = 1 << 0;
    const GNU_PROPERTY_X86_FEATURE_1_SHSTK: u32 = 1 << 1;

    match read_gnu_property_and_feature(elf, data, GNU_PROPERTY_X86_FEATURE_1_AND) {
        GnuPropertyLookup::Found(feature_bits) => {
            let ibt = if feature_bits & GNU_PROPERTY_X86_FEATURE_1_IBT != 0 {
                FeatureMarkerStatus::Marked
            } else {
                FeatureMarkerStatus::Cleared
            };
            let shstk = if feature_bits & GNU_PROPERTY_X86_FEATURE_1_SHSTK != 0 {
                FeatureMarkerStatus::Marked
            } else {
                FeatureMarkerStatus::Cleared
            };
            (shstk, ibt)
        }
        GnuPropertyLookup::NotDeclared => (
            FeatureMarkerStatus::NotDeclared,
            FeatureMarkerStatus::NotDeclared,
        ),
        GnuPropertyLookup::Malformed => {
            (FeatureMarkerStatus::Invalid, FeatureMarkerStatus::Invalid)
        }
    }
}

fn detect_aarch64_pac_bti(
    elf: &Elf<'_>,
    data: &[u8],
) -> (FeatureMarkerStatus, FeatureMarkerStatus) {
    if elf.header.e_machine != header::EM_AARCH64 {
        return (
            FeatureMarkerStatus::NotApplicable,
            FeatureMarkerStatus::NotApplicable,
        );
    }

    const GNU_PROPERTY_AARCH64_FEATURE_1_BTI: u32 = 1 << 0;
    const GNU_PROPERTY_AARCH64_FEATURE_1_PAC: u32 = 1 << 1;

    match read_gnu_property_and_feature(elf, data, GNU_PROPERTY_AARCH64_FEATURE_1_AND) {
        GnuPropertyLookup::Found(feature_bits) => {
            let bti = if feature_bits & GNU_PROPERTY_AARCH64_FEATURE_1_BTI != 0 {
                FeatureMarkerStatus::Marked
            } else {
                FeatureMarkerStatus::Cleared
            };
            let pac = if feature_bits & GNU_PROPERTY_AARCH64_FEATURE_1_PAC != 0 {
                FeatureMarkerStatus::Marked
            } else {
                FeatureMarkerStatus::Cleared
            };
            (pac, bti)
        }
        GnuPropertyLookup::NotDeclared => (
            FeatureMarkerStatus::NotDeclared,
            FeatureMarkerStatus::NotDeclared,
        ),
        GnuPropertyLookup::Malformed => {
            (FeatureMarkerStatus::Invalid, FeatureMarkerStatus::Invalid)
        }
    }
}

fn read_u32(bytes: &[u8], little_endian: bool) -> u32 {
    let raw: [u8; 4] = bytes.try_into().unwrap();
    if little_endian {
        u32::from_le_bytes(raw)
    } else {
        u32::from_be_bytes(raw)
    }
}

fn detect_nx(elf: &Elf<'_>) -> Status {
    let mut saw_gnu_stack = false;
    for ph in &elf.program_headers {
        if ph.p_type == program_header::PT_GNU_STACK {
            saw_gnu_stack = true;
            if ph.p_flags & program_header::PF_X != 0 {
                return Status::Disabled;
            }
        }
    }
    if saw_gnu_stack {
        return Status::Enabled;
    }

    let has_load = elf
        .program_headers
        .iter()
        .any(|ph| ph.p_type == program_header::PT_LOAD);
    if !has_load {
        return Status::Unknown;
    }

    match elf.header.e_machine {
        header::EM_AARCH64 | header::EM_RISCV => Status::Enabled,
        header::EM_386 | header::EM_X86_64 => Status::Disabled,
        _ => Status::Unknown,
    }
}

fn detect_pie(elf: &Elf<'_>) -> PieStatus {
    match elf.header.e_type {
        header::ET_DYN => {
            let has_interp = elf
                .program_headers
                .iter()
                .any(|ph| ph.p_type == program_header::PT_INTERP);
            let has_df_1_pie = elf
                .dynamic
                .as_ref()
                .is_some_and(|dyn_sec| dyn_sec.info.flags_1 & dynamic::DF_1_PIE != 0);
            if has_interp || has_df_1_pie {
                PieStatus::Enabled
            } else {
                PieStatus::Dso
            }
        }
        header::ET_EXEC => PieStatus::Disabled,
        _ => PieStatus::Unknown,
    }
}

fn detect_base_address(elf: &Elf<'_>) -> Option<u64> {
    if detect_pie(elf) != PieStatus::Disabled {
        return None;
    }

    elf.program_headers
        .iter()
        .filter(|ph| ph.p_type == program_header::PT_LOAD)
        .map(|ph| ph.p_vaddr)
        .min()
}

fn detect_fortify(elf: &Elf<'_>) -> Status {
    if has_no_symbols(elf) {
        return Status::Unknown;
    }

    let fortified = referenced_dyn_symbol_names(elf).any(is_fortify_symbol)
        || (is_statically_linked(elf)
            && defined_symbol_names(elf).any(is_fortify_chk_symbol)
            && defined_symbol_names(elf)
                .any(|name| matches!(name, "__fortify_fail" | "__chk_fail")));

    if fortified {
        Status::Enabled
    } else {
        Status::Disabled
    }
}

fn detect_rpath(elf: &Elf<'_>) -> Status {
    if elf.rpaths.is_empty() {
        Status::Disabled
    } else {
        Status::Enabled
    }
}

fn detect_runpath(elf: &Elf<'_>) -> Status {
    if elf.runpaths.is_empty() {
        Status::Disabled
    } else {
        Status::Enabled
    }
}

fn detect_stripped(elf: &Elf<'_>) -> Status {
    if has_no_static_symbols(elf) {
        Status::Enabled
    } else {
        Status::Disabled
    }
}

fn detect_rwx(elf: &Elf<'_>) -> Status {
    let has_rwx = elf.program_headers.iter().any(|ph| {
        ph.p_type == program_header::PT_LOAD
            && ph.p_flags & program_header::PF_W != 0
            && ph.p_flags & program_header::PF_X != 0
    });

    if has_rwx {
        Status::Enabled
    } else {
        Status::Disabled
    }
}

fn referenced_dyn_symbol_names<'a>(elf: &'a Elf<'a>) -> impl Iterator<Item = &'a str> + 'a {
    elf.dynrelas
        .iter()
        .chain(elf.dynrels.iter())
        .chain(elf.pltrelocs.iter())
        .filter_map(|reloc| elf.dynsyms.get(reloc.r_sym))
        .filter(|sym| sym.is_import())
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name))
}

fn defined_symbol_names<'a>(elf: &'a Elf<'a>) -> impl Iterator<Item = &'a str> + 'a {
    let dynsyms = elf
        .dynsyms
        .iter()
        .filter(|sym| !sym.is_import())
        .filter_map(|sym| elf.dynstrtab.get_at(sym.st_name));
    let syms = elf
        .syms
        .iter()
        .filter(|sym| sym.st_shndx != 0)
        .filter_map(|sym| elf.strtab.get_at(sym.st_name));

    dynsyms.chain(syms)
}

fn is_canary_symbol(name: &str) -> bool {
    matches!(
        name,
        "__stack_chk_fail"
            | "__stack_chk_fail_local"
            | "__stack_chk_guard"
            | "__intel_security_cookie"
    )
}

fn is_fortify_symbol(name: &str) -> bool {
    is_fortify_chk_symbol(name) || matches!(name, "__fortify_fail" | "__chk_fail")
}

fn is_fortify_chk_symbol(name: &str) -> bool {
    name.starts_with("__") && name.ends_with("_chk")
}

#[cfg(test)]
mod tests {
    use goblin::elf::header;

    use super::{
        describe_arch, GnuPropertyLookup, GnuPropertyScanState, GNU_PROPERTY_AARCH64_FEATURE_1_AND,
    };

    #[test]
    fn architecture_string_uses_pwntools_style() {
        assert_eq!(
            describe_arch(header::EM_X86_64, true, true),
            "amd64-64-little"
        );
    }

    #[test]
    fn malformed_shared_region_propagates_when_referenced_as_gnu_property() {
        // Region 0..32: valid AArch64 GNU property note (BTI | PAC = 3).
        let mut data = Vec::new();
        data.extend_from_slice(&4u32.to_le_bytes()); // n_namesz
        data.extend_from_slice(&16u32.to_le_bytes()); // n_descsz
        data.extend_from_slice(&5u32.to_le_bytes()); // NT_GNU_PROPERTY_TYPE_0
        data.extend_from_slice(b"GNU\0");
        data.extend_from_slice(&GNU_PROPERTY_AARCH64_FEATURE_1_AND.to_le_bytes());
        data.extend_from_slice(&4u32.to_le_bytes());
        data.extend_from_slice(&3u32.to_le_bytes());
        data.extend_from_slice(&0u32.to_le_bytes());
        // Region 32..36: truncated 4-byte note.
        data.extend_from_slice(&[1, 2, 3, 4]);

        let mut state = GnuPropertyScanState::new(GNU_PROPERTY_AARCH64_FEATURE_1_AND, true, true);
        state.scan_region(&data, 0, 32, 8, true);
        // First scanned as generic PT_NOTE, then referenced as dedicated .note.gnu.property.
        state.scan_region(&data, 32, 4, 8, false);
        state.scan_region(&data, 32, 4, 8, true);

        assert_eq!(state.finish(), GnuPropertyLookup::Malformed);
    }
}
