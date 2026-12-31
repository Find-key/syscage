use anyhow::{Context, Result, bail};
use goblin::elf::Elf;
use goblin::elf::dynamic;
use goblin::elf::header;
use goblin::elf::program_header;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use super::model::{Architecture, ElfReport, PieStatus, RelroStatus, Status};
use super::property::{detect_aarch64_pac_bti, detect_x86_cet};

const MAX_ELF_FILE_SIZE: u64 = 512 * 1024 * 1024;

fn open_nonblocking(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
}

fn read_magic(file: &mut File) -> std::io::Result<bool> {
    let mut magic = [0u8; 4];
    match file.read_exact(&mut magic) {
        Ok(()) => Ok(magic == *b"\x7fELF"),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(err) => Err(err),
    }
}

pub(super) fn has_elf_magic(path: &Path) -> std::io::Result<bool> {
    let mut file = open_nonblocking(path)?;
    if !file.metadata()?.is_file() {
        return Ok(false);
    }
    read_magic(&mut file)
}

pub(super) fn analyze(path: impl AsRef<Path>) -> Result<ElfReport> {
    let path = path.as_ref().to_path_buf();
    let mut file =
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

    // Reject unrelated files before reserving space or invoking a parser.
    if !read_magic(&mut file).with_context(|| format!("failed to read {}", path.display()))? {
        bail!("{} is not an ELF file", path.display());
    }
    let mut data = Vec::with_capacity(metadata.len() as usize + 1);
    data.extend_from_slice(b"\x7fELF");
    file.take(MAX_ELF_FILE_SIZE + 1 - data.len() as u64)
        .read_to_end(&mut data)
        .with_context(|| format!("failed to read {}", path.display()))?;
    if data.len() as u64 > MAX_ELF_FILE_SIZE {
        bail!(
            "{} exceeds maximum supported size ({} bytes)",
            path.display(),
            MAX_ELF_FILE_SIZE
        );
    }

    let elf = Elf::parse(&data).with_context(|| format!("failed to parse {}", path.display()))?;
    let (shstk, ibt) = detect_x86_cet(&elf, &data);
    let (pac, bti) = detect_aarch64_pac_bti(&elf, &data);

    Ok(ElfReport {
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

fn describe_arch(machine: u16, is_64: bool, little_endian: bool) -> Architecture {
    let bits = if is_64 { 64 } else { 32 };
    let endian = if little_endian { "little" } else { "big" };
    let arch = match machine {
        header::EM_X86_64 => "x86_64",
        header::EM_386 => "i386",
        header::EM_AARCH64 => "aarch64",
        header::EM_ARM => "arm",
        header::EM_RISCV => "riscv",
        _ => header::machine_to_str(machine),
    };

    Architecture {
        machine: arch,
        bits,
        endian,
    }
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
    use super::*;
    #[test]
    fn architecture_string_uses_pwntools_style() {
        assert_eq!(
            describe_arch(header::EM_X86_64, true, true).to_string(),
            "amd64-64-little"
        );
    }
}
