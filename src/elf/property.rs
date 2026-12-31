use super::model::FeatureMarkerStatus;
use goblin::elf::{Elf, header, note, program_header, section_header};
use std::collections::{HashMap, HashSet};

const GNU_PROPERTY_AARCH64_FEATURE_1_AND: u32 = 0xc000_0000;
const GNU_PROPERTY_X86_FEATURE_1_AND: u32 = 0xc000_0002;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GnuPropertyLookup {
    Found(u32),
    NotDeclared,
    Malformed,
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
    remaining_entries: usize,
    target_property: u32,
    is_64: bool,
    little_endian: bool,
    features: Option<u32>,
    gnu_prop_malformed: bool,
    other_note_malformed: bool,
    seen_regions: HashMap<(u64, u64, Option<usize>), bool>,
    seen_notes: HashSet<(usize, usize)>,
}

impl GnuPropertyScanState {
    fn new(target_property: u32, is_64: bool, little_endian: bool) -> Self {
        Self {
            // Partially overlapping note regions can revisit the same bytes.
            remaining_entries: 1_000_000,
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

    fn consume_entry(&mut self) -> bool {
        if self.remaining_entries == 0 {
            // Never report feature bits from an incomplete scan.
            self.gnu_prop_malformed = true;
            return false;
        }
        self.remaining_entries -= 1;
        true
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
        let alignment = resolve_note_alignment(raw_align, self.is_64, dedicated_gnu_property);
        let key = (region_offset, region_size, alignment);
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

        let Some(note_align) = alignment else {
            self.seen_regions.insert(key, true);
            self.mark_region_malformed(dedicated_gnu_property);
            return;
        };

        let region = &data[start..end];
        let prop_align = if self.is_64 { 8 } else { 4 };
        let mut pos = 0usize;
        let mut region_malformed = false;

        while pos < region.len() && self.consume_entry() {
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
        while offset < desc.len() && self.consume_entry() {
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

pub(super) fn detect_x86_cet(
    elf: &Elf<'_>,
    data: &[u8],
) -> (FeatureMarkerStatus, FeatureMarkerStatus) {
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

pub(super) fn detect_aarch64_pac_bti(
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn implicit_alignment_depends_on_note_region_kind() {
        let mut state = GnuPropertyScanState::new(GNU_PROPERTY_X86_FEATURE_1_AND, true, true);
        // The generic 4-byte interpretation fits. The dedicated 8-byte one does not.
        let header = [0; 12];
        state.scan_region(&header, 0, 12, 0, false);
        assert!(!state.other_note_malformed);
        state.scan_region(&header, 0, 12, 0, true);
        assert_eq!(state.finish(), GnuPropertyLookup::Malformed);
    }

    #[test]
    fn overlapping_notes_share_one_scan_budget() {
        let mut state = GnuPropertyScanState::new(GNU_PROPERTY_X86_FEATURE_1_AND, true, true);
        state.remaining_entries = 2;
        let data = [0; 24];
        state.scan_region(&data, 0, 24, 4, false);
        assert_eq!(state.remaining_entries, 0);
        assert!(!state.gnu_prop_malformed);
        state.scan_region(&data, 12, 12, 4, false);
        assert_eq!(state.finish(), GnuPropertyLookup::Malformed);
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
