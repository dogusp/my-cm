//! The worker executable has no `RUNPATH` or `RPATH`: the resolver role loads the NSS modules
//! with `dlopen("libnss_<name>.so.2")` before it confines itself, and `dlopen` searches those
//! paths first, so one pointing at a folder the user can write would load code of the user's
//! choosing into the resolver (`my_cm_sandbox::Policy::for_name_resolution`).

// Failing loudly at the line that failed is the point.
#![allow(clippy::expect_used, clippy::panic)]

/// `DT_RPATH` and `DT_RUNPATH` (`elf.h`).
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
/// `PT_DYNAMIC`.
const PT_DYNAMIC: u32 = 2;

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().expect("two bytes"))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("eight bytes"))
}

/// The tags of the dynamic section of a 64-bit little-endian ELF file (x86_64 and aarch64).
fn dynamic_tags(elf: &[u8]) -> Vec<u64> {
    assert_eq!(&elf[..4], b"\x7fELF", "an ELF file");
    assert_eq!(elf[4], 2, "64-bit");
    assert_eq!(elf[5], 1, "little-endian");
    let program_headers = usize::try_from(u64_at(elf, 0x20)).expect("an offset");
    let entry_size = usize::from(u16_at(elf, 0x36));
    let count = usize::from(u16_at(elf, 0x38));
    let mut tags = Vec::new();
    for index in 0..count {
        let header = program_headers + index * entry_size;
        if u32_at(elf, header) != PT_DYNAMIC {
            continue;
        }
        let offset = usize::try_from(u64_at(elf, header + 0x08)).expect("an offset");
        let size = usize::try_from(u64_at(elf, header + 0x20)).expect("a size");
        for entry in (offset..offset + size).step_by(16) {
            let tag = u64_at(elf, entry);
            if tag == 0 {
                break;
            }
            tags.push(tag);
        }
    }
    tags
}

#[test]
fn the_worker_has_no_runpath() {
    let elf = std::fs::read(env!("CARGO_BIN_EXE_my-cm-worker")).expect("the worker executable");
    let tags = dynamic_tags(&elf);
    assert!(!tags.is_empty(), "a dynamically linked executable");
    assert!(!tags.contains(&DT_RUNPATH), "the worker has a RUNPATH");
    assert!(!tags.contains(&DT_RPATH), "the worker has an RPATH");
}

/// The check itself sees a `RUNPATH` where there is one.
#[test]
fn the_check_finds_a_runpath() {
    // A minimal ELF image: header, one PT_DYNAMIC program header, a dynamic section with
    // DT_RUNPATH then DT_NULL.
    let mut elf = vec![0u8; 0x40 + 0x38 + 32];
    elf[..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2;
    elf[5] = 1;
    elf[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
    elf[0x36..0x38].copy_from_slice(&0x38u16.to_le_bytes());
    elf[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
    let header = 0x40;
    elf[header..header + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
    let dynamic = 0x40 + 0x38;
    elf[header + 0x08..header + 0x10].copy_from_slice(&(dynamic as u64).to_le_bytes());
    elf[header + 0x20..header + 0x28].copy_from_slice(&32u64.to_le_bytes());
    elf[dynamic..dynamic + 8].copy_from_slice(&DT_RUNPATH.to_le_bytes());
    assert_eq!(dynamic_tags(&elf), vec![DT_RUNPATH]);
}
