//! ELF executables, libraries, objects and core files.

use crate::input::Input;

/// Limits on what is read from an ELF file, as in file(1).
const MAX_PHNUM: u64 = 2048;
const MAX_SHNUM: u64 = 32768;
const MAX_NOTES: usize = 256;
const MAX_NOTE_SIZE: usize = 1 << 16;
const MAX_DYN: usize = 1 << 16;

const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_NOTE: u32 = 4;
const SHT_SYMTAB: u32 = 2;
const SHT_NOTE: u32 = 7;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

/// An identified ELF file.
pub struct Elf {
    pub description: String,
    pub mime: &'static str,
}

struct Reader<'a> {
    input: &'a Input,
    big: bool,
    wide: bool,
}

impl Reader<'_> {
    fn bytes(&self, off: u64, n: usize) -> Option<std::borrow::Cow<'_, [u8]>> {
        self.input.exact(off, n)
    }

    fn u16(&self, off: u64) -> Option<u16> {
        let b = self.bytes(off, 2)?;
        let a = [b[0], b[1]];
        Some(if self.big {
            u16::from_be_bytes(a)
        } else {
            u16::from_le_bytes(a)
        })
    }

    fn u32(&self, off: u64) -> Option<u32> {
        let b = self.bytes(off, 4)?;
        let a = [b[0], b[1], b[2], b[3]];
        Some(if self.big {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        })
    }

    fn u64(&self, off: u64) -> Option<u64> {
        let b = self.bytes(off, 8)?;
        let a: [u8; 8] = b[..8].try_into().ok()?;
        Some(if self.big {
            u64::from_be_bytes(a)
        } else {
            u64::from_le_bytes(a)
        })
    }

    /// An address-sized field.
    fn addr(&self, off: u64) -> Option<u64> {
        if self.wide {
            self.u64(off)
        } else {
            self.u32(off).map(u64::from)
        }
    }
}

struct Phdr {
    kind: u32,
    offset: u64,
    filesz: u64,
}

struct Shdr {
    name: u32,
    kind: u32,
    offset: u64,
    size: u64,
}

/// Describe `input` if it is an ELF file.
pub fn detect(input: &Input) -> Option<Elf> {
    let ident = input.exact(0, 16)?;
    if &ident[..4] != b"\x7fELF" {
        return None;
    }
    let (class, data, version, osabi) = (ident[4], ident[5], ident[6], ident[7]);
    let mut d = String::from("ELF");
    let wide = match class {
        1 => {
            d.push_str(" 32-bit");
            false
        }
        2 => {
            d.push_str(" 64-bit");
            true
        }
        _ => {
            d.push_str(&format!(" invalid class {class}"));
            return Some(Elf {
                description: d,
                mime: "application/octet-stream",
            });
        }
    };
    let big = match data {
        1 => {
            d.push_str(" LSB");
            false
        }
        2 => {
            d.push_str(" MSB");
            true
        }
        _ => {
            d.push_str(&format!(" invalid byte order {data}"));
            return Some(Elf {
                description: d,
                mime: "application/octet-stream",
            });
        }
    };
    let r = Reader { input, big, wide };
    let Some(e_type) = r.u16(16) else {
        return Some(Elf {
            description: d,
            mime: "application/octet-stream",
        });
    };
    let machine = r.u16(18).unwrap_or(0);
    let (phoff, shoff, flags_at) = if wide { (32, 40, 48) } else { (28, 32, 36) };
    let flags = r.u32(flags_at).unwrap_or(0);
    let phoff = r.addr(phoff).unwrap_or(0);
    let shoff = r.addr(shoff).unwrap_or(0);
    let base = if wide { 52 } else { 40 };
    let phentsize = r.u16(base + 2).unwrap_or(0) as u64;
    let phnum = r.u16(base + 4).unwrap_or(0) as u64;
    let shentsize = r.u16(base + 6).unwrap_or(0) as u64;
    let shnum = r.u16(base + 8).unwrap_or(0) as u64;
    let shstrndx = r.u16(base + 10).unwrap_or(0) as u64;

    let phdrs = if phnum > 0 && phnum <= MAX_PHNUM && phentsize >= if wide { 56 } else { 32 } {
        read_phdrs(&r, phoff, phentsize, phnum)
    } else {
        Vec::new()
    };
    let sh_end = shoff.saturating_add(shnum * shentsize);
    let missing = shnum > 0 && input.size().is_some_and(|size| sh_end > size);
    let shdrs =
        if !missing && shnum > 0 && shnum <= MAX_SHNUM && shentsize >= if wide { 64 } else { 40 } {
            read_shdrs(&r, shoff, shentsize, shnum)
        } else {
            Vec::new()
        };

    let mut pie = false;
    let mut dynamic = false;
    let mut interp = None;
    for p in &phdrs {
        match p.kind {
            PT_INTERP => {
                if let Some(b) = r.input.read_at(p.offset, p.filesz.min(4096) as usize) {
                    interp = Some(String::from_utf8_lossy(crate::util::cstr(&b)).into_owned());
                }
            }
            PT_DYNAMIC => {
                dynamic = true;
                pie |= has_pie_flag(&r, p.offset, p.filesz);
            }
            _ => {}
        }
    }

    let (kind, mime) = match e_type {
        0 => ("no file type".to_string(), "application/octet-stream"),
        1 => ("relocatable".to_string(), "application/x-object"),
        2 => ("executable".to_string(), "application/x-executable"),
        3 if pie => ("pie executable".to_string(), "application/x-pie-executable"),
        3 => ("shared object".to_string(), "application/x-sharedlib"),
        4 => ("core file".to_string(), "application/x-coredump"),
        0xff00..=0xffff => (
            format!("processor-specific ({e_type:#x})"),
            "application/octet-stream",
        ),
        _ => (
            format!("unknown type {e_type:#x}"),
            "application/octet-stream",
        ),
    };
    d.push(' ');
    d.push_str(&kind);
    d.push_str(", ");
    d.push_str(&machine_name(machine));
    let (extra, joined) = machine_flags(machine, flags, wide);
    if !extra.is_empty() {
        d.push_str(", ");
        d.push_str(&extra);
    }
    d.push_str(if joined { " " } else { ", " });
    d.push_str(&format!("version {version} ({})", osabi_name(osabi)));

    if !phdrs.is_empty() && e_type != 4 {
        if dynamic {
            if pie && interp.is_none() {
                d.push_str(", static-pie linked");
            } else {
                d.push_str(", dynamically linked");
            }
        } else {
            d.push_str(", statically linked");
        }
        if let Some(i) = &interp {
            d.push_str(", interpreter ");
            d.push_str(i);
        }
    }

    // Notes: from the program headers, then from the sections (a note can be
    // in a section no segment covers); each is printed once.
    let mut notes = Notes::default();
    for p in phdrs.iter().filter(|p| p.kind == PT_NOTE) {
        read_notes(&r, p.offset, p.filesz, &mut notes);
    }
    for s in shdrs.iter().filter(|s| s.kind == SHT_NOTE) {
        read_notes(&r, s.offset, s.size, &mut notes);
    }
    let mut seen = Vec::new();
    notes.out.retain(|n| {
        let new = !seen.contains(n);
        seen.push(n.clone());
        new
    });
    for n in &notes.out {
        d.push_str(", ");
        d.push_str(n);
    }

    if !shdrs.is_empty() && e_type != 4 {
        let names = shdrs
            .get(shstrndx as usize)
            .and_then(|s| r.input.read_at(s.offset, s.size.min(1 << 20) as usize));
        let has_symtab = shdrs.iter().any(|s| s.kind == SHT_SYMTAB);
        let debug = names.as_ref().is_some_and(|n| {
            shdrs
                .iter()
                .any(|s| n.get(s.name as usize..).map(crate::util::cstr) == Some(b".debug_info"))
        });
        if debug {
            d.push_str(", with debug_info");
        }
        d.push_str(if has_symtab {
            ", not stripped"
        } else {
            ", stripped"
        });
    } else if missing && e_type != 4 {
        let at = shoff.saturating_add(shstrndx * shentsize);
        d.push_str(&format!(", missing section headers at {at}"));
    } else if shnum > MAX_SHNUM {
        d.push_str(&format!(", too many section headers ({shnum})"));
    }

    Some(Elf {
        description: d,
        mime,
    })
}

fn read_phdrs(r: &Reader, off: u64, size: u64, n: u64) -> Vec<Phdr> {
    let mut v = Vec::new();
    for i in 0..n {
        let Some(at) = off.checked_add(i * size) else {
            break;
        };
        let p = if r.wide {
            (|| {
                Some(Phdr {
                    kind: r.u32(at)?,
                    offset: r.u64(at + 8)?,
                    filesz: r.u64(at + 32)?,
                })
            })()
        } else {
            (|| {
                Some(Phdr {
                    kind: r.u32(at)?,
                    offset: r.u32(at + 4)? as u64,
                    filesz: r.u32(at + 16)? as u64,
                })
            })()
        };
        match p {
            Some(p) => v.push(p),
            None => break,
        }
    }
    v
}

fn read_shdrs(r: &Reader, off: u64, size: u64, n: u64) -> Vec<Shdr> {
    let mut v = Vec::new();
    for i in 0..n {
        let Some(at) = off.checked_add(i * size) else {
            break;
        };
        let s = if r.wide {
            (|| {
                Some(Shdr {
                    name: r.u32(at)?,
                    kind: r.u32(at + 4)?,
                    offset: r.u64(at + 24)?,
                    size: r.u64(at + 32)?,
                })
            })()
        } else {
            (|| {
                Some(Shdr {
                    name: r.u32(at)?,
                    kind: r.u32(at + 4)?,
                    offset: r.u32(at + 16)? as u64,
                    size: r.u32(at + 20)? as u64,
                })
            })()
        };
        match s {
            Some(s) => v.push(s),
            None => break,
        }
    }
    v
}

fn has_pie_flag(r: &Reader, off: u64, size: u64) -> bool {
    let ent = if r.wide { 16 } else { 8 };
    let n = (size / ent).min(MAX_DYN as u64);
    for i in 0..n {
        let at = off + i * ent;
        let (Some(tag), Some(val)) = (r.addr(at), r.addr(at + ent / 2)) else {
            return false;
        };
        if tag == 0 {
            break;
        }
        if tag == DT_FLAGS_1 {
            return val & DF_1_PIE != 0;
        }
    }
    false
}

#[derive(Default)]
struct Notes {
    out: Vec<String>,
    seen: usize,
    build_id: bool,
    abi: bool,
}

fn read_notes(r: &Reader, off: u64, size: u64, notes: &mut Notes) {
    let size = size.min(MAX_NOTE_SIZE as u64) as usize;
    let Some(b) = r.input.exact(off, size) else {
        return;
    };
    let u32_at = |i: usize| -> Option<u32> {
        let s: [u8; 4] = b.get(i..i + 4)?.try_into().ok()?;
        Some(if r.big {
            u32::from_be_bytes(s)
        } else {
            u32::from_le_bytes(s)
        })
    };
    let align = |n: usize| (n + 3) & !3;
    let mut i = 0;
    while i + 12 <= b.len() && notes.seen < MAX_NOTES {
        notes.seen += 1;
        let (Some(namesz), Some(descsz), Some(kind)) = (u32_at(i), u32_at(i + 4), u32_at(i + 8))
        else {
            return;
        };
        let (namesz, descsz) = (namesz as usize, descsz as usize);
        let name_at = i + 12;
        let Some(desc_at) = name_at.checked_add(align(namesz)) else {
            return;
        };
        let Some(next) = desc_at.checked_add(align(descsz)) else {
            return;
        };
        let (Some(name), Some(desc)) = (
            b.get(name_at..name_at + namesz),
            b.get(desc_at..desc_at.saturating_add(descsz)),
        ) else {
            return;
        };
        let name = crate::util::cstr(name);
        match (name, kind) {
            (b"GNU", 3) if !notes.build_id => {
                notes.build_id = true;
                let algo = match descsz {
                    8 => "xxHash",
                    16 => "md5/uuid",
                    20 => "sha1",
                    _ => "unknown",
                };
                let hex: String = desc.iter().map(|x| format!("{x:02x}")).collect();
                notes.out.push(format!("BuildID[{algo}]={hex}"));
            }
            (b"GNU", 1) if !notes.abi && descsz >= 16 => {
                notes.abi = true;
                let w = |k: usize| u32_at(desc_at + 4 * k).unwrap_or(0);
                let os = match w(0) {
                    0 => "GNU/Linux",
                    1 => "GNU/Hurd",
                    2 => "Solaris",
                    3 => "kFreeBSD",
                    4 => "kNetBSD",
                    _ => "<unknown>",
                };
                notes
                    .out
                    .push(format!("for {os} {}.{}.{}", w(1), w(2), w(3)));
            }
            _ => {}
        }
        if next <= i {
            return;
        }
        i = next;
    }
}

fn osabi_name(n: u8) -> String {
    match n {
        0 => "SYSV",
        1 => "HP-UX",
        2 => "NetBSD",
        3 => "GNU/Linux",
        4 => "GNU/Hurd",
        5 => "86Open",
        6 => "Solaris",
        7 => "Monterey",
        8 => "IRIX",
        9 => "FreeBSD",
        10 => "Tru64",
        11 => "Novell Modesto",
        12 => "OpenBSD",
        13 => "OpenVMS",
        14 => "HP NonStop Kernel",
        15 => "AROS",
        16 => "FenixOS",
        17 => "Nuxi CloudABI",
        97 => "ARM",
        255 => "embedded",
        _ => return format!("unknown ({n})"),
    }
    .to_string()
}

fn machine_name(m: u16) -> String {
    match m {
        0 => "no machine",
        1 => "AT&T WE32100",
        2 => "SPARC",
        3 => "Intel i386",
        4 => "Motorola m68k",
        5 => "Motorola m88k",
        6 => "Intel 80486",
        7 => "Intel 80860",
        8 => "MIPS",
        9 => "Amdahl",
        10 => "MIPS (deprecated)",
        15 => "PA-RISC",
        18 => "SPARC32PLUS",
        20 => "PowerPC or cisco 4500",
        21 => "64-bit PowerPC or cisco 7500",
        22 => "IBM S/390",
        40 => "ARM",
        41 => "Alpha",
        42 => "Renesas SH",
        43 => "SPARC V9",
        50 => "IA-64",
        62 => "x86-64",
        83 => "Atmel AVR 8-bit microcontroller",
        92 => "OpenRISC",
        93 => "Synopsys ARCompact ARC700 cores",
        94 => "Tensilica Xtensa",
        105 => "TI msp430",
        106 => "Analog Devices Blackfin",
        113 => "Altera Nios II",
        164 => "QUALCOMM DSP6",
        183 => "ARM aarch64",
        189 => "Xilinx MicroBlaze",
        190 => "NVIDIA CUDA architecture",
        191 => "Tilera TILE-Gx",
        195 => "Synopsys ARCv2/HS3x/HS4x cores",
        224 => "AMD GPU",
        243 => "UCB RISC-V",
        247 => "eBPF",
        252 => "C-SKY",
        258 => "LoongArch",
        0x9026 => "Alpha (unofficial)",
        _ => return format!("*unknown arch {m:#x}*"),
    }
    .to_string()
}

/// Machine-specific details from e_flags, and whether " version" follows
/// them without a comma.
fn machine_flags(m: u16, flags: u32, wide: bool) -> (String, bool) {
    match m {
        40 => {
            let eabi = flags >> 24;
            if eabi == 0 {
                (String::new(), false)
            } else {
                (format!("EABI{eabi}"), true)
            }
        }
        8 | 10 => {
            let arch = match flags >> 28 {
                0 => "MIPS-I",
                1 => "MIPS-II",
                2 => "MIPS-III",
                3 => "MIPS-IV",
                4 => "MIPS-V",
                5 => "MIPS32",
                6 => "MIPS64",
                7 => "MIPS32 rel2",
                8 => "MIPS64 rel2",
                9 => "MIPS32 rel6",
                10 => "MIPS64 rel6",
                _ => "unknown MIPS arch",
            };
            let mut s = String::new();
            if flags & 0x20 != 0 && !wide {
                s.push_str("N32 ");
            }
            s.push_str(arch);
            (s, true)
        }
        21 => (
            match flags & 3 {
                0 => "Unspecified or Power ELF V1 ABI",
                1 => "Power ELF V1 ABI",
                2 => "OpenPOWER ELF V2 ABI",
                _ => "invalid ABI",
            }
            .to_string(),
            false,
        ),
        43 => (
            match flags & 3 {
                0 => "total store ordering",
                1 => "partial store ordering",
                2 => "relaxed memory ordering",
                _ => "unknown memory ordering",
            }
            .to_string(),
            false,
        ),
        243 => {
            let mut parts = Vec::new();
            if flags & 1 != 0 {
                parts.push("RVC");
            }
            if flags & 8 != 0 {
                parts.push("RVE");
            }
            parts.push(match (flags >> 1) & 3 {
                0 => "soft-float ABI",
                1 => "single-float ABI",
                2 => "double-float ABI",
                _ => "quad-float ABI",
            });
            if flags & 0x10 != 0 {
                parts.push("TSO");
            }
            (parts.join(", "), false)
        }
        _ => (String::new(), false),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal 64-bit little-endian ELF: header, optional interpreter,
    /// dynamic section with DF_1_PIE, notes and a section table.
    pub fn build(e_type: u16, interp: bool, pie: bool, symtab: bool) -> Vec<u8> {
        let mut phdrs: Vec<(u32, Vec<u8>)> = Vec::new();
        if interp {
            phdrs.push((PT_INTERP, b"/lib64/ld-linux-x86-64.so.2\0".to_vec()));
        }
        if pie || interp {
            let mut dynv = Vec::new();
            if pie {
                dynv.extend_from_slice(&DT_FLAGS_1.to_le_bytes());
                dynv.extend_from_slice(&DF_1_PIE.to_le_bytes());
            }
            dynv.extend_from_slice(&[0u8; 16]);
            phdrs.push((PT_DYNAMIC, dynv));
        }
        let mut note = Vec::new();
        let mut push_note = |name: &[u8], kind: u32, desc: &[u8]| {
            note.extend_from_slice(&(name.len() as u32).to_le_bytes());
            note.extend_from_slice(&(desc.len() as u32).to_le_bytes());
            note.extend_from_slice(&kind.to_le_bytes());
            note.extend_from_slice(name);
            while note.len() % 4 != 0 {
                note.push(0);
            }
            note.extend_from_slice(desc);
            while note.len() % 4 != 0 {
                note.push(0);
            }
        };
        push_note(b"GNU\0", 3, &[0xab; 20]);
        let mut abi = Vec::new();
        for w in [0u32, 3, 2, 0] {
            abi.extend_from_slice(&w.to_le_bytes());
        }
        push_note(b"GNU\0", 1, &abi);
        push_note(b"Go\0\0", 4, b"abc/def");
        if e_type != 1 {
            phdrs.push((PT_NOTE, note.clone()));
        }

        let phoff = 64u64;
        let mut data_off = phoff + 56 * phdrs.len() as u64;
        let mut out = vec![0u8; data_off as usize];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        out[16..18].copy_from_slice(&e_type.to_le_bytes());
        out[18..20].copy_from_slice(&62u16.to_le_bytes());
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        if !phdrs.is_empty() {
            out[32..40].copy_from_slice(&phoff.to_le_bytes());
        }
        out[52..54].copy_from_slice(&64u16.to_le_bytes());
        out[54..56].copy_from_slice(&56u16.to_le_bytes());
        out[56..58].copy_from_slice(&(phdrs.len() as u16).to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        for (i, (kind, body)) in phdrs.iter().enumerate() {
            let at = (phoff + 56 * i as u64) as usize;
            out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
            out[at + 8..at + 16].copy_from_slice(&data_off.to_le_bytes());
            out[at + 32..at + 40].copy_from_slice(&(body.len() as u64).to_le_bytes());
            data_off += body.len() as u64;
        }
        for (_, body) in &phdrs {
            out.extend_from_slice(body);
        }
        // Sections: null, .shstrtab, .note (for objects), .symtab, .debug_info.
        let names = b"\0.shstrtab\0.debug_info\0.note\0.symtab\0";
        let names_off = out.len() as u64;
        out.extend_from_slice(names);
        let note_off = out.len() as u64;
        out.extend_from_slice(&note);
        let mut sections: Vec<(u32, u32, u64, u64)> =
            vec![(0, 0, 0, 0), (1, 3, names_off, names.len() as u64)];
        if e_type == 1 {
            sections.push((23, SHT_NOTE, note_off, note.len() as u64));
        }
        if symtab {
            sections.push((29, SHT_SYMTAB, 0, 0));
            sections.push((11, 1, 0, 0));
        }
        let shoff = out.len() as u64;
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[60..62].copy_from_slice(&(sections.len() as u16).to_le_bytes());
        out[62..64].copy_from_slice(&1u16.to_le_bytes());
        for (name, kind, off, size) in sections {
            let mut s = [0u8; 64];
            s[..4].copy_from_slice(&name.to_le_bytes());
            s[4..8].copy_from_slice(&kind.to_le_bytes());
            s[24..32].copy_from_slice(&off.to_le_bytes());
            s[32..40].copy_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&s);
        }
        out
    }

    fn describe(b: Vec<u8>) -> (String, &'static str) {
        let e = detect(&Input::from_bytes(b)).unwrap();
        (e.description, e.mime)
    }

    #[test]
    fn pie_executable() {
        let (d, m) = describe(build(3, true, true, false));
        assert_eq!(
            d,
            format!(
                "ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, BuildID[sha1]={}, for GNU/Linux 3.2.0, stripped",
                "ab".repeat(20)
            )
        );
        assert_eq!(m, "application/x-pie-executable");
    }

    #[test]
    fn shared_object_static_and_objects() {
        let (d, m) = describe(build(3, false, false, true));
        assert!(
            d.starts_with(
                "ELF 64-bit LSB shared object, x86-64, version 1 (SYSV), statically linked, BuildID"
            ),
            "{d}"
        );
        assert!(d.ends_with(", with debug_info, not stripped"), "{d}");
        assert_eq!(m, "application/x-sharedlib");
        let (d, _) = describe(build(3, false, true, false));
        assert!(d.contains("static-pie linked"), "{d}");
        let (d, m) = describe(build(1, false, false, true));
        assert!(
            d.starts_with("ELF 64-bit LSB relocatable, x86-64, version 1 (SYSV), BuildID"),
            "{d}"
        );
        assert!(d.contains("for GNU/Linux 3.2.0"), "{d}");
        assert_eq!(m, "application/x-object");
        let (d, m) = describe(build(4, false, false, false));
        assert!(d.starts_with("ELF 64-bit LSB core file, x86-64"), "{d}");
        assert_eq!(m, "application/x-coredump");
        let (d, _) = describe(build(2, true, false, false));
        assert!(d.starts_with(
            "ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked"
        ));
    }

    fn header(class: u8, data: u8, osabi: u8, e_type: u16, machine: u16, flags: u32) -> Vec<u8> {
        let mut h = vec![0x7f, b'E', b'L', b'F', class, data, 1, osabi];
        h.resize(16, 0);
        let put16 = |h: &mut Vec<u8>, v: u16| {
            h.extend_from_slice(&if data == 2 {
                v.to_be_bytes()
            } else {
                v.to_le_bytes()
            })
        };
        put16(&mut h, e_type);
        put16(&mut h, machine);
        let w = if class == 2 { 8 } else { 4 };
        h.resize(h.len() + 4 + 3 * w, 0);
        h.extend_from_slice(&if data == 2 {
            flags.to_be_bytes()
        } else {
            flags.to_le_bytes()
        });
        h.resize(if class == 2 { 64 } else { 52 }, 0);
        h
    }

    #[test]
    fn machines_and_flags() {
        let d = |h| describe(h).0;
        assert_eq!(
            d(header(1, 2, 3, 1, 3, 0)),
            "ELF 32-bit MSB relocatable, Intel i386, version 1 (GNU/Linux)"
        );
        assert_eq!(
            d(header(1, 1, 0, 2, 40, 0x0500_0000)),
            "ELF 32-bit LSB executable, ARM, EABI5 version 1 (SYSV)"
        );
        assert_eq!(
            d(header(2, 1, 9, 2, 243, 5)),
            "ELF 64-bit LSB executable, UCB RISC-V, RVC, double-float ABI, version 1 (FreeBSD)"
        );
        assert_eq!(
            d(header(2, 1, 0, 2, 8, 0)),
            "ELF 64-bit LSB executable, MIPS, MIPS-I version 1 (SYSV)"
        );
        assert_eq!(
            d(header(2, 1, 0, 2, 21, 0)),
            "ELF 64-bit LSB executable, 64-bit PowerPC or cisco 7500, Unspecified or Power ELF V1 ABI, version 1 (SYSV)"
        );
        assert_eq!(
            d(header(2, 1, 0, 2, 43, 0)),
            "ELF 64-bit LSB executable, SPARC V9, total store ordering, version 1 (SYSV)"
        );
        assert!(d(header(2, 1, 200, 0xff01, 0x1234, 0)).contains("processor-specific"));
        assert!(
            d(header(2, 1, 200, 9, 0x1234, 0))
                .contains("*unknown arch 0x1234*, version 1 (unknown (200))")
        );
        assert_eq!(
            d(header(1, 1, 0, 2, 40, 0)),
            "ELF 32-bit LSB executable, ARM, version 1 (SYSV)"
        );
        assert_eq!(d(header(3, 1, 0, 2, 40, 0)), "ELF invalid class 3");
        assert_eq!(
            d(header(1, 3, 0, 2, 40, 0)),
            "ELF 32-bit invalid byte order 3"
        );
        assert_eq!(
            d(b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0".to_vec()),
            "ELF 64-bit LSB"
        );
        assert!(detect(&Input::from_bytes(b"\x7fELG".to_vec())).is_none());
    }

    #[test]
    fn truncated_and_corrupt_tables() {
        let full = build(3, true, true, true);
        for n in [20, 64, 100, 200, full.len() - 10] {
            let _ = detect(&Input::from_bytes(full[..n].to_vec()));
        }
        let mut bad = full.clone();
        // Huge counts and offsets.
        bad[56..58].copy_from_slice(&0xffffu16.to_le_bytes());
        bad[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        let (d, _) = describe(bad);
        assert!(d.starts_with("ELF 64-bit LSB"));
        let mut cut = full.clone();
        cut[40..48].copy_from_slice(&(full.len() as u64).to_le_bytes());
        let (d, _) = describe(cut);
        assert!(
            d.ends_with(&format!(", missing section headers at {}", full.len() + 64)),
            "{d}"
        );
    }
}
