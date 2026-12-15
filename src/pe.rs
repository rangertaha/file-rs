//! MS-DOS and Windows PE executables.

use crate::Found;
use crate::input::Input;
use crate::util::{le16, le32};

/// Describe `input` if it starts with an MZ header.
pub fn detect(input: &Input) -> Option<Found> {
    let head = input.head();
    if head.len() < 64 || &head[..2] != b"MZ" {
        return None;
    }
    let lfanew = le32(head, 0x3c)? as u64;
    let pe = input.exact(lfanew, 24);
    if let Some(pe) = pe.as_deref()
        && &pe[..4] == b"PE\0\0"
    {
        return describe_pe(input, head, lfanew, pe);
    }
    Some(Found::new(
        "MS-DOS executable, MZ for MS-DOS",
        "application/x-dosexec",
        Some("exe/com"),
    ))
}

fn describe_pe(input: &Input, head: &[u8], lfanew: u64, coff: &[u8]) -> Option<Found> {
    let machine = le16(coff, 4)?;
    let sections = le16(coff, 6)?;
    let opt_size = le16(coff, 20)? as usize;
    let characteristics = le16(coff, 22)?;
    let opt = input
        .read_at(lfanew + 24, opt_size.min(240))
        .map(|c| c.into_owned())
        .unwrap_or_default();
    let (plus, dirs) = match le16(&opt, 0) {
        Some(0x20b) => (true, 112),
        _ => (false, 96),
    };
    let mut d = String::from(if plus { "PE32+" } else { "PE32" });
    d.push_str(" executable for ");
    let wine = head.get(0x40..0x45) == Some(b"Wine ");
    if wine {
        d.push_str("WINE");
    } else {
        let major = le16(&opt, 48).unwrap_or(0);
        let minor = le16(&opt, 50).unwrap_or(0);
        d.push_str(&format!("MS Windows {major}.{minor:02}"));
    }
    let dll = characteristics & 0x2000 != 0;
    let kind = if dll {
        "DLL".to_string()
    } else {
        match le16(&opt, 68).unwrap_or(0) {
            1 => "native".to_string(),
            2 => "GUI".to_string(),
            3 => "console".to_string(),
            5 => "OS/2".to_string(),
            7 => "POSIX".to_string(),
            9 => "Windows CE".to_string(),
            10 => "EFI application".to_string(),
            11 => "EFI boot service driver".to_string(),
            12 => "EFI runtime driver".to_string(),
            13 => "EFI ROM".to_string(),
            14 => "XBOX".to_string(),
            16 => "boot application".to_string(),
            n => format!("Unknown subsystem {n:#x}"),
        }
    };
    d.push_str(&format!(" ({kind}), "));
    d.push_str(&match machine {
        0x14c => "Intel i386".to_string(),
        0x8664 => "x86-64".to_string(),
        0xaa64 => "ARM64".to_string(),
        0x1c0 => "ARM".to_string(),
        0x1c2 => "ARM Thumb".to_string(),
        0x1c4 => "ARMv7 Thumb".to_string(),
        0x200 => "Intel Itanium".to_string(),
        0x166 => "MIPS R4000".to_string(),
        0x1f0 => "PowerPC".to_string(),
        0x5032 => "RISC-V 32-bit".to_string(),
        0x5064 => "RISC-V 64-bit".to_string(),
        0xebc => "EFI byte code".to_string(),
        m => format!("Unknown processor {m:#x}"),
    });
    // The CLR runtime header is the 15th data directory.
    let clr = opt.get(dirs + 14 * 8..dirs + 15 * 8);
    if clr.is_some_and(|c| c.iter().any(|&b| b != 0)) {
        d.push_str(" Mono/.Net assembly");
    }
    if characteristics & 0x0200 != 0 {
        d.push_str(" (stripped to external PDB)");
    }
    if sections > 0 {
        d.push_str(&format!(", {sections} sections"));
    }
    Some(Found::new(
        &d,
        "application/vnd.microsoft.portable-executable",
        Some(if dll {
            "dll/cpl/tlb/ocx/acm/ax/ime"
        } else {
            "exe/com"
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(plus: bool, machine: u16, chars: u16, subsystem: u16, clr: bool, wine: bool) -> Vec<u8> {
        let mut b = vec![0u8; 0x80];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        if wine {
            b[0x40..0x50].copy_from_slice(b"Wine builtin DLL");
        }
        b.extend_from_slice(b"PE\0\0");
        let opt_size: u16 = if plus { 240 } else { 224 };
        b.extend_from_slice(&machine.to_le_bytes());
        b.extend_from_slice(&3u16.to_le_bytes());
        b.extend_from_slice(&[0; 12]);
        b.extend_from_slice(&opt_size.to_le_bytes());
        b.extend_from_slice(&chars.to_le_bytes());
        let mut opt = vec![0u8; opt_size as usize];
        opt[..2].copy_from_slice(&if plus { 0x20bu16 } else { 0x10b }.to_le_bytes());
        opt[48..50].copy_from_slice(&6u16.to_le_bytes());
        opt[68..70].copy_from_slice(&subsystem.to_le_bytes());
        if clr {
            let at = if plus { 112 } else { 96 } + 14 * 8;
            opt[at] = 1;
        }
        b.extend_from_slice(&opt);
        b
    }

    fn desc(b: Vec<u8>) -> Found {
        detect(&Input::from_bytes(b)).unwrap()
    }

    #[test]
    fn executables() {
        let f = desc(pe(false, 0x14c, 0x2000, 3, true, false));
        assert_eq!(
            f.description,
            "PE32 executable for MS Windows 6.00 (DLL), Intel i386 Mono/.Net assembly, 3 sections"
        );
        assert_eq!(f.ext.as_deref(), Some("dll/cpl/tlb/ocx/acm/ax/ime"));
        let f = desc(pe(true, 0x8664, 0x0200, 3, false, true));
        assert_eq!(
            f.description,
            "PE32+ executable for WINE (console), x86-64 (stripped to external PDB), 3 sections"
        );
        assert_eq!(f.mime, "application/vnd.microsoft.portable-executable");
        for (sub, name) in [
            (2, "GUI"),
            (10, "EFI application"),
            (1, "native"),
            (99, "Unknown subsystem 0x63"),
        ] {
            assert!(
                desc(pe(true, 0xaa64, 0, sub, false, false))
                    .description
                    .contains(name)
            );
        }
        assert!(
            desc(pe(true, 0xfd1d, 0, 2, false, false))
                .description
                .contains("Unknown processor 0xfd1d")
        );
    }

    #[test]
    fn dos_and_truncated() {
        let mut b = vec![0u8; 64];
        b[..2].copy_from_slice(b"MZ");
        assert_eq!(
            desc(b.clone()).description,
            "MS-DOS executable, MZ for MS-DOS"
        );
        b[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(desc(b).mime, "application/x-dosexec");
        assert!(detect(&Input::from_bytes(b"MZ".to_vec())).is_none());
        let full = pe(true, 0x8664, 0, 3, false, false);
        for n in [0x84, 0x90, 0xa0, 0x100] {
            let _ = detect(&Input::from_bytes(full[..n].to_vec()));
        }
    }
}
