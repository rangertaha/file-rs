//! Mach-O binaries and universal (fat) binaries.

use crate::Found;
use crate::input::Input;
use crate::util::be32;

const MIME: &str = "application/x-mach-binary";

/// Describe `input` if it is a Mach-O file.
pub fn detect(input: &Input) -> Option<Found> {
    let head = input.head();
    let magic = be32(head, 0)?;
    if magic == 0xcafe_babe {
        return fat(input);
    }
    let d = thin(head)?;
    Some(Found::new(&d, MIME, None))
}

fn thin(b: &[u8]) -> Option<String> {
    let (wide, big) = match be32(b, 0)? {
        0xfeed_face => (false, true),
        0xfeed_facf => (true, true),
        0xcefa_edfe => (false, false),
        0xcffa_edfe => (true, false),
        _ => return None,
    };
    let rd = |off: usize| -> Option<u32> {
        let s: [u8; 4] = b.get(off..off + 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(s)
        } else {
            u32::from_le_bytes(s)
        })
    };
    let cpu = rd(4)?;
    let sub = rd(8)?;
    let filetype = rd(12)?;
    let flags = rd(24)?;
    let mut d = String::from("Mach-O ");
    if wide {
        d.push_str("64-bit ");
    }
    d.push_str(&cpu_name(cpu, sub));
    d.push(' ');
    d.push_str(match filetype {
        1 => "object",
        2 => "executable",
        3 => "fixed virtual memory shared library",
        4 => "core",
        5 => "preload executable",
        6 => "dynamically linked shared library",
        7 => "dynamic linker",
        8 => "bundle",
        9 => "dynamically linked shared library stub",
        10 => "dSYM companion file",
        11 => "kext bundle",
        12 => "fileset",
        _ => "unknown file type",
    });
    let names = [
        "NOUNDEFS",
        "INCRLINK",
        "DYLDLINK",
        "BINDATLOAD",
        "PREBOUND",
        "SPLIT_SEGS",
        "LAZY_INIT",
        "TWOLEVEL",
        "FORCE_FLAT",
        "NOMULTIDEFS",
        "NOFIXPREBINDING",
        "PREBINDABLE",
        "ALLMODSBOUND",
        "SUBSECTIONS_VIA_SYMBOLS",
        "CANONICAL",
        "WEAK_DEFINES",
        "BINDS_TO_WEAK",
        "ALLOW_STACK_EXECUTION",
        "ROOT_SAFE",
        "SETUID_SAFE",
        "NO_REEXPORTED_DYLIBS",
        "PIE",
        "DEAD_STRIPPABLE_DYLIB",
        "HAS_TLV_DESCRIPTORS",
        "NO_HEAP_EXECUTION",
        "APP_EXTENSION_SAFE",
    ];
    let set: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| flags & (1 << i) != 0)
        .map(|(_, n)| *n)
        .collect();
    if !set.is_empty() {
        d.push_str(&format!(", flags:<{}>", set.join("|")));
    }
    Some(d)
}

fn cpu_name(cpu: u32, sub: u32) -> String {
    let sub = sub & 0x00ff_ffff;
    match cpu {
        7 => "i386".into(),
        0x0100_0007 => {
            if sub == 8 {
                "x86_64h".into()
            } else {
                "x86_64".into()
            }
        }
        12 => match sub {
            6 => "armv6".into(),
            9 => "armv7".into(),
            11 => "armv7s".into(),
            12 => "armv7k".into(),
            _ => "arm".into(),
        },
        0x0100_000c => {
            if sub == 2 {
                "arm64e".into()
            } else {
                "arm64".into()
            }
        }
        0x0200_000c => "arm64_32".into(),
        18 => "ppc".into(),
        0x0100_0012 => "ppc64".into(),
        _ => format!("architecture={cpu}"),
    }
}

/// A universal binary; CAFEBABE is also the Java class magic, which has a
/// version number where the architecture count would be.
fn fat(input: &Input) -> Option<Found> {
    let head = input.head();
    let n = be32(head, 4)?;
    if n == 0 || n > 20 {
        return None;
    }
    let mut parts = Vec::new();
    for i in 0..n as usize {
        let at = 8 + i * 20;
        let cpu = be32(head, at)?;
        let sub = be32(head, at + 4)?;
        let off = be32(head, at + 8)? as u64;
        let name = cpu_name(cpu, sub);
        let inner = input
            .exact(off, 32)
            .and_then(|b| thin(&b))
            .unwrap_or_else(|| "data".into());
        parts.push(format!("[{name}:{inner}]"));
    }
    Some(Found::new(
        &format!(
            "Mach-O universal binary with {n} architecture{}: {}",
            if n == 1 { "" } else { "s" },
            parts.join(" ")
        ),
        MIME,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(magic: u32, cpu: u32, sub: u32, ft: u32, flags: u32, le: bool) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&magic.to_be_bytes());
        for v in [cpu, sub, ft, 0, 0, flags, 0] {
            b.extend_from_slice(&if le { v.to_le_bytes() } else { v.to_be_bytes() });
        }
        b
    }

    fn desc(b: Vec<u8>) -> Option<String> {
        detect(&Input::from_bytes(b)).map(|f| f.description)
    }

    #[test]
    fn thin_binaries() {
        assert_eq!(
            desc(header(0xcffa_edfe, 0x0100_0007, 3, 2, 0x0020_0085, true)).unwrap(),
            "Mach-O 64-bit x86_64 executable, flags:<NOUNDEFS|DYLDLINK|TWOLEVEL|PIE>"
        );
        assert_eq!(
            desc(header(0xfeed_face, 18, 0, 6, 0, false)).unwrap(),
            "Mach-O ppc dynamically linked shared library"
        );
        assert_eq!(
            desc(header(0xcffa_edfe, 0x0100_000c, 2, 1, 0, true)).unwrap(),
            "Mach-O 64-bit arm64e object"
        );
        assert!(
            desc(header(0xcefa_edfe, 99, 0, 77, 0, true))
                .unwrap()
                .contains("architecture=99 unknown file type")
        );
        assert!(desc(b"\xfe\xed\xfa\xce\0".to_vec()).is_none());
    }

    #[test]
    fn universal() {
        let a = header(0xcffa_edfe, 0x0100_0007, 3, 2, 1, true);
        let mut b = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
        for (cpu, off) in [(0x0100_0007u32, 64u32), (0x0100_000c, 4096)] {
            for v in [cpu, 0, off, 32, 0] {
                b.extend_from_slice(&v.to_be_bytes());
            }
        }
        b.resize(64, 0);
        b.extend_from_slice(&a);
        assert_eq!(
            desc(b).unwrap(),
            "Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit x86_64 executable, flags:<NOUNDEFS>] [arm64:data]"
        );
        // A Java class: the major version is where the count would be.
        assert!(desc(vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]).is_none());
    }
}
