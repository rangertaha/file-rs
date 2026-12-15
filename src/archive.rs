//! ZIP-based formats and tar archives.

use crate::Found;
use crate::input::Input;
use crate::util::{MONTHS, cstr, le16, le32};

/// Describe `input` if it is a ZIP archive or a format built on ZIP.
pub fn zip(input: &Input) -> Option<Found> {
    let head = input.head();
    if head.starts_with(b"PK\x05\x06") {
        return Some(Found::new(
            "Zip archive data (empty)",
            "application/zip",
            Some("zip/cbz"),
        ));
    }
    if !head.starts_with(b"PK\x03\x04") {
        return None;
    }
    if let Some(f) = container(head) {
        return Some(f);
    }
    let d = match central_entry(input) {
        Some(d) => d,
        None => {
            let need = le16(head, 4)?;
            let method = le16(head, 8)?;
            format!(
                "Zip archive data, at least {} to extract, compression method={}",
                version(need),
                method_name(method)
            )
        }
    };
    Some(Found::new(&d, "application/zip", None))
}

fn version(v: u16) -> String {
    let v = v & 0xff;
    format!("v{}.{}", v / 10, v % 10)
}

fn method_name(m: u16) -> String {
    match m {
        0 => "store".into(),
        1 => "shrink".into(),
        6 => "implode".into(),
        8 => "deflate".into(),
        9 => "deflate64".into(),
        12 => "bzip2".into(),
        14 => "lzma".into(),
        93 => "zstd".into(),
        95 => "xz".into(),
        96 => "jpeg".into(),
        97 => "WavPack".into(),
        98 => "PPMd".into(),
        99 => "AES Encrypted".into(),
        n => format!("{n:#x}"),
    }
}

/// Formats recognized by the name (and contents) of the first entry.
fn container(head: &[u8]) -> Option<Found> {
    let name_len = le16(head, 26)? as usize;
    let extra_len = le16(head, 28)? as usize;
    let name = head.get(30..30 + name_len)?;
    let extra = head
        .get(30 + name_len..30 + name_len + extra_len)
        .unwrap_or(&[]);
    let data = head.get(30 + name_len + extra_len..).unwrap_or(&[]);
    match name {
        b"mimetype" => {
            let size = le32(head, 18)? as usize;
            let mime = data.get(..size.min(128))?;
            let mime = std::str::from_utf8(mime).ok()?.trim().to_string();
            let (desc, ext) = match mime.as_str() {
                "application/vnd.oasis.opendocument.text" => ("OpenDocument Text", "odt"),
                "application/vnd.oasis.opendocument.text-template" => {
                    ("OpenDocument Text Template", "ott")
                }
                "application/vnd.oasis.opendocument.spreadsheet" => {
                    ("OpenDocument Spreadsheet", "ods")
                }
                "application/vnd.oasis.opendocument.presentation" => {
                    ("OpenDocument Presentation", "odp")
                }
                "application/vnd.oasis.opendocument.graphics" => ("OpenDocument Drawing", "odg"),
                "application/vnd.oasis.opendocument.formula" => ("OpenDocument Formula", "odf"),
                "application/vnd.oasis.opendocument.database" => ("OpenDocument Database", "odb"),
                "application/epub+zip" => ("EPUB document", "epub"),
                "application/vnd.sun.xml.writer" => ("OpenOffice.org 1.x Writer document", "sxw"),
                _ => return None,
            };
            Some(Found::new(desc, &mime, Some(ext)))
        }
        b"[Content_Types].xml" | b"_rels/.rels" | b"docProps/" => {
            let window = &head[..head.len().min(1 << 16)];
            let has = |p: &[u8]| window.windows(p.len()).any(|w| w == p);
            let (desc, mime, ext) = if has(b"word/") {
                (
                    "Microsoft Word 2007+",
                    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                    "docx",
                )
            } else if has(b"xl/") {
                (
                    "Microsoft Excel 2007+",
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    "xlsx",
                )
            } else if has(b"ppt/") {
                (
                    "Microsoft PowerPoint 2007+",
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                    "pptx",
                )
            } else {
                ("Microsoft OOXML", "application/octet-stream", "")
            };
            Some(Found::new(desc, mime, (!ext.is_empty()).then_some(ext)))
        }
        b"META-INF/" if extra.starts_with(b"\xfe\xca") => Some(Found::new(
            "Java archive data (JAR)",
            "application/java-archive",
            Some("jar"),
        )),
        b"AndroidManifest.xml" => Some(Found::new(
            "Android package (APK), with AndroidManifest.xml",
            "application/vnd.android.package-archive",
            Some("apk"),
        )),
        _ => None,
    }
}

/// "made by ..., extract using ..." from the first central directory entry.
fn central_entry(input: &Input) -> Option<String> {
    let size = input.size()?;
    let tail_len = size.min(22 + 65_535);
    let tail = input.exact(size - tail_len, tail_len as usize)?;
    let pos = tail.windows(4).rposition(|w| w == b"PK\x05\x06")?;
    let eocd = &tail[pos..];
    let cd_off = le32(eocd, 16)? as u64;
    let e = input.exact(cd_off, 46)?;
    if &e[..4] != b"PK\x01\x02" {
        return None;
    }
    let made = le16(&e, 4)?;
    let need = le16(&e, 6)?;
    let method = le16(&e, 10)?;
    let time = le16(&e, 12)?;
    let date = le16(&e, 14)?;
    let usize_ = le32(&e, 24)?;
    let os = match made >> 8 {
        0 => "",
        1 => " Amiga",
        2 => " OpenVMS",
        3 => " UNIX",
        4 => " VM/CMS",
        5 => " Atari ST",
        6 => " OS/2 H.P.F.S.",
        7 => " Macintosh",
        8 => " Z-System",
        9 => " CP/M",
        10 => " Windows NTFS",
        11 => " MVS",
        12 => " VSE",
        13 => " Acorn Risc",
        14 => " VFAT",
        15 => " alternate MVS",
        16 => " BeOS",
        17 => " Tandem",
        18 => " OS/400",
        19 => " OS X",
        _ => " unknown",
    };
    let month = ((date >> 5) & 0xf) as usize;
    let month = MONTHS.get(month.wrapping_sub(1)).copied().unwrap_or("???");
    Some(format!(
        "Zip archive data, made by {}{os}, extract using at least {}, last modified {month} {:02} {} {:02}:{:02}:{:02}, uncompressed size {usize_}, method={}",
        version(made),
        version(need),
        date & 0x1f,
        1980 + (date >> 9),
        time >> 11,
        (time >> 5) & 0x3f,
        (time & 0x1f) * 2,
        method_name(method)
    ))
}

/// Describe `input` if it starts with a tar header with a valid checksum.
pub fn tar(input: &Input) -> Option<Found> {
    let h = input.head().get(..512)?;
    let stored = std::str::from_utf8(cstr(&h[148..156]))
        .ok()?
        .trim_matches(|c: char| c == ' ' || c == '\0');
    let stored = u32::from_str_radix(stored, 8).ok()?;
    let sum: u32 = h
        .iter()
        .enumerate()
        .map(|(i, &b)| {
            if (148..156).contains(&i) {
                32
            } else {
                b as u32
            }
        })
        .sum();
    if sum != stored {
        return None;
    }
    let (desc, ext) = match &h[257..265] {
        b"ustar  \0" => ("POSIX tar archive (GNU)", "tar/gtar"),
        m if &m[..6] == b"ustar\0" => ("POSIX tar archive", "tar/ustar"),
        _ => ("tar archive", "tar"),
    };
    Some(Found::new(desc, "application/x-tar", Some(ext)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local(name: &[u8], extra: &[u8], data: &[u8], method: u16) -> Vec<u8> {
        let mut b = b"PK\x03\x04".to_vec();
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&method.to_le_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&(data.len() as u32).to_le_bytes());
        b.extend_from_slice(&(name.len() as u16).to_le_bytes());
        b.extend_from_slice(&(extra.len() as u16).to_le_bytes());
        b.extend_from_slice(name);
        b.extend_from_slice(extra);
        b.extend_from_slice(data);
        b
    }

    fn with_central(mut b: Vec<u8>, made: u16) -> Vec<u8> {
        let cd = b.len() as u32;
        b.extend_from_slice(b"PK\x01\x02");
        b.extend_from_slice(&made.to_le_bytes());
        b.extend_from_slice(&20u16.to_le_bytes());
        b.extend_from_slice(&0u16.to_le_bytes());
        b.extend_from_slice(&8u16.to_le_bytes());
        // 07:56:20 on 2026-12-15.
        b.extend_from_slice(&((7u16 << 11) | (56 << 5) | 10).to_le_bytes());
        b.extend_from_slice(&((46u16 << 9) | (12 << 5) | 15).to_le_bytes());
        b.extend_from_slice(&[0; 8]);
        b.extend_from_slice(&500u32.to_le_bytes());
        b.extend_from_slice(&[0; 18]);
        b.extend_from_slice(b"PK\x05\x06");
        b.extend_from_slice(&[0; 12]);
        b.extend_from_slice(&cd.to_le_bytes());
        b.extend_from_slice(&[0; 2]);
        b
    }

    fn desc(b: Vec<u8>) -> Found {
        zip(&Input::from_bytes(b)).unwrap()
    }

    #[test]
    fn plain_zip() {
        let b = with_central(local(b"a.txt", b"", b"hello", 8), 0x0314);
        assert_eq!(
            desc(b).description,
            "Zip archive data, made by v2.0 UNIX, extract using at least v2.0, last modified Dec 15 2026 07:56:20, uncompressed size 500, method=deflate"
        );
        let b = with_central(local(b"a", b"", b"", 0), 63);
        assert!(desc(b).description.contains("made by v6.3, extract"));
        let b = local(b"a.txt", b"", b"hello", 0);
        assert_eq!(
            desc(b).description,
            "Zip archive data, at least v2.0 to extract, compression method=store"
        );
        let e = desc(b"PK\x05\x06".to_vec());
        assert_eq!(e.description, "Zip archive data (empty)");
        assert_eq!(e.ext.as_deref(), Some("zip/cbz"));
        assert!(zip(&Input::from_bytes(b"PK\x03\x04".to_vec())).is_none());
    }

    #[test]
    fn containers() {
        let odt = local(
            b"mimetype",
            b"",
            b"application/vnd.oasis.opendocument.text",
            0,
        );
        assert_eq!(desc(odt).description, "OpenDocument Text");
        let epub = local(b"mimetype", b"", b"application/epub+zip", 0);
        assert_eq!(desc(epub).ext.as_deref(), Some("epub"));
        let other = local(b"mimetype", b"", b"text/x-other", 0);
        assert!(desc(other).description.starts_with("Zip archive data"));
        let mut docx = local(b"[Content_Types].xml", b"", b"<x/>", 0);
        docx.extend(local(b"word/document.xml", b"", b"<x/>", 0));
        assert_eq!(desc(docx).description, "Microsoft Word 2007+");
        let mut xlsx = local(b"[Content_Types].xml", b"", b"<x/>", 0);
        xlsx.extend(local(b"xl/workbook.xml", b"", b"", 0));
        assert_eq!(desc(xlsx).ext.as_deref(), Some("xlsx"));
        let mut pptx = local(b"_rels/.rels", b"", b"", 0);
        pptx.extend(local(b"ppt/p.xml", b"", b"", 0));
        assert_eq!(desc(pptx).description, "Microsoft PowerPoint 2007+");
        assert_eq!(
            desc(local(b"docProps/", b"", b"", 0)).description,
            "Microsoft OOXML"
        );
        let jar = local(b"META-INF/", b"\xfe\xca\0\0", b"", 0);
        assert_eq!(desc(jar).description, "Java archive data (JAR)");
        let apk = local(b"AndroidManifest.xml", b"", b"x", 0);
        assert_eq!(desc(apk).mime, "application/vnd.android.package-archive");
    }

    fn tar_header(magic: &[u8]) -> Vec<u8> {
        let mut h = vec![0u8; 512];
        h[..5].copy_from_slice(b"a.txt");
        h[257..257 + magic.len()].copy_from_slice(magic);
        let sum: u32 = h.iter().map(|&b| b as u32).sum::<u32>() + 8 * 32;
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        h
    }

    #[test]
    fn tar_kinds() {
        let d = |h: Vec<u8>| tar(&Input::from_bytes(h)).map(|f| f.description);
        assert_eq!(
            d(tar_header(b"ustar  \0")).unwrap(),
            "POSIX tar archive (GNU)"
        );
        assert_eq!(d(tar_header(b"ustar\x0000")).unwrap(), "POSIX tar archive");
        assert_eq!(d(tar_header(b"")).unwrap(), "tar archive");
        let mut bad = tar_header(b"ustar\x0000");
        bad[0] = b'b';
        assert!(d(bad).is_none());
        assert!(d(vec![0u8; 100]).is_none());
        let mut junk = vec![0u8; 512];
        junk[148..150].copy_from_slice(b"zz");
        assert!(d(junk).is_none());
    }
}
