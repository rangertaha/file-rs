//! Formats that need more than fixed offsets: JPEG (its markers are walked)
//! and PDF (the page count is searched for).

use crate::Found;
use crate::input::Input;
use crate::util::be16;

/// Markers walked before giving up on finding the frame header.
const MAX_MARKERS: usize = 64;

/// Describe `input` if it is a JPEG image.
pub fn jpeg(input: &Input) -> Option<Found> {
    let b = input.head();
    if !b.starts_with(b"\xff\xd8\xff") {
        return None;
    }
    let mut d = String::from("JPEG image data");
    let mut i = 2;
    for _ in 0..MAX_MARKERS {
        if b.get(i) != Some(&0xff) {
            break;
        }
        let Some(&marker) = b.get(i + 1) else {
            break;
        };
        if marker == 0xff {
            i += 1;
            continue;
        }
        let Some(len) = be16(b, i + 2) else {
            break;
        };
        let len = len as usize;
        let seg = &b[(i + 4).min(b.len())..(i + 2 + len).min(b.len())];
        match marker {
            0xe0 if seg.starts_with(b"JFIF\0") && seg.len() >= 12 => {
                d.push_str(&format!(", JFIF standard {}.{:02}", seg[5], seg[6]));
                d.push_str(match seg[7] {
                    0 => ", aspect ratio",
                    1 => ", resolution (DPI)",
                    2 => ", resolution (DPCM)",
                    _ => ", unknown units",
                });
                d.push_str(&format!(
                    ", density {}x{}, segment length {len}",
                    be16(seg, 8)?,
                    be16(seg, 10)?
                ));
                if seg.len() >= 14 && seg[12] != 0 {
                    d.push_str(&format!(", thumbnail {}x{}", seg[12], seg[13]));
                }
            }
            0xfe => {
                let text = String::from_utf8_lossy(crate::util::cstr(seg));
                d.push_str(&format!(
                    ", comment: \"{}\"",
                    text.trim_end_matches(['\n', '\r'])
                ));
            }
            0xc0..=0xcf if !matches!(marker, 0xc4 | 0xc8 | 0xcc) => {
                let kind = match marker {
                    0xc0 => "baseline",
                    0xc1 => "extended sequential",
                    0xc2 => "progressive",
                    0xc3 => "lossless",
                    0xc5 => "differential sequential",
                    0xc6 => "differential progressive",
                    0xc7 => "differential lossless",
                    0xc9 => "extended sequential, arithmetic coding",
                    0xca => "progressive, arithmetic coding",
                    0xcb => "lossless, arithmetic coding",
                    0xcd => "differential sequential, arithmetic coding",
                    0xce => "differential progressive, arithmetic coding",
                    _ => "differential lossless, arithmetic coding",
                };
                if seg.len() >= 6 {
                    d.push_str(&format!(
                        ", {kind}, precision {}, {}x{}, components {}",
                        seg[0],
                        be16(seg, 3)?,
                        be16(seg, 1)?,
                        seg[5]
                    ));
                }
                break;
            }
            0xda | 0xd9 => break,
            _ => {}
        }
        i += 2 + len;
    }
    Some(Found::new(&d, "image/jpeg", Some("jpeg/jpg/jpe/jfif")))
}

/// Describe `input` if it is a PDF document.
pub fn pdf(input: &Input) -> Option<Found> {
    let b = input.head();
    let rest = b.strip_prefix(b"%PDF-")?;
    let ver: Vec<u8> = rest
        .iter()
        .take_while(|c| c.is_ascii_digit() || **c == b'.')
        .copied()
        .collect();
    if ver.is_empty() {
        return None;
    }
    let mut d = format!("PDF document, version {}", String::from_utf8_lossy(&ver));
    if let Some(n) = page_count(b) {
        d.push_str(&format!(", {n} page(s)"));
    }
    Some(Found::new(&d, "application/pdf", Some("pdf")))
}

/// The /Count of the first /Type /Pages dictionary, if one is in `b`.
fn page_count(b: &[u8]) -> Option<u64> {
    static RE: std::sync::OnceLock<regex::bytes::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::bytes::Regex::new(
            r"<<(?:[^<>]|<<[^<>]*>>)*?/Type\s*/Pages\b(?:[^<>]|<<[^<>]*>>)*?>>",
        )
        .expect("valid regex")
    });
    let count = regex::bytes::Regex::new(r"/Count\s+(\d+)").ok()?;
    for m in re.find_iter(b) {
        if let Some(c) = count.captures(m.as_bytes()) {
            return std::str::from_utf8(&c[1]).ok()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn jpeg_bytes(units: u8, sof: u8, comment: bool) -> Vec<u8> {
        let mut b = vec![0xff, 0xd8, 0xff, 0xe0, 0, 16];
        b.extend_from_slice(b"JFIF\0\x01\x01");
        b.push(units);
        b.extend_from_slice(&[0, 72, 0, 72, 0, 0]);
        if comment {
            b.extend_from_slice(&[0xff, 0xfe, 0, 7]);
            b.extend_from_slice(b"hello");
        }
        b.extend_from_slice(&[0xff, 0xff, sof, 0, 17, 8, 1, 0x96, 4, 0, 3]);
        b.extend_from_slice(&[0; 9]);
        b
    }

    #[test]
    fn jpeg_details() {
        let f = jpeg(&Input::from_bytes(jpeg_bytes(0, 0xc0, false))).unwrap();
        assert_eq!(
            f.description,
            "JPEG image data, JFIF standard 1.01, aspect ratio, density 72x72, segment length 16, baseline, precision 8, 1024x406, components 3"
        );
        let f = jpeg(&Input::from_bytes(jpeg_bytes(1, 0xc2, true))).unwrap();
        assert!(f.description.contains("resolution (DPI)"));
        assert!(f.description.contains(", comment: \"hello\", progressive"));
        assert_eq!(f.mime, "image/jpeg");
        let f = jpeg(&Input::from_bytes(jpeg_bytes(2, 0xc9, false))).unwrap();
        assert!(f.description.contains("DPCM"));
        assert!(f.description.contains("arithmetic coding"));
        for n in 3..40 {
            let _ = jpeg(&Input::from_bytes(jpeg_bytes(1, 0xc0, true)[..n].to_vec()));
        }
        assert!(jpeg(&Input::from_bytes(b"\xff\xd8".to_vec())).is_none());
    }

    #[test]
    fn pdf_pages() {
        let b = b"%PDF-1.4\n1 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 3 >>\nendobj\n";
        let f = pdf(&Input::from_bytes(b.to_vec())).unwrap();
        assert_eq!(f.description, "PDF document, version 1.4, 3 page(s)");
        let f = pdf(&Input::from_bytes(b"%PDF-1.7\n%\xe2\xe3\n".to_vec())).unwrap();
        assert_eq!(f.description, "PDF document, version 1.7");
        assert!(pdf(&Input::from_bytes(b"%PDF-x".to_vec())).is_none());
    }
}
