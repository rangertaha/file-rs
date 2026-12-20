//! Text detection: character encodings, line terminators and the other
//! details file(1) appends to text descriptions.

/// Bytes of a file scanned for its encoding.
pub const SCAN_LIMIT: usize = 64 * 1024;

/// Longest line before "with very long lines" is reported.
const MAX_LINE: usize = 300;

/// A text encoding, in the order they are tried.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Encoding {
    Ascii,
    Utf8,
    Utf8Bom,
    Utf16Le,
    Utf16Be,
    Utf32Le,
    Utf32Be,
    Latin1,
    Extended,
    Ebcdic,
    IntlEbcdic,
}

impl Encoding {
    /// The name in descriptions, before " text".
    pub fn label(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Utf8 => "Unicode text, UTF-8",
            Self::Utf8Bom => "Unicode text, UTF-8 (with BOM)",
            Self::Utf16Le => "Unicode text, UTF-16, little-endian",
            Self::Utf16Be => "Unicode text, UTF-16, big-endian",
            Self::Utf32Le => "Unicode text, UTF-32, little-endian",
            Self::Utf32Be => "Unicode text, UTF-32, big-endian",
            Self::Latin1 => "ISO-8859",
            Self::Extended => "Non-ISO extended-ASCII",
            Self::Ebcdic => "EBCDIC",
            Self::IntlEbcdic => "International EBCDIC",
        }
    }

    /// The MIME charset.
    pub fn charset(self) -> &'static str {
        match self {
            Self::Ascii => "us-ascii",
            Self::Utf8 | Self::Utf8Bom => "utf-8",
            Self::Utf16Le => "utf-16le",
            Self::Utf16Be => "utf-16be",
            Self::Utf32Le => "utf-32le",
            Self::Utf32Be => "utf-32be",
            Self::Latin1 => "iso-8859-1",
            Self::Extended => "unknown-8bit",
            Self::Ebcdic | Self::IntlEbcdic => "ebcdic",
        }
    }
}

/// What the text scan found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TextInfo {
    pub encoding: Encoding,
    /// The text as UTF-8 (or as is for single-byte encodings), for the text
    /// rules to run on.
    pub utf8: Vec<u8>,
    pub crlf: usize,
    pub cr: usize,
    pub lf: usize,
    pub nel: usize,
    pub longest_line: usize,
    pub escapes: bool,
    pub backspaces: bool,
}

impl TextInfo {
    /// ", with very long lines (N), with CRLF line terminators, ..."
    pub fn suffixes(&self) -> String {
        let mut s = String::new();
        if self.longest_line > MAX_LINE {
            s.push_str(&format!(", with very long lines ({})", self.longest_line));
        }
        if self.crlf + self.cr + self.lf + self.nel == 0 {
            s.push_str(", with no line terminators");
        } else if self.crlf + self.cr + self.nel > 0 {
            let mut kinds = Vec::new();
            for (n, name) in [
                (self.crlf, "CRLF"),
                (self.cr, "CR"),
                (self.lf, "LF"),
                (self.nel, "NEL"),
            ] {
                if n > 0 {
                    kinds.push(name);
                }
            }
            s.push_str(&format!(", with {} line terminators", kinds.join(", ")));
        }
        if self.escapes {
            s.push_str(", with escape sequences");
        }
        if self.backspaces {
            s.push_str(", with overstriking");
        }
        s
    }

    /// The full description for text with an optional rule message, e.g.
    /// ("Python script text executable") -> "Python script, ASCII text
    /// executable".
    pub fn describe(&self, message: Option<&str>) -> String {
        // file(1) prints UTF-32 text without " text" or any details.
        let utf32 = matches!(self.encoding, Encoding::Utf32Le | Encoding::Utf32Be);
        let text = if utf32 { "" } else { " text" };
        let code = self.encoding.label();
        let suffixes = if utf32 {
            String::new()
        } else {
            self.suffixes()
        };
        let Some(msg) = message.filter(|m| !m.is_empty()) else {
            return format!("{code}{text}{suffixes}");
        };
        if let Some(prefix) = msg.strip_suffix(" text executable") {
            format!("{prefix}, {code}{text} executable{suffixes}")
        } else if let Some(prefix) = msg.strip_suffix(" text") {
            format!("{prefix}, {code}{text}{suffixes}")
        } else {
            format!("{msg}, {code}{text}{suffixes}")
        }
    }
}

// Byte classes, as in file(1)'s encoding tables.
const F: u8 = 0; // never in text
const T: u8 = 1; // ASCII text
const I: u8 = 2; // ISO-8859 text
const X: u8 = 3; // other extended ASCII text

#[rustfmt::skip]
static CLASS: [u8; 256] = [
    F, F, F, F, F, F, F, T, T, T, T, T, T, T, F, F, // 0x0_
    F, F, F, F, F, F, F, F, F, F, F, T, F, F, F, F, // 0x1_
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, // 0x2_
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T,
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T,
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T,
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, T,
    T, T, T, T, T, T, T, T, T, T, T, T, T, T, T, F, // 0x7_
    X, X, X, X, X, T, X, X, X, X, X, X, X, X, X, X, // 0x8_
    X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, X, // 0x9_
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, // 0xa_
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
    I, I, I, I, I, I, I, I, I, I, I, I, I, I, I, I,
];

fn is_text_ascii(c: u32) -> bool {
    c < 0x80 && CLASS[c as usize] == T
}

/// Classify `buf` (the first [`SCAN_LIMIT`] bytes are used). `truncated` is
/// whether the data goes on past `buf`, so a multibyte character cut at the
/// end is not an error. Returns `None` for binary data.
pub fn analyze(buf: &[u8], truncated: bool) -> Option<TextInfo> {
    let truncated = truncated || buf.len() > SCAN_LIMIT;
    let buf = &buf[..buf.len().min(SCAN_LIMIT)];
    if buf.is_empty() {
        return None;
    }
    let (encoding, chars) = decode(buf, truncated)?;
    let utf8 = match encoding {
        Encoding::Ascii | Encoding::Utf8 | Encoding::Latin1 | Encoding::Extended => buf.to_vec(),
        Encoding::Utf8Bom => buf[3..].to_vec(),
        _ => chars
            .iter()
            .filter_map(|&c| char::from_u32(c))
            .collect::<String>()
            .into_bytes(),
    };
    let mut info = TextInfo {
        encoding,
        utf8,
        crlf: 0,
        cr: 0,
        lf: 0,
        nel: 0,
        longest_line: 0,
        escapes: false,
        backspaces: false,
    };
    let mut line = 0usize;
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let mut end_line = true;
        match c {
            0x0d if chars.get(i + 1) == Some(&0x0a) => {
                info.crlf += 1;
                i += 1;
            }
            0x0d => info.cr += 1,
            0x0a => info.lf += 1,
            0x85 => info.nel += 1,
            _ => {
                end_line = false;
                line += 1;
                if c == 0x1b {
                    info.escapes = true;
                } else if c == 0x08 {
                    info.backspaces = true;
                }
            }
        }
        if end_line {
            info.longest_line = info.longest_line.max(line);
            line = 0;
        }
        i += 1;
    }
    info.longest_line = info.longest_line.max(line);
    Some(info)
}

fn decode(buf: &[u8], truncated: bool) -> Option<(Encoding, Vec<u32>)> {
    if buf.iter().all(|&b| CLASS[b as usize] == T) {
        return Some((Encoding::Ascii, buf.iter().map(|&b| b as u32).collect()));
    }
    if let Some(rest) = buf.strip_prefix(b"\xef\xbb\xbf") {
        if rest.iter().all(|&b| CLASS[b as usize] == T) {
            return Some((Encoding::Utf8Bom, rest.iter().map(|&b| b as u32).collect()));
        }
        if let Some(chars) = utf8(rest, truncated) {
            return Some((Encoding::Utf8Bom, chars));
        }
    }
    if let Some(chars) = utf8(buf, truncated) {
        return Some((Encoding::Utf8, chars));
    }
    if let Some(r) = utf32(buf) {
        return Some(r);
    }
    if let Some(r) = utf16(buf, truncated) {
        return Some(r);
    }
    if buf.iter().all(|&b| matches!(CLASS[b as usize], T | I)) {
        return Some((Encoding::Latin1, buf.iter().map(|&b| b as u32).collect()));
    }
    if buf.iter().all(|&b| CLASS[b as usize] != F) {
        return Some((Encoding::Extended, buf.iter().map(|&b| b as u32).collect()));
    }
    let ascii: Vec<u8> = buf.iter().map(|&b| EBCDIC[b as usize]).collect();
    if ascii.iter().all(|&b| CLASS[b as usize] == T) {
        return Some((Encoding::Ebcdic, ascii.iter().map(|&b| b as u32).collect()));
    }
    if ascii.iter().all(|&b| matches!(CLASS[b as usize], T | I)) {
        return Some((
            Encoding::IntlEbcdic,
            ascii.iter().map(|&b| b as u32).collect(),
        ));
    }
    None
}

/// Decode UTF-8 that has at least one non-ASCII character and no control
/// characters file(1) treats as binary.
fn utf8(buf: &[u8], truncated: bool) -> Option<Vec<u32>> {
    let mut out = Vec::with_capacity(buf.len());
    let mut i = 0;
    let mut non_ascii = false;
    while i < buf.len() {
        let b = buf[i];
        if b < 0x80 {
            if CLASS[b as usize] != T {
                return None;
            }
            out.push(b as u32);
            i += 1;
            continue;
        }
        let (n, init) = match b {
            0xc0..=0xdf => (1, (b & 0x1f) as u32),
            0xe0..=0xef => (2, (b & 0x0f) as u32),
            0xf0..=0xf7 => (3, (b & 0x07) as u32),
            _ => return None,
        };
        let mut c = init;
        for k in 1..=n {
            match buf.get(i + k) {
                Some(&cb) if cb & 0xc0 == 0x80 => c = (c << 6) | (cb & 0x3f) as u32,
                Some(_) => return None,
                None if truncated => return non_ascii.then_some(out),
                None => return None,
            }
        }
        let min = [0x80, 0x800, 0x10000][n - 1];
        if c < min || c > 0x10ffff || (0xd800..0xe000).contains(&c) {
            return None;
        }
        non_ascii = true;
        out.push(c);
        i += n + 1;
    }
    non_ascii.then_some(out)
}

fn utf16(buf: &[u8], truncated: bool) -> Option<(Encoding, Vec<u32>)> {
    let (enc, big) = match buf.get(..2)? {
        [0xff, 0xfe] => (Encoding::Utf16Le, false),
        [0xfe, 0xff] => (Encoding::Utf16Be, true),
        _ => return None,
    };
    let units: Vec<u16> = buf[2..]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| {
            if big {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_le_bytes([c[0], c[1]])
            }
        })
        .collect();
    let mut out = Vec::with_capacity(units.len());
    let mut i = 0;
    while i < units.len() {
        let u = units[i] as u32;
        if (0xd800..0xdc00).contains(&u) {
            match units.get(i + 1) {
                Some(&l) if (0xdc00..0xe000).contains(&(l as u32)) => {
                    out.push(0x10000 + ((u - 0xd800) << 10) + (l as u32 - 0xdc00));
                    i += 2;
                    continue;
                }
                None if truncated => break,
                _ => return None,
            }
        }
        if (0xdc00..0xe000).contains(&u) || u == 0xfffe || (u < 0x80 && !is_text_ascii(u)) {
            return None;
        }
        out.push(u);
        i += 1;
    }
    Some((enc, out))
}

fn utf32(buf: &[u8]) -> Option<(Encoding, Vec<u32>)> {
    let (enc, big) = match buf.get(..4)? {
        [0xff, 0xfe, 0, 0] => (Encoding::Utf32Le, false),
        [0, 0, 0xfe, 0xff] => (Encoding::Utf32Be, true),
        _ => return None,
    };
    let mut out = Vec::new();
    for c in buf[4..].as_chunks::<4>().0 {
        let u = if big {
            u32::from_be_bytes([c[0], c[1], c[2], c[3]])
        } else {
            u32::from_le_bytes([c[0], c[1], c[2], c[3]])
        };
        if u > 0x10ffff || (0xd800..0xe000).contains(&u) || (u < 0x80 && !is_text_ascii(u)) {
            return None;
        }
        out.push(u);
    }
    Some((enc, out))
}

/// EBCDIC (code page 037) to ISO-8859-1. Unassigned positions map to 0 so
/// they read as binary.
#[rustfmt::skip]
static EBCDIC: [u8; 256] = [
    0x00, 0x01, 0x02, 0x03, 0x9c, 0x09, 0x86, 0x7f, 0x97, 0x8d, 0x8e, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x9d, 0x85, 0x08, 0x87, 0x18, 0x19, 0x92, 0x8f, 0x1c, 0x1d, 0x1e, 0x1f,
    0x80, 0x81, 0x82, 0x83, 0x84, 0x0a, 0x17, 0x1b, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x05, 0x06, 0x07,
    0x90, 0x91, 0x16, 0x93, 0x94, 0x95, 0x96, 0x04, 0x98, 0x99, 0x9a, 0x9b, 0x14, 0x15, 0x9e, 0x1a,
    0x20, 0xa0, 0xe2, 0xe4, 0xe0, 0xe1, 0xe3, 0xe5, 0xe7, 0xf1, 0xa2, 0x2e, 0x3c, 0x28, 0x2b, 0x7c,
    0x26, 0xe9, 0xea, 0xeb, 0xe8, 0xed, 0xee, 0xef, 0xec, 0xdf, 0x21, 0x24, 0x2a, 0x29, 0x3b, 0xac,
    0x2d, 0x2f, 0xc2, 0xc4, 0xc0, 0xc1, 0xc3, 0xc5, 0xc7, 0xd1, 0xa6, 0x2c, 0x25, 0x5f, 0x3e, 0x3f,
    0xf8, 0xc9, 0xca, 0xcb, 0xc8, 0xcd, 0xce, 0xcf, 0xcc, 0x60, 0x3a, 0x23, 0x40, 0x27, 0x3d, 0x22,
    0xd8, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69, 0xab, 0xbb, 0xf0, 0xfd, 0xfe, 0xb1,
    0xb0, 0x6a, 0x6b, 0x6c, 0x6d, 0x6e, 0x6f, 0x70, 0x71, 0x72, 0xaa, 0xba, 0xe6, 0xb8, 0xc6, 0xa4,
    0xb5, 0x7e, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79, 0x7a, 0xa1, 0xbf, 0xd0, 0xdd, 0xde, 0xae,
    0x5e, 0xa3, 0xa5, 0xb7, 0xa9, 0xa7, 0xb6, 0xbc, 0xbd, 0xbe, 0x5b, 0x5d, 0xaf, 0xa8, 0xb4, 0xd7,
    0x7b, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0xad, 0xf4, 0xf6, 0xf2, 0xf3, 0xf5,
    0x7d, 0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0xb9, 0xfb, 0xfc, 0xf9, 0xfa, 0xff,
    0x5c, 0xf7, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5a, 0xb2, 0xd4, 0xd6, 0xd2, 0xd3, 0xd5,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0xb3, 0xdb, 0xdc, 0xd9, 0xda, 0x9f,
];

#[cfg(test)]
mod tests {
    use super::*;

    fn desc(b: &[u8]) -> String {
        analyze(b, false)
            .map(|t| t.describe(None))
            .unwrap_or_else(|| "data".into())
    }

    #[test]
    fn encodings() {
        assert_eq!(desc(b"hello\n"), "ASCII text");
        assert_eq!(desc(b"h\xc3\xa9llo\n"), "Unicode text, UTF-8 text");
        assert_eq!(
            desc(b"\xef\xbb\xbfhi\n"),
            "Unicode text, UTF-8 (with BOM) text"
        );
        assert_eq!(
            desc(b"\xff\xfeh\0i\0\n\0"),
            "Unicode text, UTF-16, little-endian text"
        );
        assert_eq!(
            desc(b"\xfe\xff\0h\0i\0\n"),
            "Unicode text, UTF-16, big-endian text"
        );
        assert_eq!(
            desc(b"\xff\xfe\0\0h\0\0\0"),
            "Unicode text, UTF-32, little-endian"
        );
        assert_eq!(
            desc(b"\0\0\xfe\xff\0\0\0h\0\0\0\n"),
            "Unicode text, UTF-32, big-endian"
        );
        assert_eq!(desc(b"caf\xe9\n"), "ISO-8859 text");
        assert_eq!(
            desc(b"a\x85b\x90\n"),
            "Non-ISO extended-ASCII text, with LF, NEL line terminators"
        );
        // "HELLO" and a next-line in EBCDIC.
        assert_eq!(
            desc(b"\xc8\xc5\xd3\xd3\xd6\x15"),
            "EBCDIC text, with NEL line terminators"
        );
        assert_eq!(
            desc(b"\xc8\x51\x15"),
            "International EBCDIC text, with NEL line terminators"
        );
        assert_eq!(
            analyze(b"\xc8\xc5\xd3\xd3\xd6\x15", false).unwrap().utf8,
            "HELLO\u{85}".as_bytes()
        );
        assert_eq!(
            desc(b"\xc8\xc5\xd3\xd3\xd6\x25"),
            "ISO-8859 text, with no line terminators"
        );
    }

    #[test]
    fn binary() {
        assert_eq!(desc(b"a\0b\n"), "data");
        assert_eq!(desc(b"a\x7fb\n"), "data");
        assert_eq!(desc(b"\x0e\n"), "data");
        assert_eq!(desc(b"\xff\xfea\x00\x00\xd8\n\x00"), "data");
        assert_eq!(desc(b"\xff\xfe\x00\xdc"), "data");
        assert_eq!(desc(b"\xff\xfe\x01\x00"), "data");
        assert_eq!(desc(b"\xff\xfe\0\0\x01\0\0\0"), "data");
        assert_eq!(
            desc(b"\xed\xa0\x80"),
            "Non-ISO extended-ASCII text, with no line terminators"
        );
        assert_eq!(desc(b"a\xc0\x80\n"), "Non-ISO extended-ASCII text");
        assert_eq!(
            desc(b"a\x85\n"),
            "ASCII text, with LF, NEL line terminators"
        );
        assert_eq!(desc(b""), "data");
    }

    #[test]
    fn utf16_surrogates() {
        let t = analyze(b"\xff\xfe\x3d\xd8\x00\xde\n\0", false).unwrap();
        assert_eq!(String::from_utf8(t.utf8).unwrap(), "\u{1f600}\n");
        // A high surrogate cut off at the end of a truncated buffer.
        assert!(analyze(b"\xff\xfea\0\x3d\xd8", true).is_some());
        assert!(analyze(b"\xff\xfea\0\x3d\xd8", false).is_none());
    }

    #[test]
    fn truncated_utf8() {
        assert!(analyze(b"\xc3\xa9\xe2\x82", true).is_some());
        assert_ne!(
            analyze(b"\xc3\xa9\xe2\x82", false).unwrap().encoding,
            Encoding::Utf8
        );
        assert_ne!(analyze(b"\xe2\x82", true).unwrap().encoding, Encoding::Utf8);
    }

    #[test]
    fn terminators_and_details() {
        assert_eq!(
            desc(b"a\r\nb\r\n"),
            "ASCII text, with CRLF line terminators"
        );
        assert_eq!(desc(b"a\rb\r"), "ASCII text, with CR line terminators");
        assert_eq!(
            desc(b"a\r\nb\nc"),
            "ASCII text, with CRLF, LF line terminators"
        );
        assert_eq!(desc(b"abc"), "ASCII text, with no line terminators");
        let mut long = vec![b'x'; 301];
        long.extend_from_slice(b"\r\n\x1b[m\x08y\r\n");
        assert_eq!(
            desc(&long),
            "ASCII text, with very long lines (301), with CRLF line terminators, with escape sequences, with overstriking"
        );
        assert_eq!(desc(&[b'x'; 300]), "ASCII text, with no line terminators");
        assert_eq!(
            desc("a\rb\r\nc\n\u{85}".as_bytes()),
            "Unicode text, UTF-8 text, with CRLF, CR, LF, NEL line terminators"
        );
    }

    #[test]
    fn rule_messages() {
        let t = analyze(b"#!/bin/sh\r\n", false).unwrap();
        assert_eq!(
            t.describe(Some("POSIX shell script text executable")),
            "POSIX shell script, ASCII text executable, with CRLF line terminators"
        );
        assert_eq!(
            t.describe(Some("C source text")),
            "C source, ASCII text, with CRLF line terminators"
        );
        assert_eq!(
            t.describe(Some("Node.js script executable")),
            "Node.js script executable, ASCII text, with CRLF line terminators"
        );
        assert_eq!(
            t.describe(Some("")),
            "ASCII text, with CRLF line terminators"
        );
        assert_eq!(Encoding::Utf16Be.charset(), "utf-16be");
        assert_eq!(Encoding::Extended.charset(), "unknown-8bit");
    }

    #[test]
    fn scan_limit() {
        let mut b = b"a\n".repeat(40_000);
        b.push(0);
        assert_eq!(desc(&b), "ASCII text");
    }
}
