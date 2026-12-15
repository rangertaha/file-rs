//! Determine file types from their content, the way file(1) does.
//!
//! Detection runs in the order file(1) uses: file system checks, then
//! (with -z) decompression, tar, JSON and CSV checks, the parsers for ELF,
//! PE, Mach-O and ZIP, the magic rules in [`magic`] (a built-in rule set in
//! magic(5) syntax, or the files given with -m), and last the text checks:
//! encoding, line terminators and the text rules.
//!
//! ```
//! let d = file_rs::Detector::new();
//! let r = d.detect_bytes(b"#!/bin/sh\necho hi\n", &file_rs::Options::default());
//! assert_eq!(r.description, "POSIX shell script, ASCII text executable");
//! assert_eq!(r.mime(), "text/x-shellscript; charset=us-ascii");
//! ```

pub mod archive;
pub mod compress;
pub mod elf;
pub mod fs;
pub mod input;
pub mod macho;
pub mod magic;
pub mod media;
pub mod pe;
pub mod structured;
pub mod text;
pub mod util;

use input::Input;
use magic::Magic;

/// The built-in rules, in magic(5) syntax.
pub const BUILTIN_MAGIC: &str = include_str!("rules/builtin.magic");

/// A match from one of the detectors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub description: String,
    pub mime: String,
    pub ext: Option<String>,
}

impl Found {
    pub fn new(description: &str, mime: &str, ext: Option<&str>) -> Self {
        Self {
            description: description.to_string(),
            mime: mime.to_string(),
            ext: ext.map(str::to_string),
        }
    }
}

/// Tests that can be left out with -e, as in file(1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Exclude {
    pub compress: bool,
    pub csv: bool,
    pub elf: bool,
    pub json: bool,
    pub soft: bool,
    pub tar: bool,
    pub text: bool,
}

impl Exclude {
    /// Exclude the named test. Returns false for an unknown name.
    pub fn add(&mut self, name: &str) -> bool {
        match name {
            "compress" => self.compress = true,
            "csv" => self.csv = true,
            "elf" => self.elf = true,
            "json" => self.json = true,
            "soft" => self.soft = true,
            "tar" => self.tar = true,
            "ascii" | "text" | "encoding" | "tokens" => self.text = true,
            "apptype" | "cdf" | "simh" => {}
            _ => return false,
        }
        true
    }
}

/// How to look at files.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Report every match, not just the first (-k).
    pub keep_going: bool,
    /// Look inside compressed files (-z).
    pub uncompress: bool,
    /// With -z, report only the contents (-Z).
    pub uncompress_only: bool,
    /// Follow symbolic links (-L).
    pub follow_symlinks: bool,
    /// Read block and character devices (-s).
    pub special_files: bool,
    /// Restore the access time after reading (-p).
    pub preserve_date: bool,
    pub exclude: Exclude,
}

/// The result for one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Detection {
    /// The description, with further matches after "\n- " for -k.
    pub description: String,
    pub mime_type: String,
    pub encoding: String,
    /// Slash-separated extensions, or "???".
    pub extensions: String,
}

impl Detection {
    fn new(description: impl Into<String>, mime_type: &str, encoding: &str) -> Self {
        Self {
            description: description.into(),
            mime_type: mime_type.to_string(),
            encoding: encoding.to_string(),
            extensions: "???".to_string(),
        }
    }

    /// "type; charset=encoding", as printed by -i.
    pub fn mime(&self) -> String {
        format!("{}; charset={}", self.mime_type, self.encoding)
    }
}

/// Identifies files with a rule set.
pub struct Detector {
    magic: Magic,
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector {
    /// A detector with the built-in rules.
    pub fn new() -> Self {
        let mut magic = Magic::default();
        magic.load(BUILTIN_MAGIC, "builtin");
        Self { magic }
    }

    /// A detector with the rules of the given magic files instead of the
    /// built-in ones (-m). Lines that cannot be parsed are listed in
    /// [`Detector::warnings`].
    pub fn with_magic_files<P: AsRef<std::path::Path>>(paths: &[P]) -> std::io::Result<Self> {
        let mut magic = Magic::default();
        for p in paths {
            let p = p.as_ref();
            let bytes = std::fs::read(p)?;
            if bytes.starts_with(&[0x1c, 0x04, 0x1e, 0xf1])
                || bytes.starts_with(&[0xf1, 0x1e, 0x04, 0x1c])
            {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!(
                        "{}: compiled magic files are not supported, give the text source",
                        p.display()
                    ),
                ));
            }
            magic.load(&String::from_utf8_lossy(&bytes), &p.display().to_string());
        }
        Ok(Self { magic })
    }

    /// Warnings from loading the rules.
    pub fn warnings(&self) -> &[String] {
        &self.magic.warnings
    }

    /// The loaded rules, for -l.
    pub fn magic(&self) -> &Magic {
        &self.magic
    }

    /// Identify a buffer.
    pub fn detect_bytes(&self, data: &[u8], opts: &Options) -> Detection {
        self.detect_input(&Input::from_bytes(data.to_vec()), opts)
    }

    /// Identify an input.
    pub fn detect_input(&self, input: &Input, opts: &Options) -> Detection {
        if input.head().is_empty() {
            return Detection::new("empty", "inode/x-empty", "binary");
        }
        if opts.uncompress
            && !opts.exclude.compress
            && let Some(format) = compress::Format::detect(input.head())
        {
            return self.detect_compressed(input, format, opts);
        }
        self.identify(input, opts)
    }

    fn detect_compressed(
        &self,
        input: &Input,
        format: compress::Format,
        opts: &Options,
    ) -> Detection {
        let inner_opts = Options {
            uncompress: false,
            ..opts.clone()
        };
        let outer = self.identify(&Input::stream(input.head().to_vec()), &inner_opts);
        let inner = match compress::decompress(format, input.head()) {
            Ok(data) => self.detect_input(&Input::stream(data), &inner_opts),
            Err(e) => Detection::new(
                format!("ERROR:[{e}]"),
                "application/x-decompression-error",
                "binary",
            ),
        };
        if opts.uncompress_only {
            return inner;
        }
        Detection {
            description: format!("{} ({})", inner.description, outer.description),
            mime_type: inner.mime_type,
            encoding: format!(
                "{} compressed-encoding={}; charset=binary",
                inner.encoding,
                format.mime()
            ),
            extensions: inner.extensions,
        }
    }

    fn identify(&self, input: &Input, opts: &Options) -> Detection {
        let head = input.head();
        let truncated = input.size().is_none_or(|s| s > head.len() as u64);
        let text = if opts.exclude.text {
            None
        } else {
            text::analyze(head, truncated)
        };
        let charset = text
            .as_ref()
            .map(|t| t.encoding.charset())
            .unwrap_or("binary");
        let mut found: Vec<Found> = Vec::new();
        let done = |f: &Vec<Found>| !f.is_empty() && !opts.keep_going;

        if head.len() == 1 {
            return Detection::new(
                "very short file (no magic)",
                "application/octet-stream",
                charset,
            );
        }
        if !opts.exclude.tar
            && let Some(f) = archive::tar(input)
        {
            found.push(f);
        }
        if !done(&found)
            && let Some(t) = &text
        {
            if !opts.exclude.json && !truncated {
                // The whole buffer, not just the part scanned for the encoding.
                let data: &[u8] = match t.encoding {
                    text::Encoding::Ascii | text::Encoding::Utf8 => head,
                    text::Encoding::Utf8Bom => &head[3..],
                    _ => &t.utf8,
                };
                match structured::json(data) {
                    Some(structured::Json::Document) => found.push(Found::new(
                        "JSON text data",
                        "application/json",
                        Some("json"),
                    )),
                    Some(structured::Json::Lines) => found.push(Found::new(
                        "New Line Delimited JSON text data",
                        "application/x-ndjson",
                        Some("ndjson"),
                    )),
                    None => {}
                }
            }
            if !done(&found) && !opts.exclude.csv && structured::csv(&t.utf8) {
                found.push(Found::new(
                    &format!("CSV {}", t.describe(None)),
                    "text/csv",
                    Some("csv"),
                ));
            }
        }
        if !done(&found)
            && !opts.exclude.elf
            && let Some(e) = elf::detect(input)
        {
            found.push(Found::new(&e.description, e.mime, None));
        }
        if !opts.exclude.soft {
            for detect in [
                pe::detect,
                macho::detect,
                archive::zip,
                media::jpeg,
                media::pdf,
            ] {
                if done(&found) {
                    break;
                }
                if let Some(f) = detect(input) {
                    found.push(f);
                }
            }
        }
        if !done(&found) {
            let text_input = text.as_ref().map(|t| Input::from_bytes(t.utf8.clone()));
            let rules = if opts.exclude.soft {
                Vec::new()
            } else {
                magic::evaluate_all(&self.magic, input, text_input.as_ref(), opts.keep_going)
            };
            for m in rules {
                let fallback = if m.text {
                    "text/plain"
                } else {
                    "application/octet-stream"
                };
                let description = match (&text, m.text) {
                    (Some(t), true) => t.describe(Some(&m.description)),
                    _ => m.description,
                };
                found.push(Found {
                    description,
                    mime: m.mime.unwrap_or_else(|| fallback.into()),
                    ext: m.ext,
                });
            }
        }
        if !done(&found)
            && let Some(t) = &text
        {
            let msg = shebang(&t.utf8);
            found.push(Found::new(
                &t.describe(msg.as_deref()),
                "text/plain",
                Some("txt"),
            ));
        }
        if found.is_empty() {
            found.push(Found::new("data", "application/octet-stream", None));
        }

        let first = &found[0];
        let mut d = Detection::new(first.description.clone(), &first.mime, charset);
        if let Some(e) = &first.ext {
            d.extensions = e.clone();
        }
        if found.len() > 1 {
            let rest: Vec<&str> = found[1..].iter().map(|f| f.description.as_str()).collect();
            d.description = format!("{}\n- {}", d.description, rest.join("\n- "));
        }
        d
    }
}

/// "a COMMAND script text executable" for a #! line no rule knew: the rest
/// of the line, without a leading /usr/bin/env.
fn shebang(t: &[u8]) -> Option<String> {
    let line = t.strip_prefix(b"#!")?;
    let line = &line[..line.iter().position(|&c| c == b'\n').unwrap_or(line.len())];
    let line = String::from_utf8_lossy(line);
    let mut cmd = line.trim();
    if let Some(rest) = cmd.strip_prefix("/usr/bin/env")
        && rest.starts_with([' ', '\t'])
    {
        cmd = rest.trim_start();
    }
    if cmd.is_empty() {
        return None;
    }
    Some(format!("a {cmd} script text executable"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(b: &[u8]) -> Detection {
        Detector::new().detect_bytes(b, &Options::default())
    }

    #[test]
    fn builtin_rules_parse_cleanly() {
        let det = Detector::new();
        assert_eq!(det.warnings(), &[] as &[String]);
        assert!(det.magic().rules.len() > 200);
    }

    #[test]
    fn basics() {
        assert_eq!(d(b"").description, "empty");
        assert_eq!(d(b"\0").description, "very short file (no magic)");
        assert_eq!(d(b"\0\x01\x02").description, "data");
        assert_eq!(
            d(b"\0\x01\x02").mime(),
            "application/octet-stream; charset=binary"
        );
        assert_eq!(d(b"hello\n").mime(), "text/plain; charset=us-ascii");
        assert_eq!(d(b"{\"a\": 1}\n").description, "JSON text data");
        assert_eq!(
            d(b"{\"a\": 1}\n").mime(),
            "application/json; charset=us-ascii"
        );
        assert_eq!(
            d(b"{\"a\": 1}\n{}\n").description,
            "New Line Delimited JSON text data"
        );
        assert_eq!(d(b"a,b,c\n1,2,3\n").description, "CSV ASCII text");
    }

    #[test]
    fn shebangs() {
        assert_eq!(
            d(b"#!/usr/bin/foo\necho\n").description,
            "a /usr/bin/foo script, ASCII text executable"
        );
        assert_eq!(
            d(b"#!/usr/bin/env foo -x\n").description,
            "a foo -x script, ASCII text executable"
        );
        assert_eq!(shebang(b"#!"), None);
    }

    #[test]
    fn keep_going_lists_every_match() {
        let opts = Options {
            keep_going: true,
            ..Options::default()
        };
        let r = Detector::new().detect_bytes(b"#!/bin/sh\necho hi\n", &opts);
        assert!(r.description.contains("\n- "), "{}", r.description);
    }

    #[test]
    fn excludes() {
        let mut e = Exclude::default();
        assert!(e.add("json") && e.add("soft") && e.add("ascii") && e.add("cdf"));
        assert!(e.add("compress") && e.add("csv") && e.add("elf") && e.add("tar"));
        assert!(!e.add("bogus"));
        let opts = Options {
            exclude: e,
            ..Options::default()
        };
        let r = Detector::new().detect_bytes(b"{\"a\": 1}\n", &opts);
        assert_eq!(r.description, "data");
    }

    #[test]
    fn compressed() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(b"hello\n").unwrap();
        let gz = gz.finish().unwrap();
        let det = Detector::new();
        let mut opts = Options {
            uncompress: true,
            ..Options::default()
        };
        let r = det.detect_bytes(&gz, &opts);
        assert!(
            r.description
                .starts_with("ASCII text (gzip compressed data"),
            "{}",
            r.description
        );
        assert_eq!(
            r.mime(),
            "text/plain; charset=us-ascii compressed-encoding=application/gzip; charset=binary"
        );
        opts.uncompress_only = true;
        assert_eq!(det.detect_bytes(&gz, &opts).description, "ASCII text");
        let r = det.detect_bytes(b"\x1f\x8b\x08\0\0\0\0\0\0\x03garbage", &opts);
        assert!(r.description.starts_with("ERROR:["), "{}", r.description);
    }

    #[test]
    fn magic_files() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("m");
        std::fs::write(
            &p,
            "0 string FOO Foo data\n!:mime application/x-foo\n0 bogus x bad\n",
        )
        .unwrap();
        let det = Detector::with_magic_files(&[&p]).unwrap();
        assert_eq!(det.warnings().len(), 1);
        let r = det.detect_bytes(b"FOO\x00\x01", &Options::default());
        assert_eq!(r.description, "Foo data");
        assert_eq!(r.mime_type, "application/x-foo");
        std::fs::write(&p, [0x1c, 0x04, 0x1e, 0xf1, 0, 0]).unwrap();
        assert!(Detector::with_magic_files(&[&p]).is_err());
        assert!(Detector::with_magic_files(&[dir.path().join("none")]).is_err());
        assert!(!det.magic().rules.is_empty());
    }
}
