// Property tests: no detector, parser or formatter may panic on arbitrary
// input, and the output stays on one printable line.

use file_rs::compress::{Format, decompress};
use file_rs::input::Input;
use file_rs::magic::format::{Arg, render};
use file_rs::magic::{Magic, TestType, parse};
use file_rs::{Detector, Options, archive, elf, macho, media, pe, structured, text};
use proptest::prelude::*;

/// Headers of the formats with their own parsers, so random tails reach
/// past the first check.
const PREFIXES: &[&[u8]] = &[
    b"",
    b"\x7fELF\x01\x01\x01",
    b"\x7fELF\x02\x01\x01",
    b"\x7fELF\x02\x02\x01",
    b"MZ",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"\xff\xd8\xff",
    b"%PDF-1.4",
    b"\x1f\x8b\x08",
    b"BZh9",
    b"\xfd7zXZ\0",
    b"\x28\xb5\x2f\xfd",
    b"\x89PNG\r\n\x1a\n",
    b"#!/bin/sh\n",
    b"\xff\xfe",
    b"\xef\xbb\xbf",
    b"{\"a\":",
    b"\0\0\0\x18ftyp",
    b"\0\x01\0\0",
    b"RIFF\0\0\0\0WAVE",
];

fn data() -> impl Strategy<Value = Vec<u8>> {
    (
        0..PREFIXES.len(),
        prop::collection::vec(any::<u8>(), 0..2048),
    )
        .prop_map(|(i, tail)| {
            let mut v = PREFIXES[i].to_vec();
            v.extend(tail);
            v
        })
}

fn check_line(s: &str) {
    assert!(!s.contains('\n'), "{s:?}");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn detectors_never_panic(d in data()) {
        let input = Input::from_bytes(d.clone());
        let _ = elf::detect(&input);
        let _ = pe::detect(&input);
        let _ = macho::detect(&input);
        let _ = archive::zip(&input);
        let _ = archive::tar(&input);
        let _ = media::jpeg(&input);
        let _ = media::pdf(&input);
        let _ = structured::json(&d);
        let _ = structured::csv(&d);
        let _ = text::analyze(&d, false);
        let _ = text::analyze(&d, true);
        if let Some(f) = Format::detect(&d) {
            let _ = decompress(f, &d);
        }
    }

    #[test]
    fn detection_is_one_line(d in data()) {
        let det = Detector::new();
        for opts in [
            Options::default(),
            Options { keep_going: true, ..Options::default() },
            Options { uncompress: true, ..Options::default() },
        ] {
            let r = det.detect_bytes(&d, &opts);
            prop_assert!(!r.description.is_empty());
            prop_assert!(!r.mime_type.is_empty());
            if !opts.keep_going {
                check_line(&r.description);
            }
        }
        let s = det.detect_input(&Input::stream(d), &Options::default());
        check_line(&s.description);
    }

    #[test]
    fn magic_parser_never_panics(lines in prop::collection::vec(
        (0usize..3, "[-&(]?[0-9x.,a-z+-]{0,8}\\)?", "[a-z/0-9&]{1,14}", "[<>=!&^~x]?[ -~]{0,12}", "[ -~]{0,16}"),
        0..20,
    )) {
        let text: String = lines
            .iter()
            .map(|(lvl, off, ty, val, msg)| format!("{}{off}\t{ty}\t{val}\t{msg}\n", ">".repeat(*lvl)))
            .collect();
        let parsed = parse(&text, "prop");
        let mut m = Magic::default();
        m.load(&text, "prop");
        prop_assert_eq!(parsed.rules.len(), m.rules.len());
        let input = Input::from_bytes(text.into_bytes());
        let _ = m.evaluate(&input, TestType::Binary, true);
        let _ = m.evaluate(&input, TestType::Text, true);
    }

    #[test]
    fn printf_never_panics(fmt in "[ -~]{0,24}", n in any::<i64>(), s in prop::collection::vec(any::<u8>(), 0..32)) {
        let _ = render(&fmt, &Arg::Int { value: n, signed: true, size: 8 });
        let _ = render(&fmt, &Arg::Int { value: n, signed: false, size: 1 });
        let out = render(&fmt, &Arg::Str(&s));
        // Bytes from the file are escaped, so nothing unprintable comes out
        // that was not in the format (%c prints a byte as it is).
        prop_assert!(fmt.contains('c') || out.bytes().all(|b| (0x20..0x7f).contains(&b) || fmt.as_bytes().contains(&b)));
    }
}
