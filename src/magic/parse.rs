//! Parsing text magic files.

use super::{
    Adjust, Endian, Entry, Indirect, Kind, MaskOp, NumStyle, Offset, Op, Rule, StrFlags, TestType,
    Value,
};
use regex::bytes::RegexBuilder;
use std::collections::HashMap;

/// A line that could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

/// The rules, named subroutines and warnings of one magic file.
pub struct Parsed {
    pub rules: Vec<Rule>,
    pub names: HashMap<String, Vec<Entry>>,
    pub warnings: Vec<String>,
}

/// Parse a magic file. Lines that cannot be parsed are skipped (with their
/// continuations) and reported in `warnings`.
pub fn parse(text: &str, source: &str) -> Parsed {
    let mut groups: Vec<(Vec<Entry>, Option<TypeHint>)> = Vec::new();
    let mut warnings = Vec::new();
    // Set when a top-level line failed, so its continuations are dropped.
    let mut skipping = false;
    // Level of a continuation that failed, so its children are dropped.
    let mut skip_below: Option<usize> = None;

    for (i, raw) in text.lines().enumerate() {
        let line_no = i + 1;
        let line = raw.trim_end_matches('\r');
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("!:") {
            if skipping || skip_below.is_some() {
                continue;
            }
            if let Some((entries, hint)) = groups.last_mut()
                && let Some(last) = entries.last_mut()
            {
                apply_directive(last, hint, rest);
            }
            continue;
        }
        let level = line.bytes().take_while(|&b| b == b'>').count();
        if level == 0 {
            skipping = false;
            skip_below = None;
        } else if skipping {
            continue;
        } else if let Some(l) = skip_below {
            if level > l {
                continue;
            }
            skip_below = None;
        }
        match parse_line(&line[level..], level, line_no) {
            Ok((entry, hint)) => {
                if level == 0 {
                    groups.push((vec![entry], hint));
                } else if let Some((entries, _)) = groups.last_mut() {
                    let prev = entries.last().map(|e| e.level).unwrap_or(0);
                    if level > prev + 1 {
                        warnings.push(format!(
                            "{source}:{line_no}: continuation level {level} skips a level"
                        ));
                    }
                    entries.push(entry);
                } else {
                    warnings.push(format!(
                        "{source}:{line_no}: continuation without a top-level line"
                    ));
                }
            }
            Err(msg) => {
                warnings.push(format!("{source}:{line_no}: {msg}"));
                if level == 0 {
                    skipping = true;
                } else {
                    skip_below = Some(level);
                }
            }
        }
    }

    let mut rules = Vec::new();
    let mut names = HashMap::new();
    for (entries, hint) in groups {
        if let Kind::Name(n) = &entries[0].kind {
            names.insert(n.clone(), entries);
            continue;
        }
        let test_type = match hint {
            Some(TypeHint::Text | TypeHint::TextStrength(..)) => TestType::Text,
            _ => TestType::Binary,
        };
        let strength = strength(&entries[0], hint);
        rules.push(Rule {
            entries,
            strength,
            test_type,
            source: source.to_string(),
        });
    }
    Parsed {
        rules,
        names,
        warnings,
    }
}

/// Explicit /t or /b, and a !:strength adjustment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TypeHint {
    Text,
    Binary,
    Strength(char, i32),
    TextStrength(char, i32),
}

fn apply_directive(e: &mut Entry, hint: &mut Option<TypeHint>, rest: &str) {
    let rest = rest.trim();
    let (key, val) = rest
        .split_once(|c: char| c.is_whitespace())
        .map(|(k, v)| (k, v.trim()))
        .unwrap_or((rest, ""));
    match key {
        "mime" => e.mime = Some(val.to_string()),
        "ext" => e.ext = Some(val.to_string()),
        "strength" => {
            let v: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            let mut chars = v.chars();
            if let Some(op) = chars.next()
                && let Ok(n) = chars.as_str().parse::<i32>()
                && e.level == 0
            {
                *hint = Some(match hint {
                    Some(TypeHint::Text) | Some(TypeHint::TextStrength(..)) => {
                        TypeHint::TextStrength(op, n)
                    }
                    _ => TypeHint::Strength(op, n),
                });
            }
        }
        _ => {}
    }
}

fn strength(e: &Entry, hint: Option<TypeHint>) -> i32 {
    const MULT: i32 = 10;
    let mut val = 2 * MULT;
    match &e.kind {
        Kind::Num { size, .. } => val += *size as i32 * MULT,
        Kind::Str | Kind::PStr { .. } => {
            if let Value::Bytes(b) = &e.value {
                val += b.len() as i32 * MULT;
            }
        }
        Kind::Search { .. } => {
            if let Value::Bytes(b) = &e.value
                && !b.is_empty()
            {
                let n = b.len() as i32;
                val += n * (MULT / n).max(1);
            }
        }
        Kind::Regex { .. } => {
            if let Value::Regex(r) = &e.value {
                let n = r
                    .as_str()
                    .chars()
                    .filter(|c| !"^$.[]()*+?{}|\\".contains(*c))
                    .count() as i32;
                if n > 0 {
                    val += n * (MULT / n).max(1);
                }
            }
        }
        Kind::Default | Kind::Clear | Kind::Name(_) | Kind::Use(_) => val = 0,
    }
    match e.op {
        Op::Any | Op::Ne => val = 0,
        Op::Eq => val += MULT,
        Op::Lt | Op::Gt => val -= 2 * MULT,
        Op::And | Op::Xor => val -= MULT,
        Op::Not => {}
    }
    if let Some(TypeHint::Strength(op, n) | TypeHint::TextStrength(op, n)) = hint {
        val = match op {
            '+' => val + n,
            '-' => val - n,
            '*' => val * n,
            '/' if n != 0 => val / n,
            _ => val,
        };
    }
    val.max(1)
}

/// Split off the next whitespace-delimited token, honoring backslash escapes.
fn token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => i += 2,
            b' ' | b'\t' => break,
            _ => i += 1,
        }
    }
    let i = i.min(bytes.len());
    (&s[..i], &s[i..])
}

fn parse_line(s: &str, level: usize, line: usize) -> Result<(Entry, Option<TypeHint>), String> {
    let (off_tok, rest) = token(s);
    let (type_tok, rest) = token(rest);
    if off_tok.is_empty() || type_tok.is_empty() {
        return Err("missing offset or type".into());
    }
    let offset = parse_offset(off_tok)?;
    let (kind, mask, flags, hint) = parse_type(type_tok)?;

    // The test: for numbers the operator may be separated by a space.
    let rest = rest.trim_start();
    let (test_tok, rest) = match kind {
        Kind::Num { .. } => {
            let (t, r) = token(rest);
            if matches!(t, "=" | "!" | "<" | ">" | "&" | "^" | "~") {
                let (v, r2) = token(r);
                (format!("{t}{v}"), r2)
            } else {
                (t.to_string(), r)
            }
        }
        Kind::Default | Kind::Clear => {
            // The test is optional ("x" by convention).
            let (t, r) = token(rest);
            if t == "x" {
                (t.to_string(), r)
            } else {
                ("x".to_string(), rest)
            }
        }
        _ => {
            let (t, r) = token(rest);
            (t.to_string(), r)
        }
    };
    let message = rest.trim_start_matches([' ', '\t']).trim_end().to_string();

    let (op, value) = match &kind {
        Kind::Num { .. } => parse_num_test(&test_tok)?,
        Kind::Default | Kind::Clear => (Op::Any, Value::Num(0)),
        Kind::Name(_) | Kind::Use(_) => (Op::Any, Value::Bytes(Vec::new())),
        Kind::Regex { .. } => {
            if test_tok == "x" {
                (Op::Any, Value::Bytes(Vec::new()))
            } else {
                let (op, pat) = split_str_op(&test_tok);
                let pat = regex_source(pat);
                let re = RegexBuilder::new(&pat)
                    .multi_line(true)
                    .case_insensitive(flags.lower || flags.upper)
                    .unicode(false)
                    .size_limit(1 << 20)
                    .build()
                    .map_err(|e| format!("bad regex: {e}"))?;
                (op, Value::Regex(Box::new(re)))
            }
        }
        _ => {
            if test_tok == "x" {
                (Op::Any, Value::Bytes(Vec::new()))
            } else {
                let (op, pat) = split_str_op(&test_tok);
                (op, Value::Bytes(unescape(pat)))
            }
        }
    };

    let kind = match kind {
        Kind::Name(_) => Kind::Name(test_tok.clone()),
        Kind::Use(_) => Kind::Use(test_tok.trim_start_matches('^').to_string()),
        k => k,
    };

    Ok((
        Entry {
            level,
            offset,
            kind,
            mask,
            op,
            value,
            flags,
            message,
            mime: None,
            ext: None,
            line,
        },
        hint,
    ))
}

fn split_str_op(t: &str) -> (Op, &str) {
    match t.as_bytes().first() {
        Some(b'=') => (Op::Eq, &t[1..]),
        Some(b'!') => (Op::Ne, &t[1..]),
        Some(b'<') => (Op::Lt, &t[1..]),
        Some(b'>') => (Op::Gt, &t[1..]),
        _ => (Op::Eq, t),
    }
}

/// A regex value from a magic file: `\ ` is a space, and a leading `\^`,
/// `\<` (and the other operator characters) are literal; other escapes are
/// left for the regex engine.
fn regex_source(t: &str) -> String {
    let t = t
        .strip_prefix('\\')
        .filter(|r| r.starts_with(['^', '<', '>', '=', '!', '&', '~']))
        .unwrap_or(t);
    let mut out = String::with_capacity(t.len());
    let mut chars = t.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(' ') => out.push(' '),
                Some('t') => out.push('\t'),
                Some(n) => {
                    out.push('\\');
                    out.push(n);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Expand the escapes of a string value.
pub fn unescape(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            out.push(b[i]);
            i += 1;
            continue;
        }
        i += 1;
        let c = b[i];
        i += 1;
        match c {
            b'n' => out.push(b'\n'),
            b'r' => out.push(b'\r'),
            b't' => out.push(b'\t'),
            b'a' => out.push(7),
            b'b' => out.push(8),
            b'f' => out.push(12),
            b'v' => out.push(11),
            b'e' => out.push(27),
            b'x' => {
                let mut v = 0u32;
                let mut n = 0;
                while n < 2 && i < b.len() && b[i].is_ascii_hexdigit() {
                    v = v * 16 + (b[i] as char).to_digit(16).unwrap_or(0);
                    i += 1;
                    n += 1;
                }
                if n == 0 {
                    out.push(b'x');
                } else {
                    out.push(v as u8);
                }
            }
            b'0'..=b'7' => {
                let mut v = (c - b'0') as u32;
                let mut n = 1;
                while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                    v = v * 8 + (b[i] - b'0') as u32;
                    i += 1;
                    n += 1;
                }
                out.push(v as u8);
            }
            other => out.push(other),
        }
    }
    out
}

/// Parse an integer in C syntax (decimal, 0x hex, 0 octal), with an optional
/// sign and an ignored L/U suffix.
pub fn parse_int(s: &str) -> Option<i64> {
    let s = s.trim().trim_end_matches(['L', 'l', 'U', 'u']);
    let (neg, s) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()?
    } else if s.len() > 1 && s.starts_with('0') {
        u64::from_str_radix(&s[1..], 8).ok()?
    } else {
        s.parse::<u64>().ok()?
    } as i64;
    Some(if neg { v.wrapping_neg() } else { v })
}

fn parse_num_test(t: &str) -> Result<(Op, Value), String> {
    if t == "x" {
        return Ok((Op::Any, Value::Num(0)));
    }
    let (op, rest) = match t.as_bytes().first() {
        Some(b'=') => (Op::Eq, &t[1..]),
        Some(b'!') => (Op::Ne, &t[1..]),
        Some(b'<') => (Op::Lt, &t[1..]),
        Some(b'>') => (Op::Gt, &t[1..]),
        Some(b'&') => (Op::And, &t[1..]),
        Some(b'^') => (Op::Xor, &t[1..]),
        Some(b'~') => (Op::Not, &t[1..]),
        _ => (Op::Eq, t),
    };
    let v = parse_int(rest).ok_or_else(|| format!("bad number `{t}`"))?;
    Ok((op, Value::Num(v as u64)))
}

fn parse_offset(t: &str) -> Result<Offset, String> {
    let bad = || format!("bad offset `{t}`");
    if let Some(rest) = t.strip_prefix('&') {
        if rest.starts_with('(') {
            let ind = parse_indirect(rest).ok_or_else(bad)?;
            return Ok(Offset::Indirect {
                ind: Box::new(ind),
                relative: true,
            });
        }
        return Ok(Offset::Rel(parse_int(rest).ok_or_else(bad)?));
    }
    if t.starts_with('(') {
        let ind = parse_indirect(t).ok_or_else(bad)?;
        return Ok(Offset::Indirect {
            ind: Box::new(ind),
            relative: false,
        });
    }
    Ok(Offset::Abs(parse_int(t).ok_or_else(bad)?))
}

/// `(base[.,]t[op adj])` where adj is a number or `(number)`.
fn parse_indirect(t: &str) -> Option<Indirect> {
    let inner = t.strip_prefix('(')?.strip_suffix(')')?;
    let (base_relative, inner) = match inner.strip_prefix('&') {
        Some(r) => (true, r),
        None => (false, inner),
    };
    // The base ends at '.' or ',' or an operator after the first char.
    let bytes = inner.as_bytes();
    let mut end = 0;
    while end < bytes.len() {
        let c = bytes[end] as char;
        if c == '.' || c == ',' || (end > 0 && "+-*/%&|^".contains(c)) {
            break;
        }
        end += 1;
    }
    let base = parse_int(&inner[..end])?;
    let mut rest = &inner[end..];
    let (mut size, mut endian, mut signed) = (4u8, Endian::Little, false);
    if let Some(r) = rest.strip_prefix('.').or_else(|| rest.strip_prefix(',')) {
        signed = rest.starts_with(',');
        let c = r.chars().next()?;
        (size, endian) = match c {
            'b' | 'B' | 'c' | 'C' => (1, Endian::Little),
            's' | 'h' => (2, Endian::Little),
            'S' | 'H' => (2, Endian::Big),
            'l' => (4, Endian::Little),
            'L' => (4, Endian::Big),
            'm' => (4, Endian::Middle),
            'q' => (8, Endian::Little),
            'Q' => (8, Endian::Big),
            _ => return None,
        };
        rest = &r[1..];
    }
    let adjust = if rest.is_empty() {
        None
    } else {
        let op = MaskOp::from_char(rest.chars().next()?)?;
        let v = &rest[1..];
        let adj = if let Some(n) = v.strip_prefix('(').and_then(|v| v.strip_suffix(')')) {
            Adjust::Read(parse_int(n)?)
        } else {
            Adjust::Const(parse_int(v)?)
        };
        Some((op, adj))
    };
    Some(Indirect {
        base,
        base_relative,
        size,
        endian,
        signed,
        adjust,
    })
}

type TypeParts = (Kind, Option<(MaskOp, i64)>, StrFlags, Option<TypeHint>);

fn parse_type(t: &str) -> Result<TypeParts, String> {
    // Split the name from its modifiers: /flags for strings, &mask for numbers.
    let name_end = t
        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .unwrap_or(t.len());
    let name = &t[..name_end];
    let modifiers = &t[name_end..];
    let unsigned = name.starts_with('u') && name != "use";
    let base = if unsigned { &name[1..] } else { name };

    let num = |size: u8, endian: Endian, style: NumStyle| Kind::Num {
        size,
        endian,
        signed: !unsigned,
        style,
    };
    use Endian::{Big as B, Little as L, Middle as M};
    use NumStyle::{Date as D, Plain as P, WinDate as W};
    let kind = match base {
        "byte" => num(1, L, P),
        "short" | "leshort" => num(2, L, P),
        "beshort" => num(2, B, P),
        "long" | "lelong" => num(4, L, P),
        "belong" => num(4, B, P),
        "melong" => num(4, M, P),
        "quad" | "lequad" => num(8, L, P),
        "bequad" => num(8, B, P),
        "date" | "ldate" | "ledate" | "leldate" => num(4, L, D),
        "bedate" | "beldate" => num(4, B, D),
        "medate" | "meldate" => num(4, M, D),
        "qdate" | "qldate" | "leqdate" | "leqldate" => num(8, L, D),
        "beqdate" | "beqldate" => num(8, B, D),
        "qwdate" | "leqwdate" => num(8, L, W),
        "beqwdate" => num(8, B, W),
        "string" => Kind::Str,
        "pstring" => Kind::PStr { size: 1, endian: L },
        "search" => Kind::Search { range: 0 },
        "regex" => Kind::Regex {
            range: 0,
            lines: false,
            start: false,
        },
        "default" => Kind::Default,
        "clear" => Kind::Clear,
        "name" => Kind::Name(String::new()),
        "use" => Kind::Use(String::new()),
        _ => return Err(format!("unsupported type `{name}`")),
    };

    let mut flags = StrFlags::default();
    let mut hint = None;
    let mut mask = None;
    let mut kind = kind;
    match &mut kind {
        Kind::Num { .. } => {
            if !modifiers.is_empty() {
                let op = modifiers
                    .chars()
                    .next()
                    .and_then(MaskOp::from_char)
                    .ok_or_else(|| format!("bad type modifier `{t}`"))?;
                let v = parse_int(&modifiers[1..]).ok_or_else(|| format!("bad mask `{t}`"))?;
                mask = Some((op, v));
            }
        }
        Kind::Str | Kind::PStr { .. } | Kind::Search { .. } | Kind::Regex { .. } => {
            for part in modifiers.split('/').filter(|p| !p.is_empty()) {
                let digits: String = part.chars().take_while(|c| c.is_ascii_digit()).collect();
                let letters = &part[digits.len()..];
                if !digits.is_empty() {
                    let n: usize = digits.parse().map_err(|_| format!("bad range `{t}`"))?;
                    match &mut kind {
                        Kind::Search { range } => *range = n,
                        Kind::Regex { range, .. } => *range = n,
                        _ => {}
                    }
                }
                for c in letters.chars() {
                    match (c, &mut kind) {
                        ('c', _) => flags.lower = true,
                        ('C', _) => flags.upper = true,
                        ('w', _) => flags.opt_space = true,
                        ('W', _) => flags.compact_space = true,
                        ('T', _) => flags.trim = true,
                        ('f', _) => flags.full_word = true,
                        ('t', _) => hint = Some(TypeHint::Text),
                        ('b', _) => hint = Some(TypeHint::Binary),
                        ('l', Kind::Regex { lines, .. }) => *lines = true,
                        ('s', Kind::Regex { start, .. }) => *start = true,
                        ('s', _) => {}
                        ('B', Kind::PStr { size, .. }) => *size = 1,
                        ('H', Kind::PStr { size, endian }) => (*size, *endian) = (2, B),
                        ('h', Kind::PStr { size, endian }) => (*size, *endian) = (2, L),
                        ('L', Kind::PStr { size, endian }) => (*size, *endian) = (4, B),
                        ('l', Kind::PStr { size, endian }) => (*size, *endian) = (4, L),
                        ('J', _) => {}
                        _ => return Err(format!("unknown string flag `{c}` in `{t}`")),
                    }
                }
            }
        }
        _ => {}
    }
    if let Kind::Search { range } = &mut kind
        && *range == 0
    {
        *range = 1;
    }
    if let Kind::Regex { range, lines, .. } = &mut kind
        && *range == 0
    {
        *range = 8192;
        *lines = false;
    }
    Ok((kind, mask, flags, hint))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers() {
        assert_eq!(parse_int("0x1F"), Some(31));
        assert_eq!(parse_int("017"), Some(15));
        assert_eq!(parse_int("-4"), Some(-4));
        assert_eq!(parse_int("10L"), Some(10));
        assert_eq!(parse_int("0"), Some(0));
        assert_eq!(parse_int("zz"), None);
        assert_eq!(parse_int(""), None);
    }

    #[test]
    fn escapes() {
        assert_eq!(unescape(r"a\ b\x41\0\101\n\\"), b"a bA\0A\n\\");
        assert_eq!(unescape(r"\xg"), b"xg");
        assert_eq!(unescape("end\\"), b"end\\");
    }

    #[test]
    fn offsets() {
        assert!(matches!(parse_offset("16").unwrap(), Offset::Abs(16)));
        assert!(matches!(parse_offset("-4").unwrap(), Offset::Abs(-4)));
        assert!(matches!(parse_offset("&2").unwrap(), Offset::Rel(2)));
        match parse_offset("(0x3c.l+4)").unwrap() {
            Offset::Indirect { ind, relative } => {
                assert!(!relative);
                assert_eq!(ind.base, 0x3c);
                assert_eq!(ind.size, 4);
                assert!(matches!(ind.adjust, Some((MaskOp::Add, Adjust::Const(4)))));
            }
            o => panic!("{o:?}"),
        }
        match parse_offset("&(&4.S*(8))").unwrap() {
            Offset::Indirect { ind, relative } => {
                assert!(relative && ind.base_relative);
                assert_eq!(ind.endian, Endian::Big);
                assert!(matches!(ind.adjust, Some((MaskOp::Mul, Adjust::Read(8)))));
            }
            o => panic!("{o:?}"),
        }
        assert!(parse_offset("(4.z)").is_err());
        assert!(parse_offset("abc").is_err());
    }

    #[test]
    fn lines_and_directives() {
        let p = parse(
            "# comment\n\n0\tstring\t\\x89PNG\tPNG image\n!:mime image/png\n!:ext png\n>16\tbelong\tx\t\\b, %d x\n>>20\tbelong&0xff\t>0\t%d\n0\tbogus\tx\tskip me\n>1\tbyte\tx\tand me\n0\tsearch/64/c\tfoo\tFoo\n!:strength +5\n0\tstring/t\tbar\tBar text\n0 name sub\n>0 byte 1 one\n0 regex/2l \\^abc Abc\n",
            "test",
        );
        assert_eq!(p.rules.len(), 4);
        assert_eq!(p.warnings.len(), 1, "{:?}", p.warnings);
        let png = p.rules.iter().find(|r| r.line() == 3).unwrap();
        assert_eq!(png.entries.len(), 3);
        assert_eq!(png.entries[0].mime.as_deref(), Some("image/png"));
        assert_eq!(png.entries[0].ext.as_deref(), Some("png"));
        assert_eq!(png.entries[2].mask, Some((MaskOp::And, 0xff)));
        assert_eq!(png.entries[2].op, Op::Gt);
        let foo = p.rules.iter().find(|r| r.line() == 10).unwrap();
        assert!(matches!(foo.entries[0].kind, Kind::Search { range: 64 }));
        assert!(foo.entries[0].flags.lower);
        let bar = p.rules.iter().find(|r| r.line() == 12).unwrap();
        assert_eq!(bar.test_type, TestType::Text);
        assert!(p.names.contains_key("sub"));
        let re = p.rules.iter().find(|r| r.line() == 15).unwrap();
        assert!(matches!(
            re.entries[0].kind,
            Kind::Regex {
                range: 2,
                lines: true,
                ..
            }
        ));
    }

    #[test]
    fn spaced_operators_and_bad_values() {
        let p = parse("0 byte > 3 big\n0 belong =zz bad\n0 regex [ bad\n", "t");
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.rules[0].entries[0].op, Op::Gt);
        assert_eq!(p.warnings.len(), 2);
    }

    #[test]
    fn strength_orders_rules() {
        let p = parse(
            "0 byte x any\n0 string ABCDEFGH long\n0 belong >1 cmp\n0 search/10 abc s\n0 byte&1 &1 bits\n0 default x d\n0 regex ab r\n0 string a a\n!:strength *2\n",
            "t",
        );
        let s: HashMap<String, i32> = p
            .rules
            .iter()
            .map(|r| (r.entries[0].message.clone(), r.strength))
            .collect();
        assert_eq!(s["any"], 1);
        assert!(s["long"] > s["cmp"]);
        assert_eq!(s["a"], 2 * (20 + 10 + 10));
        assert!(s["s"] > 1 && s["r"] > 1 && s["bits"] > 1);
    }

    #[test]
    fn continuation_errors_are_skipped() {
        let p = parse(">0 byte 1 orphan\n0 byte 1 top\n>>>1 byte 2 deep\n", "t");
        assert_eq!(p.rules.len(), 1);
        assert_eq!(p.warnings.len(), 2);
        let p = parse(
            "0 byte 1 top\n>1 nope 2 bad\n>>2 byte 3 child\n>1 byte 4 ok\n",
            "t",
        );
        assert_eq!(p.rules[0].entries.len(), 2);
    }
}
