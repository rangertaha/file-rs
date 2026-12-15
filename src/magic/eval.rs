//! Evaluating magic rules against an input.

use super::format::{Arg, render};
use super::{Adjust, Endian, Entry, Indirect, Kind, Magic, NumStyle, Offset, Op, StrFlags};
use super::{Rule, TestType, Value};
use crate::input::Input;
use crate::util::ctime;

/// Which rules to run: binary rules on everything, text rules on text.
pub type Phase = TestType;

/// A rule that matched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Match {
    pub description: String,
    pub mime: Option<String>,
    pub ext: Option<String>,
    pub strength: i32,
    pub line: usize,
    /// From a text rule: the encoding goes after the description.
    pub text: bool,
}

/// Deepest continuation level and use/indirection nesting allowed.
const MAX_LEVEL: usize = 64;
const MAX_DEPTH: usize = 50;
/// Longest string value read for printing.
const MAX_STRING: usize = 128;

struct State {
    out: String,
    mime: Option<String>,
    ext: Option<String>,
    /// End offset of the last match at each level, for &N offsets.
    end: [u64; MAX_LEVEL + 1],
    /// Whether a line at each level matched since its parent did, for
    /// default and clear.
    matched: [bool; MAX_LEVEL + 1],
}

impl State {
    fn new() -> Self {
        Self {
            out: String::new(),
            mime: None,
            ext: None,
            end: [0; MAX_LEVEL + 1],
            matched: [false; MAX_LEVEL + 1],
        }
    }

    fn print(&mut self, msg: &str) {
        if msg.is_empty() {
            return;
        }
        if let Some(rest) = msg
            .strip_prefix("\\b")
            .or_else(|| msg.strip_prefix('\u{8}'))
        {
            self.out.push_str(rest);
        } else {
            if !self.out.is_empty() {
                self.out.push(' ');
            }
            self.out.push_str(msg);
        }
    }
}

pub fn evaluate(magic: &Magic, input: &Input, phase: Phase, all: bool) -> Vec<Match> {
    let mut found = Vec::new();
    for rule in magic.rules(phase) {
        if let Some(m) = run_rule(magic, rule, input) {
            found.push(m);
            if !all {
                break;
            }
        }
    }
    found
}

/// Binary rules on `input`, then text rules on `text` (when the data is
/// text), each strongest first.
pub fn evaluate_all(magic: &Magic, input: &Input, text: Option<&Input>, all: bool) -> Vec<Match> {
    let mut found = Vec::new();
    let ordered = magic
        .rules(TestType::Binary)
        .chain(magic.rules(TestType::Text));
    for rule in ordered {
        let data = match rule.test_type {
            TestType::Binary => input,
            TestType::Text => match text {
                Some(t) => t,
                None => continue,
            },
        };
        if let Some(m) = run_rule(magic, rule, data) {
            found.push(m);
            if !all {
                break;
            }
        }
    }
    found
}

fn run_rule(magic: &Magic, rule: &Rule, input: &Input) -> Option<Match> {
    let mut st = State::new();
    if !run(magic, &rule.entries, 0, 0, input, &mut st, 0) {
        return None;
    }
    let description = st.out.trim().to_string();
    if description.is_empty() && st.mime.is_none() {
        return None;
    }
    Some(Match {
        description,
        mime: st.mime,
        ext: st.ext,
        strength: rule.strength,
        line: rule.line(),
        text: rule.test_type == TestType::Text,
    })
}

/// Run a top-level line and its continuations. `shift` is added to every
/// level and `base` to every absolute offset (both are 0 except in a named
/// rule called with `use`). Returns whether the top-level line matched.
fn run(
    magic: &Magic,
    entries: &[Entry],
    shift: usize,
    base: u64,
    input: &Input,
    st: &mut State,
    depth: usize,
) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let mut cont = 0usize;
    for (i, e) in entries.iter().enumerate() {
        if i > 0 && e.level == 0 {
            break;
        }
        if e.level > cont {
            continue;
        }
        cont = e.level;
        let lvl = e.level + shift;
        if lvl >= MAX_LEVEL {
            continue;
        }
        let ok = test(magic, e, lvl, base, input, st, depth);
        if ok {
            st.matched[lvl] = true;
            st.matched[lvl + 1] = false;
            cont = e.level + 1;
            if let Some(m) = &e.mime {
                st.mime = Some(m.clone());
            }
            if let Some(x) = &e.ext {
                st.ext = Some(x.clone());
            }
        } else if e.level == 0 {
            return false;
        }
    }
    true
}

fn parent_end(st: &State, lvl: usize, base: u64) -> u64 {
    if lvl == 0 { base } else { st.end[lvl - 1] }
}

fn resolve_offset(off: &Offset, lvl: usize, base: u64, input: &Input, st: &State) -> Option<u64> {
    match off {
        Offset::Abs(n) if *n >= 0 => base.checked_add(*n as u64),
        Offset::Abs(n) => input.size()?.checked_sub(n.unsigned_abs()),
        Offset::Rel(n) => add_signed(parent_end(st, lvl, base), *n),
        Offset::Indirect { ind, relative } => {
            let v = read_indirect(ind, lvl, base, input, st)?;
            let start = if *relative {
                parent_end(st, lvl, base)
            } else {
                base
            };
            add_signed(start, v)
        }
    }
}

fn add_signed(a: u64, n: i64) -> Option<u64> {
    if n >= 0 {
        a.checked_add(n as u64)
    } else {
        a.checked_sub(n.unsigned_abs())
    }
}

fn read_indirect(ind: &Indirect, lvl: usize, base: u64, input: &Input, st: &State) -> Option<i64> {
    let start = if ind.base_relative {
        parent_end(st, lvl, base)
    } else {
        base
    };
    let at = add_signed(start, ind.base)?;
    let v = read_num(input, at, ind.size, ind.endian, ind.signed)?;
    Some(match &ind.adjust {
        None => v,
        Some((op, Adjust::Const(c))) => op.apply(v, *c),
        Some((op, Adjust::Read(n))) => {
            let at = add_signed(base, *n)?;
            let w = read_num(input, at, ind.size, ind.endian, ind.signed)?;
            op.apply(v, w)
        }
    })
}

fn read_num(input: &Input, off: u64, size: u8, endian: Endian, signed: bool) -> Option<i64> {
    let b = input.exact(off, size as usize)?;
    let raw: u64 = match (size, endian) {
        (4, Endian::Middle) => {
            ((b[1] as u64) << 24) | ((b[0] as u64) << 16) | ((b[3] as u64) << 8) | b[2] as u64
        }
        (_, Endian::Big) => b.iter().fold(0u64, |a, &x| (a << 8) | x as u64),
        _ => b.iter().rev().fold(0u64, |a, &x| (a << 8) | x as u64),
    };
    Some(if signed && size < 8 {
        let shift = 64 - size as u32 * 8;
        ((raw << shift) as i64) >> shift
    } else {
        raw as i64
    })
}

fn truncate(v: i64, size: u8) -> u64 {
    if size >= 8 {
        v as u64
    } else {
        (v as u64) & ((1u64 << (size as u32 * 8)) - 1)
    }
}

fn test(
    magic: &Magic,
    e: &Entry,
    lvl: usize,
    base: u64,
    input: &Input,
    st: &mut State,
    depth: usize,
) -> bool {
    match &e.kind {
        Kind::Name(_) => {
            st.end[lvl] = base;
            return true;
        }
        Kind::Clear => {
            st.matched[lvl] = false;
            return false;
        }
        _ => {}
    }
    let Some(off) = resolve_offset(&e.offset, lvl, base, input, st) else {
        return false;
    };
    match &e.kind {
        Kind::Default => {
            if st.matched[lvl] {
                return false;
            }
            st.end[lvl] = off;
            st.print(&render(&e.message, &Arg::Str(b"")));
            true
        }
        Kind::Use(name) => {
            let Some(entries) = magic.names.get(name) else {
                return false;
            };
            st.end[lvl] = off;
            run(magic, entries, lvl, off, input, st, depth + 1);
            st.print(&render(&e.message, &Arg::Str(b"")));
            true
        }
        Kind::Num {
            size,
            endian,
            signed,
            style,
        } => {
            let Some(mut v) = read_num(input, off, *size, *endian, *signed) else {
                return false;
            };
            if let Some((op, m)) = e.mask {
                v = op.apply(v, m);
            }
            let Value::Num(want) = e.value else {
                return false;
            };
            let want = want as i64;
            let (a, b) = (truncate(v, *size), truncate(want, *size));
            let ok = match e.op {
                Op::Any => true,
                Op::Eq => a == b,
                Op::Ne => a != b,
                Op::Lt | Op::Gt => {
                    let ord = if *signed { v.cmp(&want) } else { a.cmp(&b) };
                    if e.op == Op::Lt {
                        ord.is_lt()
                    } else {
                        ord.is_gt()
                    }
                }
                Op::And => a & b == b,
                Op::Xor => a & b == 0,
                Op::Not => a == truncate(!want, *size),
            };
            if !ok {
                return false;
            }
            st.end[lvl] = off + *size as u64;
            let arg = match style {
                NumStyle::Plain => Arg::Int {
                    value: v,
                    signed: *signed,
                    size: *size,
                },
                NumStyle::Date => Arg::Text(ctime(v)),
                NumStyle::WinDate => {
                    Arg::Text(ctime((v as u64 / 10_000_000) as i64 - 11_644_473_600))
                }
            };
            st.print(&render(&e.message, &arg));
            true
        }
        Kind::Str => {
            let Value::Bytes(pat) = &e.value else {
                return false;
            };
            if e.op == Op::Any {
                let Some(data) = input.read_at(off, MAX_STRING) else {
                    return false;
                };
                let s = printable_string(&data, e.flags.trim);
                st.end[lvl] = off + s.len() as u64;
                st.print(&render(&e.message, &Arg::Str(&s)));
                return true;
            }
            let window = input.read_at(off, pat.len().saturating_mul(4).max(MAX_STRING));
            let data: &[u8] = window.as_deref().unwrap_or(&[]);
            let ok = match e.op {
                Op::Eq | Op::Ne => {
                    let m = str_match(data, pat, &e.flags);
                    if let Some(n) = m {
                        st.end[lvl] = off + n as u64;
                    }
                    (m.is_some()) == (e.op == Op::Eq)
                }
                Op::Lt | Op::Gt => {
                    if data.is_empty() {
                        return false;
                    }
                    let n = pat.len().min(data.len());
                    let ord = data[..n].cmp(pat.as_slice());
                    st.end[lvl] = off + n as u64;
                    if e.op == Op::Lt {
                        ord.is_lt()
                    } else {
                        ord.is_gt()
                    }
                }
                _ => false,
            };
            if !ok {
                return false;
            }
            let shown = if e.op == Op::Eq {
                pat.clone()
            } else {
                printable_string(data, e.flags.trim)
            };
            st.print(&render(&e.message, &Arg::Str(&shown)));
            true
        }
        Kind::PStr { size, endian } => {
            let Some(len) = read_num(input, off, *size, *endian, false) else {
                return false;
            };
            let start = off + *size as u64;
            let len = (len as usize).min(MAX_STRING * 2);
            let data = input.read_at(start, len).unwrap_or_default();
            let Value::Bytes(pat) = &e.value else {
                return false;
            };
            let ok = match e.op {
                Op::Any => true,
                Op::Eq => str_match(&data, pat, &e.flags).is_some(),
                Op::Ne => str_match(&data, pat, &e.flags).is_none(),
                Op::Lt => data.as_ref() < pat.as_slice(),
                Op::Gt => data.as_ref() > pat.as_slice(),
                _ => false,
            };
            if !ok {
                return false;
            }
            st.end[lvl] = start + data.len() as u64;
            let shown = printable_string(&data, e.flags.trim);
            st.print(&render(&e.message, &Arg::Str(&shown)));
            true
        }
        Kind::Search { range } => {
            let Value::Bytes(pat) = &e.value else {
                return false;
            };
            if e.op == Op::Any {
                st.end[lvl] = off;
                st.print(&render(&e.message, &Arg::Str(b"")));
                return true;
            }
            let Some(window) = input.read_at(off, range.saturating_add(pat.len() * 2)) else {
                return e.op == Op::Ne;
            };
            let mut hit = None;
            for pos in 0..(*range).min(window.len()) {
                if let Some(n) = str_match(&window[pos..], pat, &e.flags) {
                    hit = Some(pos + n);
                    break;
                }
            }
            if hit.is_some() != (e.op != Op::Ne) {
                return false;
            }
            st.end[lvl] = off + hit.unwrap_or(0) as u64;
            st.print(&render(&e.message, &Arg::Str(pat)));
            true
        }
        Kind::Regex {
            range,
            lines,
            start,
        } => {
            let Value::Regex(re) = &e.value else {
                st.print(&render(&e.message, &Arg::Str(b"")));
                return true;
            };
            let want = if *lines { 1 << 16 } else { *range };
            let Some(window) = input.read_at(off, want) else {
                return e.op == Op::Ne;
            };
            let mut data: &[u8] = &window;
            if *lines {
                let mut n = 0;
                if let Some(p) = data.iter().position(|&c| {
                    if c == b'\n' {
                        n += 1;
                    }
                    n >= *range
                }) {
                    data = &data[..=p];
                }
            }
            let m = re.find(data);
            if m.is_some() != (e.op != Op::Ne) {
                return false;
            }
            let (s, end, text) = match m {
                Some(m) => (m.start(), m.end(), m.as_bytes()),
                None => (0, 0, &b""[..]),
            };
            st.end[lvl] = off + if *start { s } else { end } as u64;
            st.print(&render(&e.message, &Arg::Str(text)));
            true
        }
        Kind::Clear | Kind::Name(_) => unreachable!(),
    }
}

/// The string at the start of `data`, up to a NUL or line break.
fn printable_string(data: &[u8], trim: bool) -> Vec<u8> {
    let end = data
        .iter()
        .position(|&c| c == 0 || c == b'\n' || c == b'\r')
        .unwrap_or(data.len())
        .min(MAX_STRING);
    let s = &data[..end];
    if trim {
        s.trim_ascii().to_vec()
    } else {
        s.to_vec()
    }
}

/// Match `pat` at the start of `data`; returns the number of data bytes used.
fn str_match(data: &[u8], pat: &[u8], flags: &StrFlags) -> Option<usize> {
    let mut di = 0;
    for &p in pat {
        if p == b' ' && (flags.opt_space || flags.compact_space) {
            let start = di;
            while di < data.len() && data[di].is_ascii_whitespace() {
                di += 1;
            }
            if flags.compact_space && di == start {
                return None;
            }
            continue;
        }
        let &d = data.get(di)?;
        let ok = d == p
            || (flags.lower && p.is_ascii_lowercase() && d.to_ascii_lowercase() == p)
            || (flags.upper && p.is_ascii_uppercase() && d.to_ascii_uppercase() == p);
        if !ok {
            return None;
        }
        di += 1;
    }
    if flags.full_word
        && let Some(&next) = data.get(di)
        && (next.is_ascii_alphanumeric() || next == b'_')
    {
        return None;
    }
    Some(di)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn magic(src: &str) -> Magic {
        let mut m = Magic::default();
        m.load(src, "test");
        assert!(m.warnings.is_empty(), "{:?}", m.warnings);
        m
    }

    fn describe(src: &str, data: &[u8]) -> Option<String> {
        let m = magic(src);
        let input = Input::from_bytes(data.to_vec());
        let mut r = m.evaluate(&input, TestType::Binary, false);
        r.extend(m.evaluate(&input, TestType::Text, false));
        r.into_iter().next().map(|m| m.description)
    }

    const PNG: &str = "0 string \\x89PNG\\r\\n\\x1a\\n PNG image data
!:mime image/png
>16 belong x \\b, %d x
>20 belong x %d,
>24 byte x %d-bit
>>25 byte 2 \\b/color RGB,
>>25 byte 6 \\b/color RGBA,
>>25 default x unknown,
>28 byte 0 non-interlaced
>28 byte 1 interlaced
";

    #[test]
    fn png_header() {
        let mut d = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
        d.extend_from_slice(&[0, 0, 0, 16, 0, 0, 0, 32, 8, 6, 0, 0, 0]);
        assert_eq!(
            describe(PNG, &d).unwrap(),
            "PNG image data, 16 x 32, 8-bit/color RGBA, non-interlaced"
        );
        d[25] = 4;
        assert_eq!(
            describe(PNG, &d).unwrap(),
            "PNG image data, 16 x 32, 8-bit unknown, non-interlaced"
        );
        let m = magic(PNG);
        let r = m.evaluate(&Input::from_bytes(d), TestType::Binary, false);
        assert_eq!(r[0].mime.as_deref(), Some("image/png"));
        assert!(describe(PNG, b"\x89PNX").is_none());
    }

    #[test]
    fn numeric_ops() {
        let src = "0 byte 1 one\n>1 beshort <0 neg\n>1 ubeshort >0x8000 big\n>3 byte&0xf0 0x40 masked\n>3 byte &0x41 bits\n>3 byte ^0x02 clear\n>3 byte ~0xbe not\n>3 byte !7 ne\n>4 lelong x %#x\n>4 belong x %u\n>4 melong 0x03040102 pdp\n>8 lequad 5 quad\n";
        let d = [1, 0xff, 0xf0, 0x41, 4, 3, 2, 1, 5, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            describe(src, &d).unwrap(),
            "one neg big masked bits clear not ne 0x1020304 67305985 pdp quad"
        );
    }

    #[test]
    fn strings_search_regex() {
        let src = "0 string/c hello hi\n>&1 string x [%s]\n>0 string >HeLLn gt\n>0 string <HeLLp lt\n>0 string !bye nb\n0 search/16 MARK mark at\n>&0 byte x %c\n0 regex/1l ^[a-z]+=[0-9]+$ kv %s\n0 string/W a\\ b ws\n0 string/w x\\ y opt\n0 string/f word fw\n0 pstring abc pas %s\n";
        assert_eq!(
            describe(src, b"HeLLo world\0").unwrap(),
            "hi [world] gt lt nb"
        );
        assert_eq!(describe(src, b"....MARK!").unwrap(), "mark at !");
        assert_eq!(describe(src, b"key=12\nnext").unwrap(), "kv key=12");
        assert_eq!(describe(src, b"a   b").unwrap(), "ws");
        assert_eq!(describe(src, b"ab"), None);
        assert_eq!(describe(src, b"xy").unwrap(), "opt");
        assert_eq!(describe(src, b"word").unwrap(), "fw");
        assert_eq!(describe(src, b"words"), None);
        assert_eq!(describe(src, b"\x03abc").unwrap(), "pas abc");
    }

    #[test]
    fn offsets_and_names() {
        let src = "0 string MZ dos
>(4.l+6) string PE pe at %s
>-2 beshort 0x5a5a tail
0 name sub
>0 byte 7 seven
>>&0 byte 8 eight
0 string SUB s
>3 use sub
>1 default x always
>1 clear x
>1 default x again
";
        let mut d = b"MZ\0\0\x04\0\0\0\0\0PE\0\0ZZ".to_vec();
        assert_eq!(describe(src, &d).unwrap(), "dos pe at PE tail");
        d.truncate(8);
        assert_eq!(describe(src, &d).unwrap(), "dos");
        assert_eq!(
            describe(src, b"SUB\x07\x08").unwrap(),
            "s seven eight again"
        );
    }

    #[test]
    fn dates_and_backspace() {
        let src = "0 string D d\n>1 ledate x \\b, %s\n>5 beqdate x \\b; %s\n>13 leqwdate x [%s]\n";
        let mut d = b"D".to_vec();
        d.extend_from_slice(&1_700_000_000u32.to_le_bytes());
        d.extend_from_slice(&0u64.to_be_bytes());
        d.extend_from_slice(&116_444_736_000_000_000u64.to_le_bytes());
        assert_eq!(
            describe(src, &d).unwrap(),
            "d, Tue Nov 14 22:13:20 2023; Thu Jan  1 00:00:00 1970 [Thu Jan  1 00:00:00 1970]"
        );
    }

    #[test]
    fn keep_going_and_text_phase() {
        let m = magic("0 string ab first\n0 string a second\n0 string/t a text rule\n");
        let input = Input::from_bytes(b"abc".to_vec());
        let all = m.evaluate(&input, TestType::Binary, true);
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].description, "first");
        let t = m.evaluate(&input, TestType::Text, false);
        assert_eq!(t[0].description, "text rule");
        let both = evaluate_all(&m, &input, Some(&input), true);
        assert_eq!(both.len(), 3);
        assert!(both.iter().any(|m| m.text));
        assert_eq!(evaluate_all(&m, &input, None, true).len(), 2);
    }

    #[test]
    fn deep_use_recursion_stops() {
        let m = magic("0 name loop\n>0 use loop\n0 string L l\n>0 use loop\n");
        let r = m.evaluate(&Input::from_bytes(b"L".to_vec()), TestType::Binary, false);
        assert_eq!(r[0].description, "l");
    }
}
