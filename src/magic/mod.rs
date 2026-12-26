//! A subset of the magic(5) rule language: parsing text magic files and
//! evaluating them against an [`Input`](crate::input::Input).
//!
//! Supported: numeric types (byte, short, long, quad in native, le and be
//! forms, unsigned with a u prefix, with masks), date types, string,
//! pstring, search, regex, default, clear, name/use, indirect offsets,
//! relative offsets (&N), offsets from the end (-N), the =, !, <, >, &, ^, ~
//! and x tests, !:mime, !:ext and !:strength. Unsupported types make the
//! parser skip that line with a warning, so newer magic files still load.

mod eval;
pub mod format;
mod parse;

pub use eval::{Match, Phase, evaluate_all};
pub use parse::{ParseError, parse};

use regex::bytes::Regex;
use std::collections::HashMap;

/// Byte order of a numeric field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Endian {
    Little,
    Big,
    /// PDP-11 middle-endian (melong), used by a few old formats.
    Middle,
}

/// How a numeric value is shown in a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumStyle {
    Plain,
    /// Seconds since the epoch, printed as UTC.
    Date,
    /// Windows FILETIME (100 ns ticks since 1601), printed as UTC.
    WinDate,
}

/// The type field of a magic line.
#[derive(Clone, Debug)]
pub enum Kind {
    Num {
        size: u8,
        endian: Endian,
        signed: bool,
        style: NumStyle,
    },
    Str,
    /// A string with a length prefix of `size` bytes.
    PStr {
        size: u8,
        endian: Endian,
    },
    Search {
        range: usize,
    },
    Regex {
        range: usize,
        lines: bool,
        start: bool,
    },
    Default,
    Clear,
    Name(String),
    Use(String),
}

impl Kind {
    pub fn is_string(&self) -> bool {
        matches!(
            self,
            Kind::Str | Kind::PStr { .. } | Kind::Search { .. } | Kind::Regex { .. }
        )
    }
}

/// String test flags (/c, /C, /w, /W, /T, /f).
#[derive(Clone, Copy, Debug, Default)]
pub struct StrFlags {
    /// Lowercase letters in the pattern match either case.
    pub lower: bool,
    /// Uppercase letters in the pattern match either case.
    pub upper: bool,
    /// Whitespace in the pattern is optional in the data.
    pub opt_space: bool,
    /// Whitespace in the pattern matches one or more in the data.
    pub compact_space: bool,
    /// Trim whitespace from the printed value.
    pub trim: bool,
    /// The match must end at a word boundary.
    pub full_word: bool,
}

/// Numeric comparison.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Gt,
    /// All bits of the value set.
    And,
    /// All bits of the value clear.
    Xor,
    /// Equal to the bitwise negation of the value.
    Not,
    /// Matches anything (x).
    Any,
}

/// Arithmetic applied to a value before the test (`long&0xff`, `byte+1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaskOp {
    And,
    Or,
    Xor,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

impl MaskOp {
    fn from_char(c: char) -> Option<Self> {
        Some(match c {
            '&' => Self::And,
            '|' => Self::Or,
            '^' => Self::Xor,
            '+' => Self::Add,
            '-' => Self::Sub,
            '*' => Self::Mul,
            '/' => Self::Div,
            '%' => Self::Mod,
            _ => return None,
        })
    }

    pub fn apply(self, a: i64, b: i64) -> i64 {
        match self {
            Self::And => a & b,
            Self::Or => a | b,
            Self::Xor => a ^ b,
            Self::Add => a.wrapping_add(b),
            Self::Sub => a.wrapping_sub(b),
            Self::Mul => a.wrapping_mul(b),
            Self::Div => a.checked_div(b).unwrap_or(0),
            Self::Mod => a.checked_rem(b).unwrap_or(0),
        }
    }
}

/// The value a test compares against.
#[derive(Clone, Debug)]
pub enum Value {
    Num(u64),
    Bytes(Vec<u8>),
    Regex(Box<Regex>),
}

/// An indirect offset: read a value at `base` and adjust it.
#[derive(Clone, Debug)]
pub struct Indirect {
    pub base: i64,
    pub base_relative: bool,
    pub size: u8,
    pub endian: Endian,
    pub signed: bool,
    pub adjust: Option<(MaskOp, Adjust)>,
}

/// The adjustment of an indirect offset: a constant or another read.
#[derive(Clone, Debug)]
pub enum Adjust {
    Const(i64),
    /// `(base.l+(N))`: the value read at N.
    Read(i64),
}

/// Where a test reads.
#[derive(Clone, Debug)]
pub enum Offset {
    /// From the start, or from the end when negative.
    Abs(i64),
    /// From the end of the parent match (`&N`).
    Rel(i64),
    Indirect {
        ind: Box<Indirect>,
        /// `&(...)`: added to the end of the parent match.
        relative: bool,
    },
}

/// One line of a magic file.
#[derive(Clone, Debug)]
pub struct Entry {
    pub level: usize,
    pub offset: Offset,
    pub kind: Kind,
    pub mask: Option<(MaskOp, i64)>,
    pub op: Op,
    pub value: Value,
    pub flags: StrFlags,
    pub message: String,
    pub mime: Option<String>,
    pub ext: Option<String>,
    pub line: usize,
}

/// Which phase a rule runs in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TestType {
    /// Run on every file; the message is printed as is.
    Binary,
    /// Run only on text; the message is followed by the encoding.
    Text,
}

/// A top-level entry with its continuation lines.
#[derive(Clone, Debug)]
pub struct Rule {
    pub entries: Vec<Entry>,
    pub strength: i32,
    pub test_type: TestType,
    pub source: String,
}

impl Rule {
    pub fn line(&self) -> usize {
        self.entries.first().map(|e| e.line).unwrap_or(0)
    }

    /// The description of the top-level line and its mime type, for -l.
    pub fn summary(&self) -> (String, String) {
        let e = &self.entries[0];
        (
            e.message.trim_start_matches("\\b").to_string(),
            e.mime.clone().unwrap_or_default(),
        )
    }
}

/// A set of rules loaded from one or more magic files.
#[derive(Clone, Debug, Default)]
pub struct Magic {
    pub rules: Vec<Rule>,
    pub names: HashMap<String, Vec<Entry>>,
    pub warnings: Vec<String>,
}

impl Magic {
    /// Add the rules of a magic file.
    pub fn load(&mut self, text: &str, source: &str) {
        let parsed = parse(text, source);
        self.warnings.extend(parsed.warnings);
        self.names.extend(parsed.names);
        self.rules.extend(parsed.rules);
        self.rules.sort_by_key(|a| std::cmp::Reverse(a.strength));
    }

    /// Rules of one phase, strongest first.
    pub fn rules(&self, t: TestType) -> impl Iterator<Item = &Rule> {
        self.rules.iter().filter(move |r| r.test_type == t)
    }

    /// The strongest matching rule of a phase, or all of them for -k.
    pub fn evaluate(&self, input: &crate::input::Input, phase: Phase, all: bool) -> Vec<Match> {
        eval::evaluate(self, input, phase, all)
    }
}
