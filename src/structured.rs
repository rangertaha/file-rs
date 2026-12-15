//! JSON and CSV checks, run on text before the magic rules.

/// Nesting deeper than this is not taken as JSON.
const MAX_DEPTH: usize = 256;

/// What [`json`] found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Json {
    /// One object or array.
    Document,
    /// Several values, one per line (NDJSON).
    Lines,
}

/// Whether `b` is a JSON object or array (or newline-delimited values with
/// at least one of them).
pub fn json(b: &[u8]) -> Option<Json> {
    let mut p = Parser { b, i: 0 };
    p.ws();
    if !matches!(p.peek(), Some(b'{' | b'[')) {
        return None;
    }
    let mut values = 0;
    loop {
        p.value(0)?;
        values += 1;
        // Values after the first must start on a new line.
        let before = p.i;
        p.ws();
        if p.i == b.len() {
            break;
        }
        if !b[before..p.i].contains(&b'\n') {
            return None;
        }
    }
    Some(if values == 1 {
        Json::Document
    } else {
        Json::Lines
    })
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) -> Option<()> {
        (self.peek()? == c).then(|| self.i += 1)
    }

    fn lit(&mut self, s: &[u8]) -> Option<()> {
        if self.b.get(self.i..self.i + s.len())? == s {
            self.i += s.len();
            Some(())
        } else {
            None
        }
    }

    fn value(&mut self, depth: usize) -> Option<()> {
        if depth > MAX_DEPTH {
            return None;
        }
        self.ws();
        match self.peek()? {
            b'{' => {
                self.i += 1;
                self.ws();
                if self.eat(b'}').is_some() {
                    return Some(());
                }
                loop {
                    self.ws();
                    self.string()?;
                    self.ws();
                    self.eat(b':')?;
                    self.value(depth + 1)?;
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b'}' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                if self.eat(b']').is_some() {
                    return Some(());
                }
                loop {
                    self.value(depth + 1)?;
                    self.ws();
                    match self.peek()? {
                        b',' => self.i += 1,
                        b']' => {
                            self.i += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'"' => self.string(),
            b't' => self.lit(b"true"),
            b'f' => self.lit(b"false"),
            b'n' => self.lit(b"null"),
            _ => self.number(),
        }
    }

    fn string(&mut self) -> Option<()> {
        self.eat(b'"')?;
        loop {
            match self.peek()? {
                b'"' => {
                    self.i += 1;
                    return Some(());
                }
                b'\\' => {
                    self.i += 1;
                    match self.peek()? {
                        b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => self.i += 1,
                        b'u' => {
                            let hex = self.b.get(self.i + 1..self.i + 5)?;
                            if !hex.iter().all(u8::is_ascii_hexdigit) {
                                return None;
                            }
                            self.i += 5;
                        }
                        _ => return None,
                    }
                }
                c if c < 0x20 => return None,
                _ => self.i += 1,
            }
        }
    }

    fn number(&mut self) -> Option<()> {
        let start = self.i;
        let _ = self.eat(b'-');
        let digits = |p: &mut Self| {
            let s = p.i;
            while matches!(p.peek(), Some(b'0'..=b'9')) {
                p.i += 1;
            }
            p.i > s
        };
        if !digits(self) {
            return None;
        }
        if self.eat(b'.').is_some() && !digits(self) {
            return None;
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if !digits(self) {
                return None;
            }
        }
        (self.i > start).then_some(())
    }
}

/// Lines of a CSV file looked at.
const CSV_LINES: usize = 10;

/// Whether `b` looks like CSV: at least two lines with the same number of
/// comma-separated fields, more than one each. Quoted fields may hold commas
/// and line breaks.
pub fn csv(b: &[u8]) -> bool {
    let mut fields = 1usize;
    let mut expected = None;
    let mut lines = 0;
    let mut quoted = false;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if quoted {
            if c == b'"' {
                if b.get(i + 1) == Some(&b'"') {
                    i += 1;
                } else {
                    quoted = false;
                }
            }
        } else {
            match c {
                b'"' => quoted = true,
                b',' => fields += 1,
                b'\n' => {
                    if fields < 2 || expected.is_some_and(|e| e != fields) {
                        return false;
                    }
                    expected = Some(fields);
                    fields = 1;
                    lines += 1;
                    if lines >= CSV_LINES {
                        return true;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    lines >= 2
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_documents() {
        assert_eq!(json(b"{\"a\": 1}\n"), Some(Json::Document));
        assert_eq!(
            json(b" [1, 2.5e-3, true, false, null, \"x\\u00e9\\n\", {}, []]"),
            Some(Json::Document)
        );
        assert_eq!(json(b"{\"a\":1}\n{\"b\":2}\n"), Some(Json::Lines));
        assert_eq!(json(b"{\"a\":1} {\"b\":2}"), None);
        assert_eq!(json(b"1\n"), None);
        assert_eq!(json(b"\"s\""), None);
        assert_eq!(json(b"{\"a\":}"), None);
        assert_eq!(json(b"{\"a\" 1}"), None);
        assert_eq!(json(b"[1,]"), None);
        assert_eq!(json(b"[1 2]"), None);
        assert_eq!(json(b"[\"\\q\"]"), None);
        assert_eq!(json(b"[\"\\u12g4\"]"), None);
        assert_eq!(json(b"[\"a\nb\"]"), None);
        assert_eq!(json(b"[-]"), None);
        assert_eq!(json(b"[1.]"), None);
        assert_eq!(json(b"[1e]"), None);
        assert_eq!(json(b"[tru]"), None);
        assert_eq!(json(b"{"), None);
        assert_eq!(json(b""), None);
    }

    #[test]
    fn json_depth_is_bounded() {
        let deep = "[".repeat(100_000);
        assert_eq!(json(deep.as_bytes()), None);
        let ok = format!("{}{}", "[".repeat(100), "]".repeat(100));
        assert_eq!(json(ok.as_bytes()), Some(Json::Document));
    }

    #[test]
    fn csv_files() {
        assert!(csv(b"a,b,c\n1,2,3\n"));
        assert!(csv(b"a,\"b,c\"\n1,\"2\n3\"\n"));
        assert!(csv(b"a,\"b\"\"c\"\n1,2\n"));
        assert!(!csv(b"a,b\n"));
        assert!(!csv(b"a,b\n1,2,3\n"));
        assert!(!csv(b"a\nb\n"));
        assert!(csv("x,y\n".repeat(20).as_bytes()));
    }
}
