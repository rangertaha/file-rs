//! printf-style formatting of magic messages.

/// The value a message is formatted with.
#[derive(Clone, Debug)]
pub enum Arg<'a> {
    Int { value: i64, signed: bool, size: u8 },
    Str(&'a [u8]),
    Text(String),
}

/// Render `fmt` with `arg` for every conversion. Unknown conversions are
/// copied as they are.
pub fn render(fmt: &str, arg: &Arg) -> String {
    let b = fmt.as_bytes();
    let mut out = String::with_capacity(fmt.len() + 16);
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'%' {
            let start = i;
            while i < b.len() && b[i] != b'%' {
                i += 1;
            }
            out.push_str(&fmt[start..i]);
            continue;
        }
        let start = i;
        i += 1;
        if i < b.len() && b[i] == b'%' {
            out.push('%');
            i += 1;
            continue;
        }
        let mut left = false;
        let mut zero = false;
        let mut alt = false;
        let mut plus = false;
        let mut space = false;
        while i < b.len() {
            match b[i] {
                b'-' => left = true,
                b'0' => zero = true,
                b'#' => alt = true,
                b'+' => plus = true,
                b' ' => space = true,
                _ => break,
            }
            i += 1;
        }
        let mut width = 0usize;
        while i < b.len() && b[i].is_ascii_digit() {
            width = (width * 10 + (b[i] - b'0') as usize).min(256);
            i += 1;
        }
        let mut precision = None;
        if i < b.len() && b[i] == b'.' {
            i += 1;
            let mut p = 0usize;
            while i < b.len() && b[i].is_ascii_digit() {
                p = (p * 10 + (b[i] - b'0') as usize).min(256);
                i += 1;
            }
            precision = Some(p);
        }
        while i < b.len() && matches!(b[i], b'h' | b'l' | b'q' | b'j' | b'z' | b't' | b'L') {
            i += 1;
        }
        let Some(&conv) = b.get(i) else {
            out.push_str(&fmt[start..]);
            break;
        };
        i += 1;
        let body = match conv {
            b'd' | b'i' => {
                let v = int_value(arg, true);
                let mut s = v.unsigned_abs().to_string();
                if let Some(p) = precision {
                    while s.len() < p {
                        s.insert(0, '0');
                    }
                }
                if v < 0 {
                    s.insert(0, '-');
                } else if plus {
                    s.insert(0, '+');
                } else if space {
                    s.insert(0, ' ');
                }
                s
            }
            b'u' => (int_value(arg, false) as u64).to_string(),
            b'x' | b'X' | b'o' => {
                let v = int_value(arg, false) as u64;
                let v = match arg {
                    Arg::Int { size, .. } if *size < 8 => v & ((1u64 << (*size as u32 * 8)) - 1),
                    _ => v,
                };
                let mut s = match conv {
                    b'x' => format!("{v:x}"),
                    b'X' => format!("{v:X}"),
                    _ => format!("{v:o}"),
                };
                if let Some(p) = precision {
                    while s.len() < p {
                        s.insert(0, '0');
                    }
                }
                if alt && v != 0 {
                    s.insert_str(
                        0,
                        match conv {
                            b'x' => "0x",
                            b'X' => "0X",
                            _ => "0",
                        },
                    );
                }
                s
            }
            b'c' => {
                let v = int_value(arg, false) as u8;
                (v as char).to_string()
            }
            b's' => {
                let s = match arg {
                    Arg::Str(s) => printable(s),
                    Arg::Text(t) => t.clone(),
                    Arg::Int { value, signed, .. } => {
                        if *signed {
                            value.to_string()
                        } else {
                            (*value as u64).to_string()
                        }
                    }
                };
                match precision {
                    Some(p) => s.chars().take(p).collect(),
                    None => s,
                }
            }
            b'f' | b'e' | b'g' | b'E' | b'G' => int_value(arg, true).to_string(),
            _ => {
                out.push_str(&fmt[start..i]);
                continue;
            }
        };
        let len = body.chars().count();
        if len >= width {
            out.push_str(&body);
        } else if left {
            out.push_str(&body);
            out.extend(std::iter::repeat_n(' ', width - len));
        } else if zero && conv != b's' && conv != b'c' {
            let (sign, digits) = match body.strip_prefix('-') {
                Some(d) => ("-", d),
                None => ("", body.as_str()),
            };
            out.push_str(sign);
            out.extend(std::iter::repeat_n('0', width - len));
            out.push_str(digits);
        } else {
            out.extend(std::iter::repeat_n(' ', width - len));
            out.push_str(&body);
        }
    }
    out
}

/// Bytes from the file as file(1) prints them: anything but printable ASCII
/// as \ooo.
fn printable(s: &[u8]) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s {
        if (0x20..0x7f).contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("\\{b:03o}"));
        }
    }
    out
}

fn int_value(arg: &Arg, signed_conv: bool) -> i64 {
    match arg {
        Arg::Int {
            value,
            signed,
            size,
        } => {
            if signed_conv && !*signed && *size < 8 {
                // An unsigned field printed with %d stays positive.
                *value & ((1i64 << (*size as u32 * 8)) - 1)
            } else {
                *value
            }
        }
        Arg::Str(s) => s.len() as i64,
        Arg::Text(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn int(v: i64) -> Arg<'static> {
        Arg::Int {
            value: v,
            signed: true,
            size: 4,
        }
    }

    #[test]
    fn numbers() {
        assert_eq!(render("%d x %u", &int(16)), "16 x 16");
        assert_eq!(render("%x %#x %X %o", &int(255)), "ff 0xff FF 377");
        assert_eq!(render("%02x|%5d|%-4d|%05d", &int(7)), "07|    7|7   |00007");
        assert_eq!(render("%d", &int(-3)), "-3");
        assert_eq!(render("%05d", &int(-3)), "-0003");
        assert_eq!(render("%+d % d", &int(3)), "+3  3");
        assert_eq!(render("%lld %ld %hd %.3d", &int(4)), "4 4 4 004");
        assert_eq!(render("%c", &int(65)), "A");
        assert_eq!(render("100%%", &int(0)), "100%");
        assert_eq!(render("%#o", &int(8)), "010");
        assert_eq!(render("%.4x", &int(10)), "000a");
        assert_eq!(render("%f", &int(2)), "2");
        let neg = Arg::Int {
            value: -1,
            signed: true,
            size: 2,
        };
        assert_eq!(render("%x", &neg), "ffff");
        let unsigned = Arg::Int {
            value: -1,
            signed: false,
            size: 1,
        };
        assert_eq!(render("%d", &unsigned), "255");
    }

    #[test]
    fn strings_and_oddities() {
        assert_eq!(render("was \"%s\"", &Arg::Str(b"name")), "was \"name\"");
        assert_eq!(render("%.2s|%-5s|%5s", &Arg::Str(b"abc")), "ab|abc  |  abc");
        assert_eq!(render("%s", &Arg::Text("t".into())), "t");
        assert_eq!(
            render("%s", &Arg::Str("\u{e9}\t".as_bytes())),
            "\\303\\251\\011"
        );
        assert_eq!(render("%s", &int(5)), "5");
        assert_eq!(render("%y and %", &int(1)), "%y and %");
        assert_eq!(render("%d", &Arg::Str(b"ab")), "2");
        assert_eq!(render("%d", &Arg::Text("x".into())), "0");
    }
}
