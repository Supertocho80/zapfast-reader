use std::collections::HashMap;
use std::ffi::{CStr, CString};
use std::hash::Hash;
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

use chrono::NaiveDate;
use regex::Regex;
use unicode_normalization::{UnicodeNormalization, char::canonical_combining_class};

/// Python `str.isspace()` / `\s`: Unicode White_Space plus U+001C..=U+001F.
#[inline]
pub fn is_py_whitespace(c: char) -> bool {
    c.is_whitespace() || matches!(c, '\u{001C}'..='\u{001F}')
}

pub fn py_strip(s: &str) -> &str {
    s.trim_matches(is_py_whitespace)
}

pub fn py_lstrip(s: &str) -> &str {
    s.trim_start_matches(is_py_whitespace)
}

fn jid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"[^\s\x1c-\x1f]+@(?:s\.whatsapp\.net|g\.us|lid|c\.us)").expect("valid JID_RE")
    })
}

fn num_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\+?\d[\d\s\x1c-\x1f-]{7,}\d").expect("valid NUM_RE"))
}

fn safe_name_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Python \w is [\p{L}\p{N}_] (NOT marks).
    RE.get_or_init(|| Regex::new(r"[^\p{L}\p{N}_ .()\[\]-]").expect("valid safe_name regex"))
}

fn nd_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^\p{Nd}+$").expect("valid Nd regex"))
}

/// Redact JIDs and phone numbers before displaying any text.
pub fn clean(text: &str) -> String {
    let step1 = jid_re().replace_all(text, "[redacted]");
    num_re()
        .replace_all(&step1, "[redacted number]")
        .into_owned()
}

/// NFKD, drop chars with canonical_combining_class != 0, lowercase, Python strip.
pub fn norm(text: &str) -> String {
    let stripped: String = text
        .nfkd()
        .filter(|&c| canonical_combining_class(c) == 0)
        .collect();
    let lower = stripped.to_lowercase();
    py_strip(&lower).to_string()
}

/// Python `str.isdigit()` check (non-empty, all Unicode Decimal/Digit characters).
pub fn py_isdigit(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // Check Nd or common superscript/subscript digits (Numeric_Type=Digit).
    if nd_re().is_match(s) {
        return true;
    }
    s.chars().all(|c| {
        c.is_ascii_digit()
            || matches!(
                c,
                '\u{00B2}'
                    | '\u{00B3}'
                    | '\u{00B9}'
                    | '\u{2070}'
                    | '\u{2074}'..='\u{2079}'
                    | '\u{2080}'..='\u{2089}'
                    | '\u{2460}'..='\u{2468}'
                    | '\u{2474}'..='\u{247C}'
                    | '\u{2488}'..='\u{2490}'
                    | '\u{24EA}'
                    | '\u{2776}'..='\u{277E}'
                    | '\u{2780}'..='\u{2788}'
                    | '\u{278A}'..='\u{2792}'
            )
            || nd_re().is_match(c.encode_utf8(&mut [0u8; 4]))
    })
}

/// Python `posixpath.basename`.
pub fn py_basename(path: &str) -> &str {
    match path.rfind('/') {
        Some(idx) => &path[idx + 1..],
        None => path,
    }
}

/// Python `posixpath.splitext`: leading dots in the filename are NOT an extension.
pub fn py_splitext(path: &str) -> (&str, &str) {
    let sep_idx = path.rfind('/');
    let dot_idx = path.rfind('.');
    let Some(dot_idx) = dot_idx else {
        return (path, "");
    };
    let filename_start = match sep_idx {
        Some(s) if dot_idx <= s => return (path, ""),
        Some(s) => s + 1,
        None => 0,
    };
    let bytes = path.as_bytes();
    let mut non_dot = filename_start;
    while non_dot < dot_idx && bytes[non_dot] == b'.' {
        non_dot += 1;
    }
    if non_dot < dot_idx {
        (&path[..dot_idx], &path[dot_idx..])
    } else {
        (path, "")
    }
}

/// Truncate string to at most `max_chars` Unicode scalar values.
pub fn truncate_chars(s: &str, max_chars: usize) -> &str {
    match s.char_indices().nth(max_chars) {
        Some((idx, _)) => &s[..idx],
        None => s,
    }
}

/// Left-align `s` in a field of `width` Unicode code points.
pub fn pad_right(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        let mut out = String::with_capacity(s.len() + (width - len));
        out.push_str(s);
        for _ in 0..(width - len) {
            out.push(' ');
        }
        out
    }
}

/// Right-align `s` in a field of `width` Unicode code points.
pub fn pad_left(s: &str, width: usize) -> String {
    let len = s.chars().count();
    if len >= width {
        s.to_string()
    } else {
        let mut out = String::with_capacity(s.len() + (width - len));
        for _ in 0..(width - len) {
            out.push(' ');
        }
        out.push_str(s);
        out
    }
}

/// Sanitized filename with no path separators, unsafe characters, or phone numbers.
pub fn safe_name(text: &str) -> String {
    let cleaned = clean(text).replace('\\', "/");
    let base = py_basename(&cleaned);
    let replaced = safe_name_re().replace_all(base, "_");
    let trimmed = replaced.trim_matches(|c| c == ' ' || c == '.');
    let (stem, ext) = py_splitext(trimmed);
    let mut out = String::new();
    out.push_str(truncate_chars(stem, 120));
    out.push_str(truncate_chars(ext, 10));
    out
}

/// Python 3 `repr(float)` / `str(float)`.
pub fn py_float_repr(v: f64) -> String {
    if v.is_nan() {
        return "nan".to_string();
    }
    if v.is_infinite() {
        return if v.is_sign_negative() {
            "-inf".to_string()
        } else {
            "inf".to_string()
        };
    }
    if v == 0.0 {
        return if v.is_sign_negative() {
            "-0.0".to_string()
        } else {
            "0.0".to_string()
        };
    }

    let neg = v.is_sign_negative();
    let abs = v.abs();
    // Rust's {:e} uses the shortest round-trip decimal representation.
    let sci = format!("{abs:e}");
    let (mantissa, exp_str) = sci.split_once('e').expect("scientific format has e");
    let exp: i32 = exp_str.parse().expect("valid exponent");
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();

    let mut out = String::new();
    if neg {
        out.push('-');
    }

    if (-4..16).contains(&exp) {
        if exp < 0 {
            out.push_str("0.");
            for _ in 0..((-exp - 1) as usize) {
                out.push('0');
            }
            out.push_str(&digits);
        } else {
            let int_len = (exp + 1) as usize;
            if int_len >= digits.len() {
                out.push_str(&digits);
                for _ in 0..(int_len - digits.len()) {
                    out.push('0');
                }
                out.push_str(".0");
            } else {
                out.push_str(&digits[..int_len]);
                out.push('.');
                out.push_str(&digits[int_len..]);
            }
        }
    } else {
        if digits.len() == 1 {
            out.push_str(&digits);
        } else {
            out.push_str(&digits[..1]);
            out.push('.');
            out.push_str(&digits[1..]);
        }
        out.push('e');
        if exp >= 0 {
            out.push('+');
            out.push_str(&format!("{:02}", exp));
        } else {
            out.push('-');
            out.push_str(&format!("{:02}", -exp));
        }
    }

    out
}

/// Python 3.14 `date.fromisoformat(s)`.
/// Supports:
/// - `YYYY-MM-DD`, `YYYYMMDD`
/// - `YYYY-Www-D`, `YYYYWwwD`, `YYYY-Www`, `YYYYWww`
pub fn parse_iso_date(s: &str) -> Option<NaiveDate> {
    let b = s.as_bytes();
    let parse_u32 = |slice: &[u8]| -> Option<u32> {
        if slice.is_empty() || !slice.iter().all(|c| c.is_ascii_digit()) {
            return None;
        }
        std::str::from_utf8(slice).ok()?.parse::<u32>().ok()
    };

    match b.len() {
        // YYYY-MM-DD or YYYY-Www-D
        10 if b[4] == b'-' && b[7] == b'-' => {
            let year = parse_u32(&b[0..4])? as i32;
            if !(1..=9999).contains(&year) {
                return None;
            }
            if b[5] == b'W' {
                // YYYY-Www-D -> wait: b[5]='W', b[6..8]=ww, b[8]='-', b[9]=D -> that's b[8]=='-', not b[7]=='-'
                return None;
            }
            let month = parse_u32(&b[5..7])?;
            let day = parse_u32(&b[8..10])?;
            NaiveDate::from_ymd_opt(year, month, day)
        }
        // YYYY-Www-D (len 10: 0..4=YYYY, 4='-', 5='W', 6..8=ww, 8='-', 9=D)
        10 if b[4] == b'-' && b[5] == b'W' && b[8] == b'-' => {
            let year = parse_u32(&b[0..4])? as i32;
            if !(1..=9999).contains(&year) {
                return None;
            }
            let week = parse_u32(&b[6..8])?;
            let day = parse_u32(&b[9..10])?;
            let wd = iso_weekday(day)?;
            NaiveDate::from_isoywd_opt(year, week, wd)
        }
        // YYYYMMDD or YYYYWwwD or YYYY-Www
        8 => {
            if b[4] == b'-' && b[5] == b'W' {
                // YYYY-Www
                let year = parse_u32(&b[0..4])? as i32;
                if !(1..=9999).contains(&year) {
                    return None;
                }
                let week = parse_u32(&b[6..8])?;
                NaiveDate::from_isoywd_opt(year, week, chrono::Weekday::Mon)
            } else if b[4] == b'W' {
                // YYYYWwwD
                let year = parse_u32(&b[0..4])? as i32;
                if !(1..=9999).contains(&year) {
                    return None;
                }
                let week = parse_u32(&b[5..7])?;
                let day = parse_u32(&b[7..8])?;
                let wd = iso_weekday(day)?;
                NaiveDate::from_isoywd_opt(year, week, wd)
            } else {
                // YYYYMMDD
                let year = parse_u32(&b[0..4])? as i32;
                if !(1..=9999).contains(&year) {
                    return None;
                }
                let month = parse_u32(&b[4..6])?;
                let day = parse_u32(&b[6..8])?;
                NaiveDate::from_ymd_opt(year, month, day)
            }
        }
        // YYYYWww
        7 if b[4] == b'W' => {
            let year = parse_u32(&b[0..4])? as i32;
            if !(1..=9999).contains(&year) {
                return None;
            }
            let week = parse_u32(&b[5..7])?;
            NaiveDate::from_isoywd_opt(year, week, chrono::Weekday::Mon)
        }
        _ => None,
    }
}

fn iso_weekday(d: u32) -> Option<chrono::Weekday> {
    match d {
        1 => Some(chrono::Weekday::Mon),
        2 => Some(chrono::Weekday::Tue),
        3 => Some(chrono::Weekday::Wed),
        4 => Some(chrono::Weekday::Thu),
        5 => Some(chrono::Weekday::Fri),
        6 => Some(chrono::Weekday::Sat),
        7 => Some(chrono::Weekday::Sun),
        _ => None,
    }
}

/// Python `Counter.most_common()`: descending count, ties keep first-appearance order.
pub fn most_common<K: Eq + Hash + Clone>(items: impl IntoIterator<Item = K>) -> Vec<(K, usize)> {
    let mut order: Vec<K> = Vec::new();
    let mut counts: HashMap<K, usize> = HashMap::new();
    for item in items {
        if let Some(c) = counts.get_mut(&item) {
            *c += 1;
        } else {
            order.push(item.clone());
            counts.insert(item, 1);
        }
    }
    let mut pairs: Vec<(K, usize)> = order
        .into_iter()
        .map(|k| {
            let c = counts[&k];
            (k, c)
        })
        .collect();
    // Stable sort descending by count preserves first-appearance order on ties.
    pairs.sort_by_key(|p| std::cmp::Reverse(p.1));
    pairs
}

/// Python `os.path.expanduser`: handles `~`, `~/...`, `~user`, `~user/...`.
pub fn expanduser(path: &str) -> String {
    if !path.starts_with('~') {
        return path.to_string();
    }
    let rest = &path[1..];
    let (user, tail) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    let home = if user.is_empty() {
        std::env::var("HOME")
            .ok()
            .filter(|h| !h.is_empty())
            .or_else(current_user_home)
    } else {
        user_home(user)
    };
    let Some(home) = home else {
        return path.to_string();
    };
    let trimmed = home.trim_end_matches('/');
    if trimmed.is_empty() && tail.is_empty() {
        "/".to_string()
    } else {
        format!("{trimmed}{tail}")
    }
}

pub(crate) fn current_user_home() -> Option<String> {
    // SAFETY: getuid and getpwuid_r are standard POSIX calls with properly sized buffer.
    unsafe {
        let uid = libc::getuid();
        let mut pwd = std::mem::zeroed::<libc::passwd>();
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwuid_r(
            uid,
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut res,
        );
        if rc == 0 && !res.is_null() && !pwd.pw_dir.is_null() {
            CStr::from_ptr(pwd.pw_dir).to_str().ok().map(str::to_string)
        } else {
            None
        }
    }
}

fn user_home(user: &str) -> Option<String> {
    let c_user = CString::new(user).ok()?;
    // SAFETY: getpwnam_r is a standard POSIX call with properly sized buffer.
    unsafe {
        let mut pwd = std::mem::zeroed::<libc::passwd>();
        let mut buf = vec![0u8; 4096];
        let mut res: *mut libc::passwd = std::ptr::null_mut();
        let rc = libc::getpwnam_r(
            c_user.as_ptr(),
            &mut pwd,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut res,
        );
        if rc == 0 && !res.is_null() && !pwd.pw_dir.is_null() {
            CStr::from_ptr(pwd.pw_dir).to_str().ok().map(str::to_string)
        } else {
            None
        }
    }
}

/// Lexical `os.path.abspath`: joins with cwd if relative, resolves `.` and `..` lexically.
pub fn lexical_abspath(path: &str) -> std::io::Result<PathBuf> {
    let p = Path::new(path);
    let full = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()?.join(p)
    };
    let mut stack: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in full.components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(s) => stack.push(s),
            Component::Prefix(_) => {}
        }
    }
    let mut out = PathBuf::from("/");
    for s in stack {
        out.push(s);
    }
    Ok(out)
}
