use std::collections::HashMap;
use std::fmt;

use crate::pytext::{py_float_repr, py_lstrip};

const MAX_DEPTH: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JsonError;

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid JSON")
    }
}

impl std::error::Error for JsonError {}

#[derive(Debug, Clone, PartialEq)]
pub enum PyJson {
    Null,
    Bool(bool),
    /// Arbitrary-precision integer kept as canonical decimal text (`-0` -> `"0"`).
    Int(String),
    Float(f64),
    Str(String),
    Array(Vec<PyJson>),
    /// Insertion order preserved; duplicate keys update value in-place at first position.
    Object(Vec<(String, PyJson)>),
}

impl PyJson {
    pub fn is_truthy(&self) -> bool {
        match self {
            PyJson::Null => false,
            PyJson::Bool(b) => *b,
            PyJson::Int(s) => s != "0",
            PyJson::Float(f) => *f != 0.0,
            PyJson::Str(s) => !s.is_empty(),
            PyJson::Array(a) => !a.is_empty(),
            PyJson::Object(o) => !o.is_empty(),
        }
    }

    pub fn is_scalar_metadata(&self) -> bool {
        matches!(
            self,
            PyJson::Str(_) | PyJson::Int(_) | PyJson::Float(_) | PyJson::Bool(_)
        )
    }

    pub fn as_object(&self) -> Option<&[(String, PyJson)]> {
        match self {
            PyJson::Object(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            PyJson::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&PyJson> {
        let entries = self.as_object()?;
        entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    /// Python `str(v)` representation.
    pub fn py_str(&self) -> String {
        match self {
            PyJson::Null => "None".to_string(),
            PyJson::Bool(true) => "True".to_string(),
            PyJson::Bool(false) => "False".to_string(),
            PyJson::Int(s) => s.clone(),
            PyJson::Float(f) => py_float_repr(*f),
            PyJson::Str(s) => s.clone(),
            PyJson::Array(arr) => {
                let parts: Vec<String> = arr.iter().map(PyJson::py_repr).collect();
                format!("[{}]", parts.join(", "))
            }
            PyJson::Object(entries) => {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, v)| format!("{}: {}", py_str_repr(k), v.py_repr()))
                    .collect();
                format!("{{{}}}", parts.join(", "))
            }
        }
    }

    fn py_repr(&self) -> String {
        match self {
            PyJson::Str(s) => py_str_repr(s),
            _ => self.py_str(),
        }
    }
}

fn py_str_repr(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Parse JSON following Python's `json.loads` semantics:
/// - Accepts `NaN`, `Infinity`, `-Infinity`
/// - Arbitrary big integers preserved as text (`-0` -> `"0"`)
/// - Duplicate object keys keep first position with last value
/// - Keys keep original insertion order
/// - Strict: unescaped control chars `0x00..=0x1F` in strings rejected
/// - Trailing non-whitespace rejected; only JSON whitespace (`' '`, `'\t'`, `'\n'`, `'\r'`)
/// - Recursion depth bounded
/// - Lone UTF-16 surrogates become U+FFFD
pub fn parse_json(input: &str) -> Result<PyJson, JsonError> {
    let mut p = Parser {
        src: input,
        bytes: input.as_bytes(),
        pos: 0,
        depth: 0,
    };
    p.skip_ws();
    let val = p.parse_value().map_err(|()| JsonError)?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err(JsonError);
    }
    Ok(val)
}

struct Parser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<PyJson, ()> {
        let b = self.peek().ok_or(())?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(PyJson::Str),
            b't' => self.expect_literal(b"true").map(|()| PyJson::Bool(true)),
            b'f' => self.expect_literal(b"false").map(|()| PyJson::Bool(false)),
            b'n' => self.expect_literal(b"null").map(|()| PyJson::Null),
            b'N' => self
                .expect_literal(b"NaN")
                .map(|()| PyJson::Float(f64::NAN)),
            b'I' => self
                .expect_literal(b"Infinity")
                .map(|()| PyJson::Float(f64::INFINITY)),
            b'-' => {
                if self.bytes[self.pos..].starts_with(b"-Infinity") {
                    self.pos += 9;
                    Ok(PyJson::Float(f64::NEG_INFINITY))
                } else {
                    self.parse_number()
                }
            }
            b'0'..=b'9' => self.parse_number(),
            _ => Err(()),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ()> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_object(&mut self) -> Result<PyJson, ()> {
        if self.depth >= MAX_DEPTH {
            return Err(());
        }
        self.depth += 1;
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries: Vec<(String, PyJson)> = Vec::new();
        let mut index: Option<HashMap<String, usize>> = None;
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(PyJson::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(());
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(());
            }
            self.pos += 1;
            self.skip_ws();
            let val = self.parse_value()?;
            // Duplicate keys keep first position with last value.
            if let Some(ref mut map) = index {
                if let Some(&idx) = map.get(&key) {
                    entries[idx].1 = val;
                } else {
                    let idx = entries.len();
                    map.insert(key.clone(), idx);
                    entries.push((key, val));
                }
            } else if let Some(existing) = entries.iter_mut().find(|(k, _)| k == &key) {
                existing.1 = val;
            } else {
                entries.push((key, val));
                if entries.len() > 32 {
                    let map: HashMap<String, usize> = entries
                        .iter()
                        .enumerate()
                        .map(|(i, (k, _))| (k.clone(), i))
                        .collect();
                    index = Some(map);
                }
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(PyJson::Object(entries));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_array(&mut self) -> Result<PyJson, ()> {
        if self.depth >= MAX_DEPTH {
            return Err(());
        }
        self.depth += 1;
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(PyJson::Array(items));
        }
        loop {
            self.skip_ws();
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(PyJson::Array(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let start = self.pos;
            while self.pos < self.bytes.len() {
                let b = self.bytes[self.pos];
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            if self.pos > start {
                // Both boundaries are ASCII delimiters or EOF, so this slice is valid UTF-8.
                out.push_str(&self.src[start..self.pos]);
            }
            if self.pos >= self.bytes.len() {
                return Err(());
            }
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                // Strict JSON rejects unescaped control characters.
                return Err(());
            }
            // b == b'\\'
            self.pos += 1;
            let esc = *self.bytes.get(self.pos).ok_or(())?;
            self.pos += 1;
            match esc {
                b'"' => out.push('"'),
                b'\\' => out.push('\\'),
                b'/' => out.push('/'),
                b'b' => out.push('\u{0008}'),
                b'f' => out.push('\u{000C}'),
                b'n' => out.push('\n'),
                b'r' => out.push('\r'),
                b't' => out.push('\t'),
                b'u' => {
                    let code = self.parse_hex4()?;
                    if (0xD800..=0xDBFF).contains(&code) {
                        // High surrogate: check if followed by \uXXXX low surrogate.
                        if self.bytes[self.pos..].starts_with(b"\\u") {
                            let saved = self.pos;
                            self.pos += 2;
                            if let Ok(low) = self.parse_hex4()
                                && (0xDC00..=0xDFFF).contains(&low)
                            {
                                let combined = 0x10000
                                    + (((code as u32) - 0xD800) << 10)
                                    + ((low as u32) - 0xDC00);
                                if let Some(ch) = char::from_u32(combined) {
                                    out.push(ch);
                                    continue;
                                }
                            }
                            // Not a valid low surrogate; rewind so next iteration handles it.
                            self.pos = saved;
                        }
                        out.push('\u{FFFD}');
                    } else if (0xDC00..=0xDFFF).contains(&code) {
                        out.push('\u{FFFD}');
                    } else {
                        out.push(char::from_u32(code as u32).ok_or(())?);
                    }
                }
                _ => return Err(()),
            }
        }
        Err(())
    }

    fn parse_hex4(&mut self) -> Result<u16, ()> {
        if self.pos + 4 > self.bytes.len() {
            return Err(());
        }
        let mut val: u16 = 0;
        for i in 0..4 {
            let d = match self.bytes[self.pos + i] {
                b'0'..=b'9' => (self.bytes[self.pos + i] - b'0') as u16,
                b'a'..=b'f' => (self.bytes[self.pos + i] - b'a' + 10) as u16,
                b'A'..=b'F' => (self.bytes[self.pos + i] - b'A' + 10) as u16,
                _ => return Err(()),
            };
            val = (val << 4) | d;
        }
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<PyJson, ()> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
            }
            Some(b'1'..=b'9') => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(()),
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(());
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
        if is_float {
            let f: f64 = slice.parse().map_err(|_| ())?;
            Ok(PyJson::Float(f))
        } else if slice == "-0" {
            Ok(PyJson::Int("0".to_string()))
        } else {
            Ok(PyJson::Int(slice.to_string()))
        }
    }
}

/// Extract readable text from message content (either JSON `{"kind":"text","text":...}` or plain text).
pub fn content_text(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    if py_lstrip(raw).starts_with('{')
        && let Ok(obj) = parse_json(raw)
        && obj.as_object().is_some()
    {
        if let Some(text_val) = obj.get("text") {
            return if text_val.is_truthy() {
                text_val.py_str()
            } else {
                String::new()
            };
        }
        let kind_str = match obj.get("kind") {
            Some(k) if k.is_truthy() => k.py_str(),
            _ => "message".to_string(),
        };
        let base = format!("[{kind_str}]");
        let caption = obj
            .get("caption")
            .and_then(PyJson::as_str)
            .filter(|s| !s.is_empty());
        match kind_str.as_str() {
            "document" => {
                let file_name = obj
                    .get("file_name")
                    .and_then(PyJson::as_str)
                    .filter(|s| !s.is_empty());
                match (file_name, caption) {
                    (Some(fname), Some(cap)) => return format!("{base} {fname}: {cap}"),
                    (Some(fname), None) => return format!("{base} {fname}"),
                    (None, Some(cap)) => return format!("{base} {cap}"),
                    (None, None) => return base,
                }
            }
            "poll" => {
                let extra = caption.or_else(|| {
                    obj.get("question")
                        .and_then(PyJson::as_str)
                        .filter(|s| !s.is_empty())
                });
                if let Some(extra) = extra {
                    return format!("{base} {extra}");
                }
                return base;
            }
            _ => {
                if let Some(cap) = caption {
                    return format!("{base} {cap}");
                }
                return base;
            }
        }
    }
    raw.to_string()
}
