//! Python obfuscation: source (.py) token-level transforms and compiled
//! bytecode (.pyc) string-const encryption with a self-decrypting wrapper.
//!
//! Source transforms are TOKEN-based (a full Python AST exists in Rust but
//! has no source printer, so we transform tokens where semantics are
//! unambiguous):
//!   - string literals: `"abc"` -> `bytes([..]).decode()`, `b"ab"` -> `bytes([..])`
//!     (f-strings, raw, and escaped-decoding-sensitive forms are skipped)
//!   - int/float literals -> arithmetic equivalents
//!   - junk: unreachable `if False:` blocks + junk comments
//!   - identifier renaming (opt-in): consistent renaming of file-local names
//!     with a safety gate (exec/eval/globals/getattr/__dict__/f-string usage
//!     disables it)
//!
//! .pyc: the marshalled code object is walked (marshal format incl. per-version
//! code-object layouts), every string const is length-preserving XOR encrypted,
//! and a zlib+base64 wrapper script is emitted that decrypts and execs.

use anyhow::{Context, Result};
use rand::Rng;

// ============================================================ tokenizer ====

#[derive(Debug, Clone, PartialEq)]
enum Tk {
    Name(String),
    Str(String),   // full literal text incl prefix+quotes, as in source
    Num(String),   // literal text
    Op(String),
    Newline,       // logical line end
    Indent,
    Dedent,
    Comment(String),
}

struct Lexer<'a> {
    b: &'a [u8],
    i: usize,
}

const STR_PREFIX_CHARS: &[u8] = b"rRuUbBfF";

impl<'a> Lexer<'a> {
    fn new(src: &'a str) -> Self {
        Self { b: src.as_bytes(), i: 0 }
    }

    fn lex(&mut self) -> Result<Vec<Tk>> {
        let mut out = Vec::new();
        let mut depth: i32 = 0; // bracket nesting
        let mut pending_indent: Option<usize> = None;
        let mut indents: Vec<usize> = vec![0];
        let mut at_line_start = true;
        while self.i < self.b.len() {
            let c = self.b[self.i];
            if c == b'\r' { self.i += 1; continue; }
            if c == b'\n' {
                self.i += 1;
                if depth == 0 {
                    // logical line end; a following line with no indentation
                    // must still trigger dedents, so default pending indent to 0
                    if !matches!(out.last(), Some(Tk::Newline) | None) {
                        out.push(Tk::Newline);
                    }
                    at_line_start = true;
                    pending_indent = Some(0);
                }
                continue;
            }
            if c == b' ' || c == b'\t' {
                if at_line_start && depth == 0 {
                    let mut col = 0usize;
                    while self.i < self.b.len() && (self.b[self.i] == b' ' || self.b[self.i] == b'\t') {
                        col = if self.b[self.i] == b'\t' { col + 8 - col % 8 } else { col + 1 };
                        self.i += 1;
                    }
                    if self.i < self.b.len() && self.b[self.i] != b'\n' && self.b[self.i] != b'\r' {
                        pending_indent = Some(col);
                    }
                    continue;
                }
                self.i += 1;
                continue;
            }
            // non-whitespace on a line
            if at_line_start {
                at_line_start = false;
                if let Some(col) = pending_indent.take() {
                    let cur = *indents.last().unwrap();
                    if col > cur {
                        indents.push(col);
                        out.push(Tk::Indent);
                    } else if col < cur {
                        while *indents.last().unwrap() > col {
                            indents.pop();
                            out.push(Tk::Dedent);
                        }
                    }
                }
            }
            if c == b'#' {
                let s = self.i;
                while self.i < self.b.len() && self.b[self.i] != b'\n' { self.i += 1; }
                out.push(Tk::Comment(String::from_utf8_lossy(&self.b[s..self.i]).into_owned()));
                continue;
            }
            // string prefix detection: up to 2 prefix chars then quote
            if c == b'"' || c == b'\'' || STR_PREFIX_CHARS.contains(&c) {
                if let Some((tok, ni)) = self.try_string() {
                    out.push(Tk::Str(tok));
                    self.i = ni;
                    continue;
                }
            }
            if c.is_ascii_digit() || (c == b'.' && self.b.get(self.i + 1).map(|d| d.is_ascii_digit()).unwrap_or(false)) {
                let s = self.i;
                self.i += 1;
                while self.i < self.b.len() {
                    let d = self.b[self.i];
                    if d.is_ascii_alphanumeric() || d == b'.' || d == b'_' {
                        if d == b'.' && self.b.get(self.i + 1) == Some(&b'.') { break; }
                        self.i += 1;
                    } else if (d == b'+' || d == b'-')
                        && matches!(self.b.get(self.i.wrapping_sub(1)), Some(b'e') | Some(b'E'))
                        && self.b.get(self.i + 1).map(|n| n.is_ascii_digit()).unwrap_or(false)
                    {
                        // exponent sign: 1e-5 / 2.5E+3 must stay one token
                        self.i += 1;
                    } else { break }
                }
                out.push(Tk::Num(String::from_utf8_lossy(&self.b[s..self.i]).into_owned()));
                continue;
            }
            if c.is_ascii_alphabetic() || c == b'_' {
                let s = self.i;
                while self.i < self.b.len() && (self.b[self.i].is_ascii_alphanumeric() || self.b[self.i] == b'_') {
                    self.i += 1;
                }
                out.push(Tk::Name(String::from_utf8_lossy(&self.b[s..self.i]).into_owned()));
                continue;
            }
            // operators (2-char first)
            let two = self.b.get(self.i..self.i + 2).map(|p| String::from_utf8_lossy(p).into_owned()).unwrap_or_default();
            match two.as_str() {
                "**" | "//" | "<<" | ">>" | "<=" | ">=" | "==" | "!=" | "->" | "+=" | "-=" | "*=" | "/=" | "%=" | "&=" | "|=" | "^=" | ":=" => {
                    out.push(Tk::Op(two.clone()));
                    self.i += 2;
                    if two == "(" || two == "[" || two == "{" { depth += 1; }
                    if two == ")" || two == "]" || two == "}" { depth -= 1; }
                    continue;
                }
                _ => {}
            }
            let ch = (c as char).to_string();
            if ch == "(" || ch == "[" || ch == "{" { depth += 1; }
            if ch == ")" || ch == "]" || ch == "}" { depth -= 1; }
            out.push(Tk::Op(ch));
            self.i += 1;
        }
        // trailing dedents
        while indents.len() > 1 {
            indents.pop();
            out.push(Tk::Dedent);
        }
        if !matches!(out.last(), Some(Tk::Newline) | None) {
            out.push(Tk::Newline);
        }
        Ok(out)
    }

    /// Try to consume a string literal at self.i. Returns (literal text, next index).
    fn try_string(&mut self) -> Option<(String, usize)> {
        let mut j = self.i;
        let mut prefix = String::new();
        // collect up to 2 prefix chars
        while j < self.b.len() && STR_PREFIX_CHARS.contains(&self.b[j]) && prefix.len() < 2 {
            prefix.push(self.b[j] as char);
            j += 1;
        }
        if j >= self.b.len() || (self.b[j] != b'"' && self.b[j] != b'\'') {
            return None; // not actually a string (bare prefix char like r in name)
        }
        // triple?
        let q = self.b[j];
        let triple = self.b.get(j..j + 3) == Some(&[q, q, q][..]);
        let quote_len = if triple { 3 } else { 1 };
        let start = self.i;
        let mut k = j + quote_len;
        while k < self.b.len() {
            if self.b[k] == b'\\' && !prefix.to_lowercase().contains('r') {
                k += 2;
                continue;
            }
            if self.b[k] == b'\n' && !triple {
                return None; // unterminated single-line string
            }
            if self.b.get(k..k + quote_len) == Some(&vec![q; quote_len][..]) {
                k += quote_len;
                let text = String::from_utf8_lossy(&self.b[start..k]).into_owned();
                return Some((text, k));
            }
            k += 1;
        }
        None
    }
}

// ============================================================ options =====

#[derive(Default, Clone)]
pub struct PyOptions {
    pub obfuscate_strings: bool,
    pub obfuscate_numbers: bool,
    pub junk: bool,
    pub rename_identifiers: bool,
    pub anti_debug: bool,
    /// Distribution expiry (--expire-date): unix seconds; the script exits at
    /// startup once time.time() passes it (local clock, UTC epoch).
    pub expire_unix: Option<u64>,
    /// --hwid-lock: SHA1(MachineGuid)[0..8] LE that must match (winreg).
    pub lock_hwid: Option<u64>,
    /// --license-key: (base64 CAPI PUBLICKEYBLOB, signature byte count).
    /// Verified with pure-Python RSA (pow) + hashlib - no dependencies.
    pub lock_lic: Option<(String, usize)>,
    /// --serial-secret: rolling-hash seed; the script prompts for a
    /// PAYLOAD-CHECK serial and validates it offline (managed parity).
    pub serial_seed: Option<i32>,
    /// --password: uppercase hex SHA-1 of the password; prompted via getpass.
    pub password_digest: Option<String>,
    /// --js-domain-lock as a host lock: the machine hostname must match one
    /// of these (exact or parent-domain suffix), else the script exits.
    pub host_lock: Vec<String>,
    /// --low-entropy-strings: printable-ASCII literals rotate within the
    /// printable range (stored form stays text-like) instead of the XOR byte
    /// list. Non-printable/non-ASCII literals keep the XOR form.
    pub low_entropy: bool,
    /// Deep layer for embedded resources: long literals (configs, keys,
    /// certs, blobs) get zlib+base64 wrapped with a runtime decoder.
    pub encrypt_resources: bool,
    /// Self-hash: a tampered file exits at startup.
    pub anti_tamper: bool,
    /// pyminifier-style bootstrap: the whole module is zlib+base64 rolled
    /// and revived by a one-line exec(compile(...)) launcher. Any edit breaks
    /// decoding; `strings` sees only the blob.
    pub bootstrap: bool,
    /// Watermark marker embedded as a trailing comment BEFORE the anti-tamper
    /// hash is computed (appending after the self-hash would trip it).
    pub watermark: Option<String>,
    pub keep_literals: std::collections::HashSet<String>,
}

// ============================================================ transforms ==

fn obfuscatable_string(lit: &str) -> Option<(String, String)> {
    // returns (kind, decoded_content) where kind in {"str","bytes"}
    let lower = lit.to_lowercase();
    let (prefix, body): (String, &str) = if let Some(stripped) = lit.strip_prefix("'''") {
        (String::new(), stripped)
    } else if let Some(stripped) = lit.strip_prefix("\"\"\"") {
        (String::new(), stripped)
    } else {
        let bytes = lit.as_bytes();
        let mut n = 0usize;
        while n < bytes.len() && n < 2 && STR_PREFIX_CHARS.contains(&bytes[n]) {
            n += 1;
        }
        if n > 0 && n < bytes.len() && (bytes[n] == b'"' || bytes[n] == b'\'') {
            (lit[..n].to_string(), &lit[n..])
        } else {
            (String::new(), lit)
        }
    };
    let pl = prefix.to_lowercase();
    if pl.contains('f') { return None; }
    let is_raw = pl.contains('r');
    let is_bytes = pl.contains('b');
    let inner = if body.len() >= 6 && (body.starts_with("\"\"\"") || body.starts_with("'''")) {
        &body[3..body.len() - 3]
    } else if body.len() >= 2 {
        &body[1..body.len() - 1]
    } else {
        return None;
    };
    if is_raw {
        // raw strings: content used verbatim; still encodeable for str (no escape processing)
        if is_bytes { return None; }
        return Some(("str".into(), inner.to_string()));
    }
    // decode escapes for exact semantic content
    let decoded = decode_py_escapes(inner);
    if decoded.is_none() { return None; }
    let (kind, val) = if is_bytes {
        match decode_bytes(&inner) { Some(v) => ("bytes", v), None => return None }
    } else {
        ("str", decoded.unwrap())
    };
    Some((kind.to_string(), val))
}

fn decode_py_escapes(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            // copy one utf8 char
            let ch_len = utf8_len(b[i]);
            out.push_str(&s[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        i += 1;
        if i >= b.len() { return None; }
        match b[i] {
            b'n' => { out.push('\n'); i += 1; }
            b't' => { out.push('\t'); i += 1; }
            b'r' => { out.push('\r'); i += 1; }
            b'\\' => { out.push('\\'); i += 1; }
            b'\'' => { out.push('\''); i += 1; }
            b'"' => { out.push('"'); i += 1; }
            b'a' => { out.push('\u{7}'); i += 1; }
            b'b' => { out.push('\u{8}'); i += 1; }
            b'f' => { out.push('\u{c}'); i += 1; }
            b'v' => { out.push('\u{b}'); i += 1; }
            b'0'..=b'7' => {
                let mut v = 0u32; let mut n = 0;
                while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                    if n == 1 && v == 0 { break; } // \0 not followed by more digits
                    v = v * 8 + (b[i] - b'0') as u32; i += 1; n += 1;
                    if n == 1 && v == 0 { break; }
                }
                out.push(char::from_u32(v)?);
            }
            b'x' => {
                if i + 2 >= b.len() { return None; }
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
                let v = u32::from_str_radix(h, 16).ok()?;
                out.push(char::from_u32(v)?);
                i += 3;
            }
            b'u' => {
                if i + 4 >= b.len() { return None; }
                let h = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                let v = u32::from_str_radix(h, 16).ok()?;
                if (0xD800..0xE000).contains(&v) { return None; } // surrogates can't be a char
                out.push(char::from_u32(v)?);
                i += 5;
            }
            b'U' => {
                if i + 8 >= b.len() { return None; }
                let h = std::str::from_utf8(&b[i + 1..i + 9]).ok()?;
                let v = u32::from_str_radix(h, 16).ok()?;
                out.push(char::from_u32(v)?);
                i += 9;
            }
            b'\n' => { i += 1; } // line continuation
            b'N' => {
                if !s[i..].starts_with("N{") { return None; }
                let end = s[i..].find('}')? + i;
                let name = &s[i + 2..end];
                out.push(unicode_name_char(name)?);
                i = end + 1;
            }
            _ => return None, // unknown escape: bail (keep original literal)
        }
    }
    Some(out)
}

fn unicode_name_char(name: &str) -> Option<char> {
    // tiny curated subset of common unicode names
    match name {
        "newline" => Some('\n'), "space" => Some(' '), "tab" => Some('\t'),
        "copyright" => Some('\u{a9}'), "registered" => Some('\u{ae}'),
        "micro" => Some('\u{b5}'), "degree" => Some('\u{b0}'),
        "plusminus" => Some('\u{b1}'), "acute" => Some('\u{b4}'),
        "eacute" => Some('\u{e9}'), "egrave" => Some('\u{e8}'),
        "agrave" => Some('\u{e0}'), "ccedilla" => Some('\u{e7}'),
        "uuml" => Some('\u{fc}'), "ouml" => Some('\u{f6}'),
        "divide" => Some('\u{f7}'), "multiply" => Some('\u{d7}'),
        "em dash" => Some('\u{2014}'), "en dash" => Some('\u{2013}'),
        "left single quotation mark" => Some('\u{2018}'),
        "right single quotation mark" => Some('\u{2019}'),
        "left double quotation mark" => Some('\u{201c}'),
        "right double quotation mark" => Some('\u{201d}'),
        _ => None,
    }
}

fn decode_bytes(s: &str) -> Option<String> {
    // bytes literal: content must be ascii-representable chars 0..=255 via escapes
    let b = s.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' {
            out.push(b[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        if i >= b.len() { return None; }
        match b[i] {
            b'n' => { out.push('\n'); i += 1; }
            b't' => { out.push('\t'); i += 1; }
            b'r' => { out.push('\r'); i += 1; }
            b'\\' => { out.push('\\'); i += 1; }
            b'\'' => { out.push('\''); i += 1; }
            b'"' => { out.push('"'); i += 1; }
            b'0'..=b'7' => {
                let mut v = 0u32; let mut n = 0;
                while n < 3 && i < b.len() && (b'0'..=b'7').contains(&b[i]) {
                    v = v * 8 + (b[i] - b'0') as u32; i += 1; n += 1;
                    if v > 255 { return None; }
                }
                out.push(char::from_u32(v)?);
            }
            b'x' => {
                if i + 2 >= b.len() { return None; }
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
                let v = u32::from_str_radix(h, 16).ok()?;
                if v > 255 { return None; }
                out.push(char::from_u32(v)?);
                i += 3;
            }
            _ => return None,
        }
    }
    Some(out)
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 { 1 } else if first < 0xE0 { 2 } else if first < 0xF0 { 3 } else { 4 }
}

/// XOR keystream: k_i = (K + i*C) & 0xFF. Same construction family as the
/// .NET string encryption - the plaintext never appears in the output, only
/// the two keystream constants inside the decoder, and identical plaintexts
/// at different sites still differ (position-mixed).
fn py_keystr(content: &str, k: u32, c: u32) -> String {
    content.bytes().enumerate()
        .map(|(i, b)| (b as u32 ^ (k.wrapping_add(i as u32 * c) & 0xFF)).to_string())
        .collect::<Vec<_>>().join(",")
}

/// Encrypted string literal: `_d([...])` (bytes) / `_d([...]).decode()` (str)
/// where `_d` is the per-file XOR decoder injected at the top of the output.
fn str_expr(content: &str, k: u32, c: u32, d: &str) -> String {
    str_expr_mode(content, k, c, d, false)
}

/// `low`: printable-ASCII-only literals are emitted as a rotated printable
/// string (MurkyStrings parity - text-like storage, no digit list); anything
/// else falls back to the XOR byte list.
fn str_expr_mode(content: &str, k: u32, c: u32, d: &str, low: bool) -> String {
    if content.is_empty() {
        return "''".into();
    }
    if low && content.chars().all(|ch| (' '..='~').contains(&ch)) {
        let rot: String = content.chars().map(|ch| {
            let v = (ch as u32 - 32 + k % 95) % 95 + 32;
            (v as u8) as char
        }).collect();
        let mut lit = String::with_capacity(rot.len() + 2);
        lit.push('\'');
        for ch in rot.chars() {
            if ch == '\'' || ch == '\\' { lit.push('\\'); }
            lit.push(ch);
        }
        lit.push('\'');
        return format!("{d}({lit})");
    }
    format!("{d}([{}])", py_keystr(content, k, c))
}

fn num_obfuscate(text: &str) -> Option<String> {
    let (val, is_float) = parse_py_num(text)?;
    let mut rng = crate::obf_rng::rng();
    if !is_float {
        let v = val as i64;
        if v < 0 { return None; }
        let a = rng.gen_range(0..=v);
        let b = v - a;
        if rng.gen_bool(0.5) { Some(format!("({a}+{b})")) } else { Some(format!("({v}+{a}-{a})")) }
    } else {
        let whole = val.trunc() as i64;
        let frac = val - whole as f64;
        let scaled = (frac * 1e6).round() as i64;
        Some(format!("({whole}+{scaled}/10**6)"))
    }
}

fn parse_py_num(text: &str) -> Option<(f64, bool)> {
    let clean: String = text.chars().filter(|&c| c != '_').collect();
    if let Some(h) = clean.strip_prefix("0x") { return i64::from_str_radix(h, 16).ok().map(|v| (v as f64, false)); }
    if let Some(h) = clean.strip_prefix("0X") { return i64::from_str_radix(h, 16).ok().map(|v| (v as f64, false)); }
    if let Some(h) = clean.strip_prefix("0o") { return i64::from_str_radix(h, 8).ok().map(|v| (v as f64, false)); }
    if let Some(h) = clean.strip_prefix("0O") { return i64::from_str_radix(h, 8).ok().map(|v| (v as f64, false)); }
    if let Some(h) = clean.strip_prefix("0b") { return i64::from_str_radix(h, 2).ok().map(|v| (v as f64, false)); }
    if let Some(h) = clean.strip_prefix("0B") { return i64::from_str_radix(h, 2).ok().map(|v| (v as f64, false)); }
    if clean.contains('.') || clean.contains('e') || clean.contains('E') {
        clean.parse::<f64>().ok().map(|v| (v, true))
    } else {
        clean.parse::<i64>().ok().map(|v| (v as f64, false))
    }
}

// ============================================================ renaming ====

const BUILTINS: &[&str] = &[
    "abs","all","any","bin","bool","bytearray","bytes","callable","chr","classmethod",
    "compile","complex","delattr","dict","dir","divmod","enumerate","eval","exec","filter",
    "float","format","frozenset","getattr","globals","hasattr","hash","help","hex","id",
    "input","int","isinstance","issubclass","iter","len","list","locals","map","max",
    "memoryview","min","next","object","oct","open","ord","pow","print","property","range",
    "repr","reversed","round","set","setattr","slice","sorted","staticmethod","str","sum",
    "super","tuple","type","vars","zip","__name__","__file__","__doc__","__dict__",
    "__class__","__init__","__main__","__import__","True","False","None","self","cls",
    "Exception","ValueError","TypeError","KeyError","IndexError","RuntimeError","OSError",
    "IOError","AttributeError","ZeroDivisionError","StopIteration","BaseException",
    "SystemExit","KeyboardInterrupt","GeneratorExit","ArithmeticError","NotImplementedError",
    "AttributeError","ImportError","ModuleNotFoundError","NameError","UnboundLocalError",
    "RecursionError","SyntaxError","IndentationError","TabError","AssertionError",
    "Warning","UserWarning","DeprecationWarning","bytes","str","int","list","dict",
    "set","tuple","frozenset","object","type","open","print","len","range","enumerate",
    "isinstance","issubclass","type","super","property","classmethod","staticmethod",
    "NotImplemented","Ellipsis","__init__","__new__","__str__","__repr__","__len__",
    "__getitem__","__setitem__","__iter__","__next__","__contains__","__enter__","__exit__",
    "__eq__","__ne__","__lt__","__le__","__gt__","__ge__","__hash__","__call__","__getattr__",
];

/// Cross-file rename plan: obfuscating several .py files together (folder
/// mode or bundle) must rename a name to the SAME thing in every file, or
/// imports between them break. Defined names are unioned across files; the
/// safety exclusions (attributes, f-string refs, the exec/eval gate) are
/// unioned too, and the gate disables renaming for the WHOLE set if any
/// file triggers it.
pub struct RenamePlan {
    pub map: std::collections::HashMap<String, String>,
    pub notes: Vec<String>,
}

thread_local! {
    /// orig -> renamed pairs from the LAST obfuscation run, for the
    /// <output>.rename-map.txt the caller writes (--translate-stack reads it).
    static LAST_RENAME_MAP: std::cell::RefCell<Vec<(String, String)>> = std::cell::RefCell::new(Vec::new());
}

/// Rename pairs captured by the most recent obfuscation on this thread.
pub fn last_rename_map() -> Vec<(String, String)> {
    LAST_RENAME_MAP.with(|m| m.borrow().clone())
}


fn rename_map_multi(token_streams: &[Vec<Tk>], keep: &std::collections::HashSet<String>) -> RenamePlan {
    let mut notes = Vec::new();
    // safety gate: any file triggering it disables renaming everywhere
    let joined_all: String = token_streams.iter().flat_map(|ts| ts.iter()).map(|t| match t {
        Tk::Name(n) => n.clone(),
        _ => String::new(),
    }).collect::<Vec<_>>().join(" ");
    for gate in ["exec(", "eval(", "globals(", "locals(", "getattr(", "setattr(", "vars(", "compile(", "importlib"] {
        if joined_all.contains(gate.trim_end_matches('(')) && joined_all.contains(gate) {
            notes.push(format!("renaming disabled: {gate} present"));
            return RenamePlan { map: Default::default(), notes };
        }
    }
    // names defined across ALL files in the set
    let mut defined: std::collections::HashSet<String> = Default::default();
    let mut fstring_names: std::collections::HashSet<String> = Default::default();
    let mut attr_names: std::collections::HashSet<String> = Default::default();
    for tokens in token_streams {
        collect_defined(tokens, &mut defined, &mut fstring_names);
        collect_assignments(tokens, &mut defined);
        collect_attrs(tokens, &mut attr_names);
    }
    defined.retain(|n| {
        !BUILTINS.contains(&n.as_str())
            && !n.starts_with("__")
            && !n.ends_with("__")
            && !keep.contains(n)
            && !fstring_names.contains(n)
            && !attr_names.contains(n)
            && n.len() > 1
    });
    let mut rng = crate::obf_rng::rng();
    let mut map = std::collections::HashMap::new();
    for n in defined {
        let suffix = format!("{:04x}", rng.gen::<u16>());
        map.insert(n, format!("_0x{suffix}"));
    }
    RenamePlan { map, notes }
}

fn collect_defined(tokens: &[Tk], defined: &mut std::collections::HashSet<String>,
                   fstring_names: &mut std::collections::HashSet<String>) {
    let mut prev_name: Option<&str> = None;
    for (i, t) in tokens.iter().enumerate() {
        match t {
            Tk::Str(s) => {
                if s.to_lowercase().starts_with('f') {
                    for w in s.split(|c: char| !(c.is_alphanumeric() || c == '_')) {
                        if !w.is_empty() && (w.as_bytes()[0].is_ascii_alphabetic() || w.as_bytes()[0] == b'_') {
                            fstring_names.insert(w.to_string());
                        }
                    }
                }
            }
            Tk::Name(n) => {
                let next_is = |w: &str| matches!(tokens.get(i + 1), Some(Tk::Name(m)) if m == w);
                match prev_name {
                    Some("def") | Some("class") => { defined.insert(n.clone()); }
                    Some("import") => {
                        if next_is("as") { defined.insert(n.clone()); }
                    }
                    _ => {
                        if next_is("as") { defined.insert(n.clone()); }
                        if prev_name == Some("as") { defined.insert(n.clone()); }
                    }
                }
            }
            _ => {}
        }
        prev_name = match t { Tk::Name(n) => Some(n.as_str()), _ => None };
    }
}

fn collect_assignments(tokens: &[Tk], defined: &mut std::collections::HashSet<String>) {
    let mut depth = 0i32;
    for i in 0..tokens.len() {
        match &tokens[i] {
            Tk::Op(o) if o == "(" || o == "[" || o == "{" => depth += 1,
            Tk::Op(o) if o == ")" || o == "]" || o == "}" => depth -= 1,
            Tk::Newline => depth = 0,
            Tk::Name(n) if depth == 0 => {
                if let Some(Tk::Op(op)) = tokens.get(i + 1) {
                    if (op == "=" || op == "+=" || op == "-=" || op == "*=" || op == "/=")
                        && !BUILTINS.contains(&n.as_str())
                    {
                        defined.insert(n.clone());
                    }
                }
            }
            _ => {}
        }
    }
}

fn collect_attrs(tokens: &[Tk], out: &mut std::collections::HashSet<String>) {
    for (i, t) in tokens.iter().enumerate() {
        if matches!(tokens.get(i.wrapping_sub(1)), Some(Tk::Op(o)) if o == ".") {
            if let Tk::Name(n) = t {
                out.insert(n.clone());
            }
        }
    }
}

// ============================================================ emitter =====

pub fn obfuscate_python(source: &str, opts: &PyOptions) -> Result<String> {
    let tokens = Lexer::new(source).lex().context("python tokenize")?;
    let plan = if opts.rename_identifiers {
        rename_map_multi(std::slice::from_ref(&tokens), &opts.keep_literals)
    } else {
        RenamePlan { map: Default::default(), notes: Vec::new() }
    };
    for n in &plan.notes {
        println!("  [i] python: {n}");
    }
    LAST_RENAME_MAP.with(|m| {
        let mut v = m.borrow_mut();
        v.clear();
        let mut pairs: Vec<(String, String)> =
            plan.map.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
        pairs.sort();
        *v = pairs;
    });
    // bootstrap is the OUTER layer: the tamper hash must cover the final
    // file, so it is applied after the wrap (the inner pass is skipped)
    let inner_opts;
    let eff = if opts.bootstrap {
        inner_opts = PyOptions { anti_tamper: false, ..opts.clone() };
        &inner_opts
    } else {
        opts
    };
    let out = emit_python(&tokens, eff, &plan.map)?;
    Ok(if opts.bootstrap {
        let mut b = bootstrap_wrap(out);
        if let Some(wm) = &opts.watermark {
            b.push_str(&format!("
# {}
", crate::watermark::marker(wm)));
        }
        apply_anti_tamper(&b)
    } else {
        out
    })
}

/// Wrap a module in the classic zlib+base64 self-decoding bootstrap. The
/// launcher uses __import__ so the importing namespace is not polluted, and
/// exec/compile keeps `__name__`/`__file__` semantics for main-guard blocks.
fn bootstrap_wrap(src: String) -> String {
    let comp = crate::zlib_b64::zlib_compress(src.as_bytes());
    let b64 = crate::zlib_b64::b64_encode(&comp);
    format!(
        "exec(compile(__import__('zlib').decompress(__import__('base64').b64decode('{b64}')).decode('utf-8'),'<obf>','exec'))
"
    )
}

/// Obfuscate several sources as one set: a single cross-file rename plan is
/// built (a name maps to the SAME new name in every file, so imports between
/// the files keep working), and each source is emitted separately.
pub fn obfuscate_python_multi(sources: &[String], opts: &PyOptions) -> Result<Vec<String>> {
    let mut streams = Vec::with_capacity(sources.len());
    for s in sources {
        streams.push(Lexer::new(s).lex().context("python tokenize (multi)")?);
    }
    let plan = if opts.rename_identifiers {
        rename_map_multi(&streams, &opts.keep_literals)
    } else {
        RenamePlan { map: Default::default(), notes: Vec::new() }
    };
    for n in &plan.notes {
        println!("  [i] python: {n}");
    }
    LAST_RENAME_MAP.with(|m| {
        let mut v = m.borrow_mut();
        v.clear();
        let mut pairs: Vec<(String, String)> =
            plan.map.iter().map(|(a, b)| (a.clone(), b.clone())).collect();
        pairs.sort();
        *v = pairs;
    });
    let inner_opts_multi;
    let eff_multi = if opts.bootstrap {
        inner_opts_multi = PyOptions { anti_tamper: false, ..opts.clone() };
        &inner_opts_multi
    } else {
        opts
    };
    let mut out = Vec::with_capacity(streams.len());
    for ts in &streams {
        let one = emit_python(ts, eff_multi, &plan.map)?;
        out.push(if opts.bootstrap {
            let mut b = bootstrap_wrap(one);
            if let Some(wm) = &opts.watermark {
                b.push_str(&format!("
# {}
", crate::watermark::marker(wm)));
            }
            apply_anti_tamper(&b)
        } else {
            one
        });
    }
    Ok(out)
}

fn emit_python(tokens: &[Tk], opts: &PyOptions,
               renames: &std::collections::HashMap<String, String>) -> Result<String> {
    let mut out = String::new();
    let mut indent = 0usize;
    let mut prev: Option<&Tk> = None;
    let mut rng = crate::obf_rng::rng();
    // per-file XOR keystream for the string layer + a decoder name that
    // cannot collide with any identifier in the file
    let sk: u32 = rng.gen();
    let sc: u32 = rng.gen_range(1..0xFFFFu32) | 1;
    let mut dname = format!("_0xd{:08x}", rng.gen::<u32>());
    if opts.obfuscate_strings {
        let mut names: std::collections::HashSet<&str> = tokens.iter().filter_map(|t|
            if let Tk::Name(n) = t { Some(n.as_str()) } else { None }).collect();
        for v in renames.values() { names.insert(v); }
        while names.contains(dname.as_str()) {
            dname = format!("_0xd{:08x}", rng.gen::<u32>());
        }
    }
    let mut used_enc = false;
    let mut line_start = true;
    let mut first_tok = false; // set right after indentation is emitted

    // space rules: no space after these prev ops, none before these cur ops
    let tight_prev = |p: Option<&Tk>| matches!(p, Some(Tk::Op(o)) if o == "." || o == "(" || o == "[" || o == "@" || o == "**" || o == "~" || o == "!");
    let tight_cur = |t: &Tk| matches!(t, Tk::Op(o) if o == ")" || o == "]" || o == "}" || o == "," || o == ":" || o == "." || o == ";" || o == "(" && false);

    let mut i = 0usize;
    while i < tokens.len() {
        let t = &tokens[i];
        match t {
            Tk::Newline => {
                out.push('\n');
                line_start = true;
                // junk block before a top-level def/class - but never between
                // a decorator line and its def (that breaks the attachment)
                if opts.junk && indent == 0 && !prev_stmt_is_decorator(&tokens, i) {
                    if let Some(kw) = stmt_first_keyword(&tokens, i + 1) {
                        if kw == "def" || kw == "class" || kw == "async" {
                            let k = format!("{:04x}", rng.gen::<u16>());
                            let k2 = format!("{:04x}", rng.gen::<u16>());
                            out.push_str(&format!(
                                "if False:\n    _0xj{k} = 0x{:x} ^ 0x{:x}\n    _0xj{k2} = _0xj{k} + 1\n",
                                rng.gen::<u8>(), rng.gen::<u8>()));
                        }
                    }
                }
            }
            Tk::Indent => { indent += 1; line_start = true; }
            Tk::Dedent => { indent = indent.saturating_sub(1); line_start = true; }
            Tk::Comment(c) => {
                out.push_str(c);
                out.push('\n');
                line_start = true;
            }
            Tk::Name(n) => {
                if line_start {
                    for _ in 0..indent { out.push_str("    "); }
                    line_start = false;
                    first_tok = true;
                } else if !first_tok && !(tight_prev(prev) || matches!(prev, Some(Tk::Op(o)) if o == "-")) {
                    out.push(' ');
                }
                first_tok = false;
                let after_dot = matches!(prev, Some(Tk::Op(o)) if o == ".");
                if !after_dot {
                    if let Some(r) = renames.get(n) {
                        out.push_str(r);
                        prev = Some(t);
                        i += 1;
                        continue;
                    }
                }
                out.push_str(n);
                prev = Some(t);
            }
            Tk::Num(text) => {
                if line_start {
                    for _ in 0..indent { out.push_str("    "); }
                    line_start = false;
                    first_tok = true;
                } else if !first_tok && !tight_prev(prev) {
                    out.push(' ');
                }
                first_tok = false;
                let mut done = false;
                if opts.obfuscate_numbers {
                    if let Some(expr) = num_obfuscate(text) {
                        out.push_str(&expr);
                        done = true;
                    }
                }
                if !done { out.push_str(text); }
                prev = Some(t);
            }
            Tk::Str(lit) => {
                if line_start {
                    for _ in 0..indent { out.push_str("    "); }
                    line_start = false;
                    first_tok = true;
                } else if !first_tok && !tight_prev(prev) {
                    out.push(' ');
                }
                first_tok = false;
                let mut done = false;
                // resources layer: long literals (embedded configs/keys/blobs)
                // get a zlib+base64 deep wrap, stronger than the char-list form
                if !done && opts.encrypt_resources {
                    if let Some((kind, content)) = obfuscatable_string(lit) {
                        if content.len() >= 48 && !opts.keep_literals.contains(&content)
                            && !is_docstring_position(&tokens, i)
                        {
                            let blob = crate::zlib_b64::wrap(&content);
                            if kind == "bytes" {
                                out.push_str(&format!("__import__('zlib').decompress(__import__('base64').b64decode({blob:?}))"));
                            } else {
                                out.push_str(&format!("__import__('zlib').decompress(__import__('base64').b64decode({blob:?})).decode('utf-8')"));
                            }
                            done = true;
                        }
                    }
                }
                if !done && opts.obfuscate_strings {
                    if let Some((kind, content)) = obfuscatable_string(lit) {
                        if !opts.keep_literals.contains(&content) && !is_docstring_position(&tokens, i) {
                            if kind == "str" {
                                out.push_str(&str_expr_mode(&content, sk, sc, &dname, opts.low_entropy));
                                out.push_str(".decode('utf-8')");
                            } else {
                                out.push_str(&str_expr_mode(&content, sk, sc, &dname, opts.low_entropy));
                            }
                            used_enc = true;
                            done = true;
                        }
                    }
                }
                if !done { out.push_str(lit); }
                prev = Some(t);
            }
            Tk::Op(o) => {
                if line_start {
                    for _ in 0..indent { out.push_str("    "); }
                    line_start = false;
                    first_tok = true;
                }
                let no_space_before = matches!(prev,
                        Some(Tk::Op(p)) if p == "." || p == "(" || p == "[" || p == "@" || p == "~" || p == "**")
                    || (o == ")" || o == "]" || o == "}" || o == "," || o == ":" || o == ";" || o == ".");
                if !first_tok && !no_space_before { out.push(' '); }
                first_tok = false;
                out.push_str(o);
                prev = Some(t);
            }
        }
        i += 1;
    }

    let mut final_out = String::new();
    // shebang must stay the very first line (tools and scripts read it), so
    // peel it off before prepending anything else
    let body = if out.starts_with("#!") {
        let nl = out.find('\n').unwrap_or(out.len());
        final_out.push_str(&out[..nl]);
        final_out.push('\n');
        &out[nl..]
    } else {
        out.as_str()
    };
    if opts.anti_debug {
        final_out.push_str("import sys as _0xsys\nif _0xsys.gettrace() is not None:\n    raise SystemExit(1)\n");
    }
    if let Some(ts) = opts.expire_unix {
        final_out.push_str(&format!(
            "import time as _0xtm\nif _0xtm.time() > {ts}:\n    raise SystemExit(1)\n"));
    }
    if !opts.host_lock.is_empty() {
        let arr = opts.host_lock.iter()
            .map(|h| format!("{:?}", h.trim().trim_start_matches("http://").trim_start_matches("https://").split('/').next().unwrap_or("").to_lowercase()))
            .collect::<Vec<_>>().join(",");
        let L: Vec<String> = vec![
            "import socket as _0xsk".into(),
            "_0xh = _0xsk.gethostname().lower()".into(),
            format!("if not any(_0xh == _0xd or _0xh.endswith('.' + _0xd) for _0xd in [{}]):", arr),
            "    raise SystemExit(1)".into(),
        ];
        for line in &L {
            final_out.push_str(line);
            final_out.push('\n');
        }
    }
    if let Some(dig) = &opts.password_digest {
        // input(), not getpass: getpass reads the CONSOLE directly on
        // Windows and hangs on piped stdin; the managed gate echoes too
        // (Console.Read), so visible input is parity, not a regression.
        let L: Vec<String> = vec![
            "_0xpw = input('Enter password: ')".into(),
            "import hashlib as _0xhlp".into(),
            format!("if _0xhlp.sha1(_0xpw.encode()).hexdigest().upper() != '{dig}':"),
            "    raise SystemExit(1)".into(),
        ];
        for line in &L {
            final_out.push_str(line);
            final_out.push('\n');
        }
    }
    if let Some(seed) = opts.serial_seed {
        // Same algorithm the managed gate uses: check = rolling hash of the
        // payload (acc = acc*31 + ch, seeded) as 8 uppercase hex digits.
        let useed = seed as u32;
        let L: Vec<String> = vec![
            "_0xs = input('Enter serial: ').strip().upper()".into(),
            "_0xok = False".into(),
            "if len(_0xs) == 17 and _0xs[8] == '-':".into(),
            format!("    _0xa = {useed}"),
            "    for _0xc in _0xs[:8]:".into(),
            "        _0xa = (_0xa * 31 + ord(_0xc)) & 0xFFFFFFFF".into(),
            "    if '%08X' % _0xa == _0xs[9:]:".into(),
            "        _0xok = True".into(),
            "if not _0xok:".into(),
            "    raise SystemExit(1)".into(),
        ];
        for line in &L {
            final_out.push_str(line);
            final_out.push('\n');
        }
    }
    if opts.lock_hwid.is_some() || opts.lock_lic.is_some() {
        // shared MachineGuid reader (fail-open semantics live at the call sites)
        final_out.push_str(
            "def _0xguid():\n    try:\n        import winreg as _0xw\n        _0xk = _0xw.OpenKey(_0xw.HKEY_LOCAL_MACHINE, r'SOFTWARE\\Microsoft\\Cryptography')\n        return _0xw.QueryValueEx(_0xk, 'MachineGuid')[0]\n    except Exception:\n        return None\n");
    }
    if let Some(hw) = opts.lock_hwid {
        final_out.push_str(&format!(
            "import hashlib as _0xhl, struct as _0xst\n_0xg = _0xguid()\nif _0xg is not None and _0xst.unpack('<Q', _0xhl.sha1(_0xg.encode()).digest()[:8])[0] != {hw}:\n    raise SystemExit(1)\n"));
    }
    if let Some((blob64, siglen)) = &opts.lock_lic {
        // .lic = [LIC1][machine u64][expire .NET ticks i64][RSA-SHA1 sig].
        // RSA/SHA-1 verify with stdlib only: pow() for the modexp, hashlib
        // for the digest, PKCS#1 v1.5 padding checked explicitly. Built as
        // one Python line per push (explicit indentation - Rust string
        // continuations would strip it).
        let L: Vec<String> = vec![
            "import os as _0xo".into(),
            "import hashlib as _0xhl".into(),
            "_0xp = _0xo.path.splitext(_0xo.path.abspath(__file__))[0] + '.lic'".into(),
            "if not _0xo.path.exists(_0xp):".into(),
            "    raise SystemExit(1)".into(),
            "_0xd = open(_0xp, 'rb').read()".into(),
            format!("if len(_0xd) < 20 + {siglen} or _0xd[:4] != b'LIC1':"),
            "    raise SystemExit(1)".into(),
            "import struct as _0xst2".into(),
            "_0xe = _0xst2.unpack_from('<q', _0xd, 12)[0]".into(),
            "if _0xe:".into(),
            "    import datetime as _0xdt".into(),
            "    if (_0xdt.datetime.now() - _0xdt.datetime(1, 1, 1)).total_seconds() * 1e7 > _0xe:".into(),
            "        raise SystemExit(1)".into(),
            "_0xm = _0xst2.unpack_from('<Q', _0xd, 4)[0]".into(),
            "if _0xm:".into(),
            "    _0xg = _0xguid()".into(),
            "    if _0xg is None:".into(),
            "        raise SystemExit(1)".into(),
            "    if _0xst2.unpack('<Q', _0xhl.sha1(_0xg.encode()).digest()[:8])[0] != _0xm:".into(),
            "        raise SystemExit(1)".into(),
            format!("_0xb = __import__('base64').b64decode('{blob64}')"),
            "_0xbl = _0xst2.unpack_from('<I', _0xb, 12)[0] // 8".into(),
            "_0xex = _0xst2.unpack_from('<I', _0xb, 16)[0]".into(),
            "_0xn = int.from_bytes(_0xb[20:20 + _0xbl], 'little')".into(),
            format!("_0xs = int.from_bytes(_0xd[20:20 + {siglen}], 'big')"),
            format!("_0xem = pow(_0xs, _0xex, _0xn).to_bytes({siglen}, 'big')"),
            format!("_0xz = _0xem.find(b'{bs}x00', 2)", bs = '\\'),
            format!("if _0xem[:2] != b'{bs}x00{bs}x01' or _0xz < 10 or _0xem[2:_0xz] != b'{bs}xff' * (_0xz - 2) or _0xem[-20:] != _0xhl.sha1(_0xd[:20]).digest():", bs = '\\'),
            "    raise SystemExit(1)".into(),
        ];
        for line in &L {
            final_out.push_str(line);
            final_out.push('\n');
        }
    }
    if opts.obfuscate_strings && used_enc {
        // the decoder must exist before the first use anywhere in the file;
        // with --low-entropy-strings it also accepts rotated printable
        // strings (str in -> str out), the XOR byte-list form otherwise
        if opts.low_entropy {
            final_out.push_str(&format!(
                "def {dname}(x):\n    if type(x) is str:\n        return ''.join(chr(32 + (ord(c) - 32 - {sk}) % 95) for c in x).encode('latin1')\n    return bytes([c ^ (({sk} + i*{sc}) & 255) for i, c in enumerate(x)])\n"));
        } else {
            final_out.push_str(&format!(
                "def {dname}(x):\n    return bytes([c ^ (({sk} + i*{sc}) & 255) for i, c in enumerate(x)])\n"));
        }
    }
    final_out.push_str(body);
    // trailing junk comment
    if opts.junk {
        final_out.push_str(&format!("# _0xjv{:08x}\n", rng.gen::<u32>()));
    }
    // watermark rides INSIDE the tamper-covered region (for the non-bootstrap
    // path; with bootstrap it is appended to the wrapped file instead, so it
    // stays visible to --extract-watermark)
    if let Some(wm) = &opts.watermark {
        if !opts.bootstrap {
            final_out.push_str(&format!("# {}
", crate::watermark::marker(wm)));
        }
    }
    // anti-tamper LAST: it hashes the fully-composed file (a leading shebang
    // is peeled and re-attached after the checker so line 1 stays a shebang)
    if opts.anti_tamper {
        final_out = apply_anti_tamper(&final_out);
    }
    Ok(final_out)
}

fn prev_is_op(prev: Option<&Tk>, want: &str) -> bool {
    matches!(prev, Some(Tk::Op(o)) if o == want)
}

fn prev_top_keyword(tokens: &[Tk], i: usize) -> Option<String> {
    // find the statement start for token i and return its first keyword
    let mut j = i;
    let mut depth = 0i32;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            Tk::Op(o) if o == ")" || o == "]" || o == "}" => depth += 1,
            Tk::Op(o) if o == "(" || o == "[" || o == "{" => depth -= 1,
            Tk::Newline | Tk::Dedent if depth == 0 => break,
            _ => {}
        }
    }
    // scan forward from statement start for first Name
    for k in j..i {
        if let Tk::Name(n) = &tokens[k] {
            return Some(n.clone());
        }
        if let Tk::Op(o) = &tokens[k] {
            if o == "@" { return Some("def".into()); }
        }
    }
    None
}

fn is_docstring_position(tokens: &[Tk], i: usize) -> bool {
    // bare string statement (first statement in module/def/class body)
    let prev_is = |t: &Tk| matches!(t, Tk::Newline | Tk::Indent);
    if i == 0 { return true; }
    match tokens.get(i - 1) {
        Some(Tk::Indent) => true,
        Some(Tk::Newline) => {
            // only if next non-comment/newline token is another statement start
            match tokens.get(i + 1) {
                Some(Tk::Newline) | Some(Tk::Dedent) | Some(Tk::Comment(_)) | None => true,
                _ => false,
            }
        }
        _ => false,
    }
}



/// Did the statement ending at token index `at` begin with a decorator '@'?
fn prev_stmt_is_decorator(tokens: &[Tk], at: usize) -> bool {
    let mut j = at;
    let mut depth = 0i32;
    while j > 0 {
        j -= 1;
        match &tokens[j] {
            Tk::Op(o) if o == ")" || o == "]" || o == "}" => depth += 1,
            Tk::Op(o) if o == "(" || o == "[" || o == "{" => depth -= 1,
            Tk::Newline | Tk::Dedent if depth == 0 => break,
            _ => {}
        }
    }
    for k in j..at {
        match &tokens[k] {
            Tk::Newline | Tk::Dedent | Tk::Indent | Tk::Comment(_) => continue,
            Tk::Op(o) => return o == "@",
            _ => return false,
        }
    }
    false
}

/// First keyword of the statement that begins at or after token index `from`.
fn stmt_first_keyword(tokens: &[Tk], from: usize) -> Option<String> {
    let mut j = from;
    while j < tokens.len() {
        match &tokens[j] {
            Tk::Newline | Tk::Dedent | Tk::Comment(_) => j += 1,
            Tk::Name(n) => return Some(n.clone()),
            Tk::Op(o) if o == "@" => return Some("def".into()),
            Tk::Op(o) if o == "*" || o == "**" => j += 1, // star-import / kwargs marker
            _ => return None,
        }
    }
    None
}

/// Re-tokenize the emitted source; returns Err if it no longer lexes.
pub fn obfuscate_python_lex_check(source: &str) -> Result<()> {
    let _ = Lexer::new(source).lex().context("self-check: obfuscated python does not re-tokenize")?;
    Ok(())
}

// ============================================================ minify ======

/// Minify Python source: comments dropped (shebang kept), blank lines
/// removed, whitespace squeezed with tight-but-safe spacing, indentation
/// reduced to one space per level, non-docstring orphan string statements
/// dropped. Semantics-preserving (differential-tested in _stest/pytest).
pub fn minify_python(source: &str) -> Result<String> {
    let tokens = Lexer::new(source).lex().context("python tokenize (minify)")?;
    let mut out = String::new();
    let mut indent = 0usize;
    let mut prev: Option<&Tk> = None;
    let mut pending_nl = 0usize; // >0: a statement boundary is waiting
    let mut first_tok = true; // no leading space before the very first token
    let mut i = 0usize;

    // shebang first
    if source.starts_with("#!") {
        let nl = source.find('\n').unwrap_or(source.len());
        out.push_str(&source[..nl]);
        out.push('\n');
    }

    while i < tokens.len() {
        let t = &tokens[i];
        match t {
            Tk::Newline | Tk::Dedent | Tk::Indent => {
                if matches!(t, Tk::Indent) { indent += 1; }
                if matches!(t, Tk::Dedent) { indent = indent.saturating_sub(1); }
                pending_nl += 1;
                i += 1;
                continue;
            }
            Tk::Comment(_) => { i += 1; continue; } // shebang already emitted
            Tk::Str(_) if pending_nl > 0 && is_docstring_position(&tokens, i) => {
                // keep docstrings (visible via __doc__)
            }
            Tk::Str(_) if pending_nl > 0 && is_orphan_string(&tokens, i) => {
                // no-op expression statement (not a docstring): drop it
                i += 1;
                continue;
            }
            _ => {}
        }

        // flush a pending statement boundary
        if pending_nl > 0 {
            out.push('\n');
            for _ in 0..indent { out.push(' '); }
            pending_nl = 0;
            first_tok = true;
            prev = None;
        }

        match t {
            Tk::Name(n) => {
                if !first_tok && !tight_after_prev(prev) { out.push(' '); }
                first_tok = false;
                out.push_str(n);
                prev = Some(t);
            }
            Tk::Num(text) => {
                if !first_tok && !tight_after_prev(prev) { out.push(' '); }
                first_tok = false;
                out.push_str(text);
                prev = Some(t);
            }
            Tk::Str(lit) => {
                if !first_tok && !tight_after_prev(prev) { out.push(' '); }
                first_tok = false;
                out.push_str(lit);
                prev = Some(t);
            }
            Tk::Op(o) => {
                let tight = matches!(prev, Some(Tk::Op(p)) if p == "." || p == "(" || p == "[" || p == "@" || p == "~" || p == "**")
                    || o == ")" || o == "]" || o == "}" || o == "," || o == ":" || o == ";" || o == ".";
                if !first_tok && !tight { out.push(' '); }
                first_tok = false;
                out.push_str(o);
                prev = Some(t);
            }
            _ => unreachable!(),
        }
        i += 1;
    }
    out.push('\n');

    // self-check: the minified output must still tokenize identically
    let orig = Lexer::new(source).lex()?;
    let mini = Lexer::new(&out).lex()?;
    // orphan string statements (non-docstring bare strings) are legitimately
    // dropped, so compare with them removed from the ORIGINAL stream too
    let norm2 = |ts: Vec<Tk>| -> Vec<Tk> {
        let mut out = Vec::with_capacity(ts.len());
        let mut pend = 0usize;
        let mut i = 0usize;
        while i < ts.len() {
            let t = &ts[i];
            match t {
                Tk::Newline | Tk::Dedent | Tk::Indent => { pend += 1; i += 1; continue; }
                Tk::Comment(_) => { i += 1; continue; }
                Tk::Str(_) if pend > 0
                    && !is_docstring_position(&ts, i)
                    && is_orphan_string(&ts, i) => { i += 1; pend = 0; continue; }
                _ => {}
            }
            pend = 0;
            out.push(t.clone());
            i += 1;
        }
        out
    };
    anyhow::ensure!(norm2(orig) == norm2(mini),
        "minify self-check failed: token stream changed");
    Ok(out)
}

fn tight_after_prev(prev: Option<&Tk>) -> bool {
    matches!(prev, Some(Tk::Op(o)) if o == "." || o == "(" || o == "[" || o == "@" || o == "~" || o == "**")
}

/// A bare string statement that is NOT a docstring: dropping it is safe.
fn is_orphan_string(tokens: &[Tk], i: usize) -> bool {
    // must be a statement-start string (pending_nl check done by caller) and
    // the next token must end the statement
    matches!(tokens.get(i + 1), Some(Tk::Newline) | Some(Tk::Dedent) | None)
}


// ---- resource wrapping (shared with js: zlib+base64) lives in zlib_b64 ----

/// Anti-tamper: embed a SHA-256 of the file (taken with the marker line's
/// hash field set to PLACEHOLDER) and a startup check that recomputes it by
/// byte-replacing the marker line. Any edit (byte-level) exits 1.
fn apply_anti_tamper(text: &str) -> String {
    // keep a leading shebang on line 1: peel and re-attach after the checker
    let (shebang, text) = if let Some(rest) = text.strip_prefix("#!") {
        // rest starts after "#!"; the '\n' index is relative to rest, so the
        // full shebang line length is 2 (for "#!") + i + 1 (the '\n' itself)
        let nl = rest.find('\n').map(|i| i + 3).unwrap_or(text.len());
        (text[..nl].to_string(), &text[nl..])
    } else {
        (String::new(), text)
    };
    let tag = format!("__AT_{:08x}__", crate::obf_rng::rng().gen::<u32>());
    let placeholder_line = format!("#{tag} PLACEHOLDER");
    let with_ph = format!("{text}{placeholder_line}
");
    let hash = crate::sha256::sha256_hex(with_ph.as_bytes());
    let real_line = format!("#{tag} {hash}");
    // checker occupies a FIXED number of lines (K): the runtime skips those,
    // byte-replaces the trailing marker line, hashes, compares. The checker
    // itself is never inside the hashed region, so there is no circularity.
    // With a shebang the file layout is: line0=shebang, lines1..=8=checker.
    let k = if shebang.is_empty() { 8usize } else { 9usize };
    let mut checker = String::new();
    checker.push_str("import hashlib as _0xat1, os as _0xat2
");
    checker.push_str("_0xatp = globals().get('__file__')
");
    checker.push_str("if _0xatp and _0xat2.path.exists(_0xatp):
");
    checker.push_str("    _0at_l = open(_0xatp, 'rb').read().split(b'\\n')
");
    checker.push_str(&format!("    _0at_t = b'\\n'.join(_0at_l[{k}:])
"));
    checker.push_str(&format!(
        "    _0at_t = _0at_t.replace({:?}.encode(), {:?}.encode())
",
        real_line, placeholder_line));
    checker.push_str(&format!("    if _0xat1.sha256(_0at_t).hexdigest() != {hash:?}:
"));
    checker.push_str("        raise SystemExit(1)
");
    let body = with_ph.replace(&placeholder_line, &real_line);
    format!("{shebang}{checker}{body}")
}
