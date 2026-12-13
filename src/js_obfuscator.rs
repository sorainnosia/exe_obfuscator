//! JS/TS obfuscation — a Rust port of the core logic of the widely used
//! `javascript-obfuscator` npm package (https://github.com/javascript-obfuscator/
//! javascript-obfuscator). Built on SWC (Rust-native JS/TS parser), so no Node.js
//! is needed and TypeScript input is parsed directly; codegen emits JS.
//!
//! Transforms implemented (matching javascript-obfuscator options):
//!   * string array (stringArray) + rotate (stringArrayRotate)
//!     + encodings none / base64 / hex / rc4 (stringArrayEncoding)
//!   * identifier renaming, hexadecimal generator (identifierNamesGenerator:
//!     'hexadecimal') for locals — globals untouched (renameGlobals: false)
//!   * numbers to expressions (numbersToExpressions)
//!   * dead code injection (deadCodeInjection + threshold)
//!   * control flow flattening (controlFlowFlattening + threshold)
//!   * debug protection (debugProtection)

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result};
use rand::Rng;
use swc_common::{sync::Lrc, FileName, Mark, SourceMap, SyntaxContext, DUMMY_SP};
use swc_ecma_ast::*;
use swc_ecma_codegen::{text_writer::JsWriter, Config, Emitter};
use swc_ecma_parser::{lexer::Lexer, EsSyntax, Parser, StringInput, Syntax, TsSyntax};
use swc_ecma_transforms_base::resolver;
use swc_ecma_transforms_typescript::strip;
use swc_ecma_visit::{Visit, VisitMut, VisitMutWith, VisitWith};

#[derive(Clone, Debug)]
pub struct JsOptions {
    pub string_array: bool,
    /// "" = none, "base64", "hex", "rc4"
    pub string_array_encoding: String,
    pub string_array_rotate: bool,
    /// Route a share of string-array accessor calls through wrapper functions
    /// (javascript-obfuscator's stringArrayCallsTransform) so deobfuscators
    /// cannot pattern-match direct `_get(0x..)` sites.
    pub string_array_calls: bool,
    /// Split long string literals into concatenated fragments before the
    /// string-array pass, so the original literals never exist as single
    /// array entries (javascript-obfuscator's splitStrings).
    pub split_strings: bool,
    pub rename_locals: bool,
    pub numbers_to_expressions: bool,
    pub dead_code: bool,
    pub dead_code_threshold: f64,
    pub control_flow_flattening: bool,
    /// Virtualize pure-arithmetic leaf functions into a custom stack
    /// bytecode interpreted by an injected VM (JSDefender/JScrambler-style
    /// function virtualization): the expression never exists as JS again.
    pub fn_vm: bool,
    /// Convert `obj.prop` dot access to `obj['prop']` computed access so the
    /// property names flow into the (encoded) string array instead of
    /// sitting in the source as identifiers. Semantics-identical; `super.x`,
    /// private `#x` and keep-listed names stay dot-form.
    pub member_to_computed: bool,
    pub control_flow_threshold: f64,
    pub debug_protection: bool,
    /// Deep layer for embedded resources: long literals (configs, keys,
    /// certs) get an XOR+base64 runtime-decoded wrap instead of the string
    /// array.
    pub encrypt_resources: bool,
    /// Self-hash (node-only; browsers cannot read their own source): a
    /// tampered file exits at startup.
    pub anti_tamper: bool,
    pub compact: bool,
    /// Standard strategy rules: string literals to keep out of the string
    /// array (stay as plaintext literals).
    pub keep_literals: std::collections::HashSet<String>,
    /// Standard strategy rules: class name patterns (simple `*` globs) whose
    /// member names are kept from renaming.
    pub keep_class_patterns: Vec<String>,
    /// Browser-only license guard: when non-empty, the output throws at
    /// startup unless location.hostname matches one of these hosts (exact or
    /// subdomain). No-op under Node.js (no location).
    pub domain_lock: Vec<String>,
    /// selfDefending: wrap the output in a function whose runtime toString()
    /// hash is compared against an embedded constant. Any beautify/edit of
    /// the file changes the text and trips the guard (hard loop) - the
    /// classic javascript-obfuscator feature.
    pub self_defend: bool,
    /// Watermark comment appended BEFORE the anti-tamper wrap so the runtime
    /// body hash covers it (appending it after the wrap breaks the hash).
    pub watermark: Option<String>,
    /// Distribution expiry (--expire-date): unix milliseconds; the output
    /// throws at startup once Date.now() passes it. Injected BEFORE the
    /// anti-tamper/self-defend hashes so they cover the guard.
    pub expire_ms: Option<u64>,
    /// --hwid-lock (Node only; browsers skip): SHA1(MachineGuid)[0..8] LE.
    pub lock_hwid: Option<u64>,
    /// --license-key (Node only): (base64 CAPI PUBLICKEYBLOB, sig byte count).
    pub lock_lic: Option<(String, usize)>,
    /// --serial-secret (Node only): rolling-hash seed.
    pub serial_seed: Option<i32>,
    /// --password (Node only): uppercase hex SHA-1 of the password.
    pub password_digest: Option<String>,
}

impl Default for JsOptions {
    fn default() -> Self {
        // Mirrors javascript-obfuscator's `default` preset.
        Self {
            string_array: true,
            string_array_encoding: String::new(),
            string_array_rotate: true,
            string_array_calls: true,
            split_strings: true,
            rename_locals: true,
            numbers_to_expressions: false,
            dead_code: false,
            dead_code_threshold: 0.4,
            control_flow_flattening: false,
            control_flow_threshold: 0.75,
            fn_vm: false,
            member_to_computed: false,
            debug_protection: false,
            encrypt_resources: false,
            anti_tamper: false,
            compact: true,
            keep_literals: Default::default(),
            keep_class_patterns: Vec::new(),
            domain_lock: Vec::new(),
            self_defend: false,
            watermark: None,
            expire_ms: None,
            lock_hwid: None,
            lock_lic: None,
            serial_seed: None,
            password_digest: None,
        }
    }
}

// ---- small JS AST builders ----------------------------------------------------

fn ident(name: &str) -> Ident {
    Ident {
        span: DUMMY_SP,
        ctxt: SyntaxContext::empty(),
        sym: name.into(),
        optional: false,
    }
}

fn ident_expr(name: &str) -> Expr {
    Expr::Ident(ident(name))
}

fn num_expr(v: f64) -> Expr {
    Expr::Lit(Lit::Num(Number {
        span: DUMMY_SP,
        value: v,
        raw: None,
    }))
}

fn str_lit(s: &str) -> Str {
    Str {
        span: DUMMY_SP,
        value: s.into(),
        raw: None,
    }
}

fn expr_stmt(e: Expr) -> Stmt {
    Stmt::Expr(ExprStmt {
        span: DUMMY_SP,
        expr: Box::new(e),
        ..Default::default()
    })
}

fn var_decl(names_values: Vec<(&str, Expr)>, kind: VarDeclKind) -> Stmt {
    Stmt::Decl(Decl::Var(Box::new(VarDecl {
        span: DUMMY_SP,
        kind,
        decls: names_values
            .into_iter()
            .map(|(name, value)| VarDeclarator {
                span: DUMMY_SP,
                name: Pat::Ident(BindingIdent {
                    id: ident(name),
                    type_ann: None,
                }),
                init: Some(Box::new(value)),
                definite: false,
            })
            .collect(),
        ..Default::default()
    })))
}

/// Quote a string as a JS single-quoted literal (used for the helper source).
fn js_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for c in s.chars() {
        match c {
            '\'' => out.push_str("\\'"),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

// ---- base64 / hex / rc4 encoders (Rust side — mirror of the JS decoders) ------

const B64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn b64_encode(data: &[u8]) -> String {
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(B64[(n >> 6) as usize & 63] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64[n as usize & 63] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn hex_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len() * 2);
    for b in data {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn rc4_crypt(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255u8).collect();
    let mut j: u8 = 0;
    for i in 0..256 {
        j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
        s.swap(i, j as usize);
    }
    let mut i: u8 = 0;
    j = 0;
    data.iter()
        .map(|&b| {
            i = i.wrapping_add(1);
            j = j.wrapping_add(s[i as usize]);
            s.swap(i as usize, j as usize);
            b ^ s[s[i as usize].wrapping_add(s[j as usize]) as usize]
        })
        .collect()
}

// ---- helper block generator ---------------------------------------------------

/// Build the string-array helper source: the array itself, the rotate IIFE,
/// the decoder for the chosen encoding, and the getter. Emitted as JS text
/// and spliced into the program (keeps helper code reviewable).
/// Rotation key for the "rot" (low-entropy) string encoding, derived from
/// the per-build rc4 key so the encode site and the decoder agree without
/// extra plumbing.
fn rot_key(rc4k: &str) -> u32 {
    rc4k.bytes().map(|b| b as u32).sum::<u32>() % 94 + 1
}

/// --low-entropy-strings for JS: printable-ASCII chars rotate within
/// [32,126] (bijective, so decode is unambiguous); other chars pass through.
fn rot_encode(s: &str, k: u32) -> String {
    s.chars().map(|c| {
        let v = c as u32;
        if (32..=126).contains(&v) { ((32 + (v - 32 + k) % 95) as u8) as char } else { c }
    }).collect()
}

fn build_helper_source(
    ary: &str,
    get: &str,
    dec: &str,
    b64c: &str,
    rc4k: &str,
    encoded: &[String],
    encoding: &str,
    rotate: bool,
    aliases: &[String],
) -> String {
    let mut rng = crate::obf_rng::rng();
    let items: Vec<String> = encoded.iter().map(|s| js_quote(s)).collect();
    let mut js = format!("var {}=[{}];", ary, items.join(","));
    // The getter must compensate for the runtime rotation: call sites pass the
    // ORIGINAL index, the array is rotated left by r slots at startup, so the
    // getter looks up (idx - r) mod len (javascript-obfuscator's scheme).
    let mut shift = 0u32;
    if rotate && !encoded.is_empty() {
        shift = 1 + rng.gen_range(0..encoded.len() as u32);
        js.push_str(&format!(
            "(function(_0xa,_0xn){{while(_0xn--){{_0xa['push'](_0xa['shift']());}}}})({},0x{:x});",
            ary, shift
        ));
    }
    match encoding {
        "hex" => {
            js.push_str(&format!(
                "function {dec}(_0xs){{var _0xo='',_0xi=0;while(_0xi<_0xs['length']){{_0xo+=String['fromCharCode'](parseInt(_0xs['substr'](_0xi,2),16));_0xi+=2;}}return decodeURIComponent(escape(_0xo));}}"
            ));
        }
        "rot" => {
            let k = rot_key(rc4k);
            js.push_str(&format!(
                "function {dec}(_0xs){{var _0xo='',_0xi=0,_0xc;while(_0xi<_0xs['length']){{_0xc=_0xs['charCodeAt'](_0xi);if(_0xc>=32&&_0xc<=126){{_0xc=32+((_0xc-32+95-{k})%95);}}_0xo+=String['fromCharCode'](_0xc);_0xi++;}}return _0xo;}}"
            ));
        }
        "base64" | "rc4" => {
            js.push_str(&format!(
                "var {b64c}='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=';\
                 function _0xb64d(_0xs){{var _0xo='',_0xi=0;_0xs=_0xs['replace'](/[^A-Za-z0-9\\+\\/=]/g,'');\
                 while(_0xi<_0xs['length']){{var _0xa={b64c}['indexOf'](_0xs['charAt'](_0xi++)),\
                 _0xb={b64c}['indexOf'](_0xs['charAt'](_0xi++)),_0xc={b64c}['indexOf'](_0xs['charAt'](_0xi++)),\
                 _0xd={b64c}['indexOf'](_0xs['charAt'](_0xi++)),_0xe=(_0xa<<2)|(_0xb>>4),\
                 _0xf=(_0xb&15)<<4|(_0xc>>2),_0x10=(_0xc&3)<<6|_0xd;\
                 if(_0xd!=64){{_0xo+=String['fromCharCode'](_0xe)+String['fromCharCode'](_0xf)+String['fromCharCode'](_0x10);}}\
                 else if(_0xc!=64){{_0xo+=String['fromCharCode'](_0xe)+String['fromCharCode'](_0xf);}}\
                 else{{_0xo+=String['fromCharCode'](_0xe);}}}}return decodeURIComponent(escape(_0xo));}}"
            ));
            if encoding == "rc4" {
                js.push_str(&format!(
                    "var _0xrk='{rc4k}';\
                     function {dec}(_0xs){{var _0xd=_0xb64d(_0xs),_0xk=_0xrk,_0xs2=[],_0xo='';\
                     for(var _0xi=0;_0xi<256;_0xi++)_0xs2[_0xi]=_0xi;var _0xj=0;\
                     for(var _0xi=0;_0xi<256;_0xi++){{_0xj=(_0xj+_0xs2[_0xi]+_0xk['charCodeAt'](_0xi%_0xk['length']))%256;\
                     var _0xt=_0xs2[_0xi];_0xs2[_0xi]=_0xs2[_0xj];_0xs2[_0xj]=_0xt;}}\
                     var _0xi=0;_0xj=0;\
                     for(var _0xq=0;_0xq<_0xd['length'];_0xq++){{_0xi=(_0xi+1)%256;_0xj=(_0xj+_0xs2[_0xi])%256;\
                     var _0xt=_0xs2[_0xi];_0xs2[_0xi]=_0xs2[_0xj];_0xs2[_0xj]=_0xt;\
                     _0xo+=String['fromCharCode'](_0xd['charCodeAt'](_0xq)^_0xs2[(_0xs2[_0xi]+_0xs2[_0xj])%256]);}}\
                     return _0xo;}}"
                ));
            } else {
                js.push_str(&format!("function {dec}(_0xs){{return _0xb64d(_0xs);}}"));
            }
        }
        _ => {
            js.push_str(&format!("function {dec}(_0xs){{return _0xs;}}"));
        }
    }
    if shift > 0 {
        js.push_str(&format!(
            "function {get}(_0xi){{_0xi=_0xi-0x{shift:x};if(_0xi<0)_0xi+=0x{len:x};return {dec}({ary}[_0xi]);}}",
            len = encoded.len()
        ));
    } else {
        js.push_str(&format!("function {get}(_0xi){{return {dec}({ary}[_0xi]);}}"));
    }
    // wrapper aliases: call sites are split between the getter and these, so
    // the accessor name alone no longer identifies every string access
    for a in aliases {
        js.push_str(&format!("function {a}(_0xi){{return {get}(_0xi);}}"));
    }
    js
}

/// Cook a JS string literal's raw text (escape sequences -> chars).
/// Returns None when the raw text contains an escape we do not handle (the
/// caller then falls back to SWC's value).
fn cook_js_string(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let mut out = String::with_capacity(raw.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] != b'\\' {
            // copy one UTF-8 char
            let ch_len = utf8_len(b[i]);
            out.push_str(&raw[i..i + ch_len]);
            i += ch_len;
            continue;
        }
        i += 1;
        if i >= b.len() {
            return None; // trailing backslash (line continuation handled below)
        }
        let c = b[i];
        match c {
            b'n' => { out.push('\n'); i += 1; }
            b't' => { out.push('\t'); i += 1; }
            b'r' => { out.push('\r'); i += 1; }
            b'b' => { out.push('\u{8}'); i += 1; }
            b'f' => { out.push('\u{c}'); i += 1; }
            b'v' => { out.push('\u{b}'); i += 1; }
            b'0'..=b'7' => {
                // legacy octal, up to 3 digits (\0 not followed by a digit)
                let mut v = (c - b'0') as u32;
                let mut n = 1;
                while n < 3 && i + 1 < b.len() && (b'0'..=b'7').contains(&b[i + 1]) {
                    if n == 1 && c == b'0' { break; } // \0 may not take more digits
                    i += 1;
                    v = v * 8 + (b[i] - b'0') as u32;
                    n += 1;
                }
                out.push(char::from_u32(v)?);
                i += 1;
            }
            b'x' => {
                if i + 2 >= b.len() { return None; }
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok()?;
                let v = u32::from_str_radix(h, 16).ok()?;
                out.push(char::from_u32(v)?);
                i += 3;
            }
            b'u' => {
                if i + 1 < b.len() && b[i + 1] == b'{' {
                    let end = raw[i + 2..].find('}')? + i + 2;
                    let v = u32::from_str_radix(&raw[i + 2..end], 16).ok()?;
                    out.push(char::from_u32(v)?);
                    i = end + 1;
                } else {
                    if i + 4 >= b.len() { return None; }
                    let h = std::str::from_utf8(&b[i + 1..i + 5]).ok()?;
                    let v = u32::from_str_radix(h, 16).ok()?;
                    // \uD83D alone is a lone surrogate: not a Rust char. Keep
                    // the escape mechanism honest by failing to cook, so the
                    // caller falls back (pairs like \uD83D\uDE00 combine
                    // below via the surrogate-pair branch).
                    if (0xD800..0xDC00).contains(&v) {
                        // high surrogate: expect a following \uDC00-\uDFFF
                        if !(i + 10 <= b.len()
                            && b[i + 5] == b'\\' && b[i + 6] == b'u')
                        {
                            return None;
                        }
                        let h2 = std::str::from_utf8(&b[i + 7..i + 11]).ok()?;
                        let v2 = u32::from_str_radix(h2, 16).ok()?;
                        if !(0xDC00..0xE000).contains(&v2) { return None; }
                        let cp = 0x10000 + ((v - 0xD800) << 10) + (v2 - 0xDC00);
                        out.push(char::from_u32(cp)?);
                        i += 11;
                    } else if (0xDC00..0xE000).contains(&v) {
                        return None; // lone low surrogate
                    } else {
                        out.push(char::from_u32(v)?);
                        i += 5;
                    }
                }
            }
            b'\r' => {
                // line continuation: backslash + CRLF
                i += 1;
                if i < b.len() && b[i] == b'\n' { i += 1; }
            }
            b'\n' => { i += 1; } // line continuation: backslash + real newline
            b'\'' => { out.push('\''); i += 1; }
            b'"' => { out.push('"'); i += 1; }
            b'\\' => { out.push('\\'); i += 1; }
            _ => {
                // JS spec: backslash + non-escape char === that char (\d -> d)
                let ch_len = utf8_len(b[i]);
                out.push_str(&raw[i..i + ch_len]);
                i += ch_len;
            }
        }
    }
    Some(out)
}

fn utf8_len(first: u8) -> usize {
    if first < 0x80 { 1 } else if first < 0xE0 { 2 } else if first < 0xF0 { 3 } else { 4 }
}

// ---- transform: string array ---------------------------------------------------

// ---- transform: split long string literals into concatenated fragments ---------
//
// Runs BEFORE the string-array pass so every fragment is interned (and
// encoded) as its own array entry - the original literal never exists as a
// single recoverable unit. Semantics-preserving: 'ab'+'cd' === 'abcd'.

struct SplitStrings {
    keep: std::collections::HashSet<String>,
    min_len: usize,
    /// strings at/above this length stay whole (the resources layer takes them)
    max_len: usize,
    pub split: usize,
}

impl SplitStrings {
    fn visit_stmt_list(&mut self, stmts: &mut [Stmt]) {
        // leave directive prologues ('use strict') untouched
        let mut i = 0;
        while i < stmts.len() {
            match &stmts[i] {
                Stmt::Expr(e) if matches!(&*e.expr, Expr::Lit(Lit::Str(_))) => i += 1,
                _ => break,
            }
        }
        for st in &mut stmts[i..] {
            st.visit_mut_with(self);
        }
    }
}

impl VisitMut for SplitStrings {
    fn visit_mut_program(&mut self, p: &mut Program) {
        match p {
            Program::Module(m) => {
                let mut i = 0;
                while i < m.body.len() {
                    match &m.body[i] {
                        ModuleItem::Stmt(Stmt::Expr(e))
                            if matches!(&*e.expr, Expr::Lit(Lit::Str(_))) => i += 1,
                        _ => break,
                    }
                }
                for item in &mut m.body[i..] {
                    item.visit_mut_with(self);
                }
            }
            Program::Script(scr) => self.visit_stmt_list(&mut scr.body),
        }
    }

    fn visit_mut_block_stmt(&mut self, b: &mut BlockStmt) {
        self.visit_stmt_list(&mut b.stmts);
    }

    fn visit_mut_expr(&mut self, e: &mut Expr) {
        e.visit_mut_children_with(self);
        if let Expr::Lit(Lit::Str(s)) = e {
            let raw_inner = s.raw.as_ref().and_then(|r| {
                let b = r.as_bytes();
                if b.len() >= 2
                    && (b[0] == b'\'' || b[0] == b'"')
                    && b[b.len() - 1] == b[0]
                {
                    Some(&r[1..r.len() - 1])
                } else {
                    None
                }
            });
            let cooked = raw_inner
                .and_then(cook_js_string)
                .unwrap_or_else(|| s.value.to_string());
            if self.keep.contains(&cooked) {
                return;
            }
            // char-boundary split (never splits a surrogate pair: Rust chars
            // are scalar values, so astral chars stay whole in one fragment)
            let chars: Vec<char> = cooked.chars().collect();
            let n = chars.len();
            if n < self.min_len || n >= self.max_len {
                return;
            }
            let mut rng = crate::obf_rng::rng();
            let parts = if n >= 16 && rng.gen_bool(0.5) { 3usize } else { 2 };
            let mut cuts: Vec<usize> = Vec::with_capacity(parts - 1);
            while cuts.len() < parts - 1 {
                let c = 1 + rng.gen_range(0..(n - 1) as u32) as usize;
                if !cuts.contains(&c) {
                    cuts.push(c);
                }
            }
            cuts.sort_unstable();
            let mut frags: Vec<String> = Vec::with_capacity(parts);
            let mut prev = 0usize;
            for &c in cuts.iter().chain(std::iter::once(&n)) {
                frags.push(chars[prev..c].iter().collect());
                prev = c;
            }
            // fold into left-associative 'a'+'b'+'c'
            let mut it = frags.into_iter();
            let first = it.next().unwrap();
            let mut acc: Expr = Expr::Lit(Lit::Str(swc_ecma_ast::Str {
                span: DUMMY_SP,
                value: first.into(),
                raw: None,
            }));
            for f in it {
                acc = Expr::Bin(swc_ecma_ast::BinExpr {
                    span: DUMMY_SP,
                    op: swc_ecma_ast::BinaryOp::Add,
                    left: Box::new(acc),
                    right: Box::new(Expr::Lit(Lit::Str(swc_ecma_ast::Str {
                        span: DUMMY_SP,
                        value: f.into(),
                        raw: None,
                    }))),
                });
            }
            *e = acc;
            self.split += 1;
        }
    }
}

struct StringTransform {
    get_name: String,
    aliases: Vec<String>,
    keep: std::collections::HashSet<String>,
    strings: Vec<String>,
    index: HashMap<String, usize>,
    pub replaced: usize,
    encrypt_resources: bool,
    res_key: u8,
}

impl StringTransform {
    fn new(get_name: String, keep: std::collections::HashSet<String>) -> Self {
        Self {
            get_name,
            aliases: Vec::new(),
            keep,
            strings: Vec::new(),
            index: HashMap::new(),
            replaced: 0,
            encrypt_resources: false,
            res_key: 0,
        }
    }

    fn intern(&mut self, s: &str) -> usize {
        if let Some(&i) = self.index.get(s) {
            return i;
        }
        let i = self.strings.len();
        self.index.insert(s.to_string(), i);
        self.strings.push(s.to_string());
        i
    }
}

impl StringTransform {
    /// Visit a statement list while leaving directive-prologue string
    /// literals ('use strict') untouched.
    fn visit_stmt_list(&mut self, stmts: &mut [Stmt]) {
        let mut i = 0;
        while i < stmts.len() {
            match &stmts[i] {
                Stmt::Expr(e) if matches!(&*e.expr, Expr::Lit(Lit::Str(_))) => i += 1,
                _ => break,
            }
        }
        for st in &mut stmts[i..] {
            st.visit_mut_with(self);
        }
    }
}

impl VisitMut for StringTransform {
    fn visit_mut_program(&mut self, p: &mut Program) {
        match p {
            Program::Module(m) => {
                let mut i = 0;
                while i < m.body.len() {
                    match &m.body[i] {
                        ModuleItem::Stmt(Stmt::Expr(e))
                            if matches!(&*e.expr, Expr::Lit(Lit::Str(_))) => i += 1,
                        _ => break,
                    }
                }
                for item in &mut m.body[i..] {
                    item.visit_mut_with(self);
                }
            }
            Program::Script(scr) => self.visit_stmt_list(&mut scr.body),
        }
    }

    fn visit_mut_block_stmt(&mut self, b: &mut BlockStmt) {
        self.visit_stmt_list(&mut b.stmts);
    }

    fn visit_mut_expr(&mut self, e: &mut Expr) {
        e.visit_mut_children_with(self);
        if let Expr::Lit(Lit::Str(s)) = e {
            // resources layer: long literals decode through XOR+base64 at
            // runtime instead of entering the string array
            if self.encrypt_resources {
                let val = s.value.to_string();
                if val.len() >= 48 && !self.keep.contains(&val) {
                    let key = (self.res_key ^ (val.len() as u8)) | 1;
                    let xored: Vec<u8> = val.bytes().map(|b| b ^ key).collect();
                    let b64 = crate::zlib_b64::b64_encode(&xored);
                    if let Some(expr) = crate::js_resource_expr(&b64, key) {
                        *e = expr;
                        self.replaced += 1;
                        return;
                    }
                }
            }
            // SWC leaves Str.value RAW for literals whose escapes produce
            // astral chars, so cook the raw text ourselves when possible
            // (raw includes the surrounding quote characters - strip them).
            let raw_inner = s.raw.as_ref().and_then(|r| {
                let b = r.as_bytes();
                if b.len() >= 2
                    && (b[0] == b'\'' || b[0] == b'"')
                    && b[b.len() - 1] == b[0]
                {
                    Some(&r[1..r.len() - 1])
                } else {
                    None
                }
            });
            let cooked = raw_inner
                .and_then(cook_js_string)
                .unwrap_or_else(|| s.value.to_string());
            if self.keep.contains(&cooked) {
                return;
            }
            let idx = self.intern(&cooked);
            self.replaced += 1;
            // route a share of the calls through the wrapper aliases so the
            // accessor name alone does not identify every string site
            let callee_name = if self.aliases.is_empty() {
                self.get_name.clone()
            } else {
                let mut rng = crate::obf_rng::rng();
                if rng.gen_bool(0.55) {
                    self.get_name.clone()
                } else {
                    self.aliases[rng.gen_range(0..self.aliases.len())].clone()
                }
            };
            *e = Expr::Call(CallExpr {
                span: DUMMY_SP,
                callee: Callee::Expr(Box::new(ident_expr(&callee_name))),
                args: vec![ExprOrSpread {
                    spread: None,
                    expr: Box::new(num_expr(idx as f64)),
                }],
                ..Default::default()
            });
        }
    }
}

// ---- transform: numbers to expressions ------------------------------------------

struct NumbersTransform {
    pub changed: usize,
}

impl VisitMut for NumbersTransform {
    fn visit_mut_expr(&mut self, e: &mut Expr) {
        e.visit_mut_children_with(self);
        let val = match e {
            Expr::Lit(Lit::Num(n)) => {
                if n.value.fract() != 0.0 || n.value < 10.0 || n.value.abs() >= 2147483648.0 {
                    return;
                }
                n.value as i64
            }
            _ => return,
        };
        let mut rng = crate::obf_rng::rng();
        let (a, b, op) = if rng.gen_bool(0.5) {
            let a = rng.gen_range(0..=val);
            (a, val - a, BinaryOp::Add)
        } else {
            let b = rng.gen_range(0..=100i64);
            (val + b, b, BinaryOp::Sub)
        };
        // Parenthesize: replacing `42` in `x * 42 + y` with `a + b` without
        // parens would change precedence (codegen prints the AST verbatim).
        *e = Expr::Paren(ParenExpr {
            span: DUMMY_SP,
            expr: Box::new(Expr::Bin(BinExpr {
                span: DUMMY_SP,
                op,
                left: Box::new(num_expr(a as f64)),
                right: Box::new(num_expr(b as f64)),
                ..Default::default()
            })),
        });
        self.changed += 1;
    }
}

// ---- transform: dead code injection ----------------------------------------------

struct DeadCodeTransform {
    threshold: f64,
    pub injected: usize,
}

impl DeadCodeTransform {
    fn junk_stmt(&self) -> Stmt {
        let mut rng = crate::obf_rng::rng();
        let c1 = format!("{:x}", rng.gen_range(0x1000u32..0xffff));
        let c2 = format!("{:x}", rng.gen_range(0x1000u32..0xffff));
        let v = format!("_0xj{:x}", rng.gen_range(0x100u32..0xfff));
        let a = rng.gen_range(0x10u32..0xff);
        let b = rng.gen_range(0x10u32..0xff);
        // if ('xxxx' === 'yyyy') { var _0xjN = 0xaa ^ 0xbb; _0xjN++; }
        Stmt::If(IfStmt {
            span: DUMMY_SP,
            test: Box::new(Expr::Bin(BinExpr {
                span: DUMMY_SP,
                op: BinaryOp::EqEqEq,
                left: Box::new(Expr::Lit(Lit::Str(str_lit(&c1)))),
                right: Box::new(Expr::Lit(Lit::Str(str_lit(&c2)))),
                ..Default::default()
            })),
            cons: Box::new(Stmt::Block(BlockStmt {
                span: DUMMY_SP,
                stmts: vec![
                    var_decl(vec![(&v, num_expr((a ^ b) as f64))], VarDeclKind::Var),
                    expr_stmt(Expr::Update(UpdateExpr {
                        span: DUMMY_SP,
                        op: UpdateOp::PlusPlus,
                        prefix: false,
                        arg: Box::new(ident_expr(&v)),
                        ..Default::default()
                    })),
                ],
                ..Default::default()
            })),
            alt: None,
        })
    }

    fn inject(&mut self, stmts: &mut Vec<Stmt>) {
        let mut rng = crate::obf_rng::rng();
        let mut out = Vec::with_capacity(stmts.len() * 2);
        for s in stmts.drain(..) {
            out.push(s);
            if rng.gen_bool(self.threshold) {
                out.push(self.junk_stmt());
                self.injected += 1;
            }
        }
        *stmts = out;
    }
}

impl VisitMut for DeadCodeTransform {
    fn visit_mut_block_stmt(&mut self, b: &mut BlockStmt) {
        b.visit_mut_children_with(self);
        self.inject(&mut b.stmts);
    }
    // Top-level is deliberately skipped: module items (import/export) make
    // index bookkeeping risky, and junk inside functions is where it counts.
}

// ---- transform: control flow flattening -------------------------------------------

struct FlattenTransform {
    threshold: f64,
    pub flattened: usize,
}

fn flattenable(s: &Stmt) -> bool {
    match s {
        Stmt::Expr(_) => true,
        Stmt::Decl(Decl::Var(v)) => v.kind == VarDeclKind::Var,
        Stmt::Return(_) | Stmt::Throw(_) => true,
        _ => false,
    }
}

impl VisitMut for FlattenTransform {
    fn visit_mut_function(&mut self, f: &mut Function) {
        f.visit_mut_children_with(self);
        let body = match &mut f.body {
            Some(b) => b,
            None => return,
        };
        // Directive prologue ("use strict" ...) is never flattenable: as a
        // switch case it would stop being a directive and strict mode would
        // silently turn off.
        let mut all = std::mem::take(&mut body.stmts);
        let mut head: Vec<Stmt> = Vec::new();
        while !all.is_empty() {
            let is_dir = matches!(&all[0], Stmt::Expr(e) if matches!(&*e.expr, Expr::Lit(Lit::Str(_))));
            if !is_dir {
                break;
            }
            head.push(all.remove(0));
        }
        if all.len() < 5 || !all.iter().all(flattenable) {
            head.extend(all);
            body.stmts = head;
            return;
        }
        let terminal = all
            .iter()
            .position(|s| matches!(s, Stmt::Return(_) | Stmt::Throw(_)));
        if let Some(t) = terminal {
            if t != all.len() - 1 {
                head.extend(all);
                body.stmts = head;
                return;
            }
        }
        let mut rng = crate::obf_rng::rng();
        if !rng.gen_bool(self.threshold) {
            head.extend(all);
            body.stmts = head;
            return;
        }

        let n = all.len();
        let state = format!("_0xs{:x}", rng.gen_range(0x100u32..0xfff));
        // shuffled case numbers
        let mut order: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = rng.gen_range(0..=i);
            order.swap(i, j);
        }
        let mut case_no = vec![0usize; n];
        for (k, &si) in order.iter().enumerate() {
            case_no[si] = k;
        }

        let mut cases: Vec<SwitchCase> = Vec::with_capacity(n);
        for (i, s) in all.drain(..).enumerate() {
            let is_terminal = matches!(s, Stmt::Return(_) | Stmt::Throw(_));
            let mut body_stmts: Vec<Stmt> = vec![s];
            if !is_terminal {
                let next = case_no.get(i + 1).copied().unwrap_or(n); // runs off the switch
                body_stmts.push(expr_stmt(Expr::Assign(AssignExpr {
                    span: DUMMY_SP,
                    op: AssignOp::Assign,
                    left: AssignTarget::Simple(SimpleAssignTarget::Ident(BindingIdent {
                        id: ident(&state),
                        ..Default::default()
                    })),
                    right: Box::new(num_expr(next as f64)),
                    ..Default::default()
                })));
            }
            body_stmts.push(Stmt::Break(BreakStmt {
                span: DUMMY_SP,
                ..Default::default()
            }));
            cases.push(SwitchCase {
                span: DUMMY_SP,
                test: Some(Box::new(num_expr(case_no[i] as f64))),
                cons: vec![Stmt::Block(BlockStmt {
                    span: DUMMY_SP,
                    stmts: body_stmts,
                    ..Default::default()
                })],
                ..Default::default()
            });
        }
        for i in (1..n).rev() {
            let j = rng.gen_range(0..=i);
            cases.swap(i, j);
        }

        let mut new_stmts = head;
        new_stmts.extend([
            var_decl(
                vec![(&state, num_expr(case_no[0] as f64))],
                VarDeclKind::Var,
            ),
            Stmt::While(WhileStmt {
                span: DUMMY_SP,
                test: Box::new(Expr::Unary(UnaryExpr {
                    span: DUMMY_SP,
                    op: UnaryOp::Bang,
                    arg: Box::new(Expr::Lit(Lit::Bool(Bool {
                        span: DUMMY_SP,
                        value: false,
                    }))),
                    ..Default::default()
                })),
                body: Box::new(Stmt::Switch(SwitchStmt {
                    span: DUMMY_SP,
                    discriminant: Box::new(ident_expr(&state)),
                    cases,
                    ..Default::default()
                })),
            }),
        ]);
        body.stmts = new_stmts;
        self.flattened += 1;
    }
}

// ---- transform: rename locals -------------------------------------------------------

struct RenameTransform {
    keep: std::collections::HashSet<String>,
    unresolved_mark: Mark,
    top_level_mark: Mark,
    counter: u64,
    used: HashSet<String>,
    cache: HashMap<(SyntaxContext, String), String>,
    pub renamed: usize,
}

impl RenameTransform {
    fn next_name(&mut self) -> String {
        loop {
            let name = format!("_0x{:x}", self.counter);
            self.counter += 1;
            if self.used.insert(name.clone()) {
                return name;
            }
        }
    }
}

impl VisitMut for RenameTransform {
    fn visit_mut_object_pat_prop(&mut self, prop: &mut ObjectPatProp) {
        if let ObjectPatProp::Assign(ap) = prop {
            // `{ y = 5 }` destructuring shorthand: the key IS the binding, so
            // renaming it in place would rename the property and break
            // matching. Convert to `{ y: renamed = 5 }` — original property
            // key, renamed binding (javascript-obfuscator does the same).
            if let Some(v) = &mut ap.value {
                v.visit_mut_with(self);
            }
            let key_sym = ap.key.id.sym.clone();
            self.visit_mut_ident(&mut ap.key.id);
            let renamed_sym = ap.key.id.sym.clone();
            let default = ap.value.take();
            let binding = Pat::Ident(BindingIdent {
                id: Ident {
                    span: DUMMY_SP,
                    ctxt: SyntaxContext::empty(),
                    sym: renamed_sym.into(),
                    optional: false,
                },
                type_ann: None,
            });
            let value_pat = match default {
                Some(d) => Pat::Assign(AssignPat {
                    span: DUMMY_SP,
                    left: Box::new(binding),
                    right: d,
                }),
                None => binding,
            };
            *prop = ObjectPatProp::KeyValue(KeyValuePatProp {
                key: PropName::Ident(IdentName {
                    span: DUMMY_SP,
                    sym: key_sym.into(),
                }),
                value: Box::new(value_pat),
            });
            return;
        }
        prop.visit_mut_children_with(self);
    }

    fn visit_mut_prop(&mut self, prop: &mut Prop) {
        if let Prop::Shorthand(id) = prop {
            // `{ msg }` shorthand: renaming the key would break `obj.msg`
            // accesses, so rename the binding and restore the original key.
            let key_sym = id.sym.clone();
            self.visit_mut_ident(id);
            let renamed = ident(&id.sym.to_string());
            *prop = Prop::KeyValue(KeyValueProp {
                key: PropName::Ident(IdentName {
                    span: DUMMY_SP,
                    sym: key_sym,
                }),
                value: Box::new(Expr::Ident(renamed)),
            });
            return;
        }
        prop.visit_mut_children_with(self);
    }

    fn visit_mut_ident(&mut self, id: &mut Ident) {
        if self.keep.contains(id.sym.as_str()) {
            return; // standard strategy rules: listed member names survive
        }
        let ctxt = id.ctxt;
        // empty ctxt = our synthetic helpers; the unresolved mark = runtime
        // globals (console, JSON, window, ...) — both must survive.
        if ctxt == SyntaxContext::empty() || ctxt.outer() == self.unresolved_mark {
            return;
        }
        if ctxt.outer() == self.top_level_mark {
            return; // renameGlobals: false — keep top-level names stable
        }
        let key = (ctxt, id.sym.to_string());
        if let Some(new_name) = self.cache.get(&key) {
            id.sym = new_name.clone().into();
            self.renamed += 1;
            return;
        }
        let new_name = self.next_name();
        id.sym = new_name.clone().into();
        self.cache.insert(key, new_name);
        self.renamed += 1;
    }
}

// ---- debug protection snippet ----------------------------------------------------------

// Classic javascript-obfuscator debugProtection shape (interval-driven
// `debugger;` armed by a devtools canary) PLUS a timing trap: a debugger
// pauses on the mid-snippet `debugger;`, so the wall-clock delta between two
// adjacent statements blows past the budget only while execution is held.
// Detection parks the tab in a tight `debugger;` loop - without a debugger
// attached the delta cannot exceed the threshold, so normal runs are
// unaffected (the statement is a no-op).
const DEBUG_PROTECTION_JS: &str = "(function(){var _0xdbg=function(){return new RegExp('\\\\x20debugger\\\\x20')['test'](' debugger ;')};if(_0xdbg()){var _0xt=setInterval(function(){debugger;},0xfa0);if(_0xt&&_0xt['unref']){_0xt['unref']();}}var _0t0=Date['now']();debugger;if(Date['now']()-_0t0>0x3e8){for(;;){debugger;}}})();";

// ---- function virtualization (custom bytecode VM) -----------------------------------------
//
// Pure-arithmetic leaf functions (single `return <expr>` over params and
// integer literals with + - * / % & | ^ << >> >>> and unary - ~ !) are
// compiled to postfix bytecode cells, XOR-keyed per function, and their body
// becomes `return <vm>([n,key,cells...], a, b, c)`. The interpreter is
// injected once at the top of the program (and then flows through every
// later layer - rename, CFF, dead code - like any other code).

const FNVM_OPS_BIN: &[(BinaryOp, u32)] = &[
    (BinaryOp::Add, 5), (BinaryOp::Sub, 6), (BinaryOp::Mul, 7),
    (BinaryOp::Div, 8), (BinaryOp::Mod, 9), (BinaryOp::BitAnd, 10),
    (BinaryOp::BitOr, 11), (BinaryOp::BitXor, 12), (BinaryOp::LShift, 13),
    (BinaryOp::RShift, 14), (BinaryOp::ZeroFillRShift, 15),
];

fn fnvm_encode(expr: &Expr, params: &[String], cells: &mut Vec<i32>) -> bool {
    if cells.len() > 200 {
        return false;
    }
    match expr {
        Expr::Paren(p) => fnvm_encode(&p.expr, params, cells),
        Expr::Ident(id) => {
            match params.iter().position(|p| p == &id.sym.to_string()) {
                Some(pos) => {
                    cells.push((2 + pos) as i32);
                    true
                }
                None => false,
            }
        }
        Expr::Lit(Lit::Num(n)) => {
            let v = n.value;
            // integers only, and inside the exact-int32 window so the XOR
            // cell round-trips through JS's ToInt32 (^) unchanged
            if v.fract() == 0.0 && v >= -2147483648.0 && v <= 2147483647.0 {
                cells.push(1);
                cells.push(v as i32);
                true
            } else {
                false
            }
        }
        Expr::Bin(b) => {
            let Some(code) = FNVM_OPS_BIN.iter().find(|(op, _)| *op == b.op).map(|(_, c)| *c)
            else {
                return false;
            };
            fnvm_encode(&b.left, params, cells) && fnvm_encode(&b.right, params, cells) && {
                cells.push(code as i32);
                true
            }
        }
        Expr::Unary(u) => {
            let code = match u.op {
                UnaryOp::Minus => 16,
                UnaryOp::Tilde => 17,
                UnaryOp::Bang => 18,
                _ => return false,
            };
            fnvm_encode(&u.arg, params, cells) && {
                cells.push(code);
                true
            }
        }
        _ => false,
    }
}

/// Params of a function that are all plain identifiers (<= 3 of them).
/// Each carries its resolver-assigned SyntaxContext: the replacement body is
/// parsed from a snippet (dummy contexts), so its param references must be
/// re-tagged or the later rename pass renames the declarations but not the
/// VM-call arguments (observed: ReferenceError after rename_locals).
fn fnvm_params(params: &[Param]) -> Option<Vec<(String, SyntaxContext)>> {
    fnvm_pats(params.iter().map(|p| &p.pat))
}

/// Arrow functions carry bare patterns (no Param wrapper).
fn fnvm_pats<'a>(pats: impl Iterator<Item = &'a Pat>) -> Option<Vec<(String, SyntaxContext)>> {
    let mut out = Vec::new();
    for pat in pats {
        if out.len() >= 3 {
            return None;
        }
        match pat {
            Pat::Ident(id) => out.push((id.id.sym.to_string(), id.id.ctxt)),
            _ => return None,
        }
    }
    Some(out)
}

/// Re-tag the snippet-parsed body: every identifier whose name matches a
/// parameter gets the parameter's resolver context (see fnvm_params).
struct FnVmCtxtFix<'a> {
    map: &'a [(String, SyntaxContext)],
}
impl VisitMut for FnVmCtxtFix<'_> {
    fn visit_mut_ident(&mut self, id: &mut Ident) {
        if let Some((_, cx)) = self.map.iter().find(|(n, _)| n == &id.sym.to_string()) {
            id.ctxt = *cx;
        }
    }
}

struct FnVmTransform<'a> {
    vm_name: &'a str,
    cm: Lrc<SourceMap>,
    count: usize,
    rng: &'a mut crate::obf_rng::ObfRng,
}

impl FnVmTransform<'_> {
    /// Build the replacement body `return <vm>([cells], a, b, c);` by parsing
    /// a snippet (far less error-prone than hand-building the AST).
    fn make_body(&mut self, cells: &[i32], params: &[String]) -> Option<BlockStmt> {
        use rand::Rng;
        let key: u32 = self.rng.gen::<u32>() | 1;
        let mut tbl = String::from("[");
        tbl.push_str(&cells.len().to_string());
        tbl.push(',');
        tbl.push_str(&(key as i32).to_string());
        for cell in cells {
            tbl.push(',');
            tbl.push_str(&(*cell ^ key as i32).to_string());
        }
        tbl.push(']');
        let mut args = String::new();
        for i in 0..3 {
            args.push_str(", ");
            match params.get(i) {
                Some(p) => args.push_str(p),
                None => args.push('0'),
            }
        }
        let src = format!("function __t(){{return {}({}{});}}", self.vm_name, tbl, args);
        let stmts = parse_snippet(&self.cm, "fnvm-body", &src).ok()?;
        match stmts.into_iter().next()? {
            Stmt::Decl(Decl::Fn(mut f)) => f.function.body.take(),
            _ => None,
        }
    }

    fn try_virtualize(&mut self, params: Option<Vec<(String, SyntaxContext)>>, body: &mut Option<BlockStmt>) {
        let Some(params) = params else { return };
        let Some(b) = body.as_mut() else { return };
        // eligibility: exactly one statement, `return <expr>;`
        if b.stmts.len() != 1 {
            return;
        }
        let Stmt::Return(r) = &b.stmts[0] else { return };
        let Some(expr) = &r.arg else { return };
        let mut cells: Vec<i32> = Vec::new();
        let names: Vec<String> = params.iter().map(|(n, _)| n.clone()).collect();
        if !fnvm_encode(expr, &names, &mut cells) || cells.len() < 2 {
            return;
        }
        cells.push(0); // HALT
        let Some(mut new_body) = self.make_body(&cells, &names) else { return };
        new_body.visit_mut_with(&mut FnVmCtxtFix { map: &params });
        *b = new_body;
        self.count += 1;
    }
}

impl VisitMut for FnVmTransform<'_> {
    fn visit_mut_fn_decl(&mut self, d: &mut FnDecl) {
        d.function.visit_mut_children_with(self);
        let params = fnvm_params(&d.function.params);
        self.try_virtualize(params, &mut d.function.body);
    }
    fn visit_mut_fn_expr(&mut self, e: &mut FnExpr) {
        e.function.visit_mut_children_with(self);
        let params = fnvm_params(&e.function.params);
        self.try_virtualize(params, &mut e.function.body);
    }
    fn visit_mut_arrow_expr(&mut self, a: &mut ArrowExpr) {
        a.visit_mut_children_with(self);
        let params = fnvm_pats(a.params.iter());
        let Some(params) = params else { return };
        // only expression bodies (`=> expr`); block arrows go through the
        // regular function path via FnExpr-like handling above
        if let BlockStmtOrExpr::Expr(expr) = &*a.body {
            let mut cells: Vec<i32> = Vec::new();
            let names: Vec<String> = params.iter().map(|(n, _)| n.clone()).collect();
            if fnvm_encode(expr, &names, &mut cells) && cells.len() >= 2 {
                cells.push(0);
                if let Some(mut nb) = self.make_body(&cells, &names) {
                    nb.visit_mut_with(&mut FnVmCtxtFix { map: &params });
                    a.body = Box::new(BlockStmtOrExpr::BlockStmt(nb));
                    self.count += 1;
                }
            }
        }
    }
}

/// Interpreter template; NAME is replaced with the per-build identifier.
/// Cells: [n, key, cell0^key, ...]; op fetch and CONST operands decode with
/// `^key` (JS ^ is ToInt32, matching the encoder's i32 cells exactly).
const FNVM_INTERPRETER: &str = "function NAME(t,a,b,c){var k=t[1],p=2,e=[],n=0,d,x,y;for(;;){d=t[p++]^k;if(d===0)return e[--n];if(d===1){e[n++]=t[p++]^k;continue}if(d>1&&d<5){e[n++]=d===2?a:d===3?b:c;continue}if(d>15){e[n-1]=d===16?-e[n-1]:d===17?~e[n-1]:!e[n-1];continue}y=e[--n];x=e[--n];e[n++]=d===5?x+y:d===6?x-y:d===7?x*y:d===8?x/y:d===9?x%y:d===10?x&y:d===11?x|y:d===12?x^y:d===13?x<<y:d===14?x>>y:x>>>y}}";

/// obj.prop -> obj['prop'] so property names are carried by the string
/// array (encoded) instead of appearing as plain identifiers. Object literal
/// keys get the same treatment ({alpha: 1} -> {['alpha']: 1}) - the
/// javascript-obfuscator transformObjectKeys counterpart - so a key and its
/// accesses hide together.
struct MemberToComputed {
    skip: std::collections::HashSet<String>,
}
impl MemberToComputed {
    fn computed(name: String) -> ComputedPropName {
        ComputedPropName {
            span: DUMMY_SP,
            expr: Box::new(Expr::Lit(Lit::Str(Str {
                span: DUMMY_SP,
                value: name.into(),
                raw: None,
            }))),
        }
    }
}
impl VisitMut for MemberToComputed {
    fn visit_mut_member_expr(&mut self, m: &mut MemberExpr) {
        m.visit_mut_children_with(self);
        // (`super.x` is a separate SuperPropExpr node in this swc version and
        // never reaches MemberExpr; private `#x` is MemberProp::PrivateName)
        if let MemberProp::Ident(id) = &m.prop {
            let name = id.sym.to_string();
            if self.skip.contains(&name) {
                return;
            }
            m.prop = MemberProp::Computed(Self::computed(name));
        }
    }
    fn visit_mut_prop(&mut self, p: &mut Prop) {
        p.visit_mut_children_with(self);
        // object literal keys: {alpha: 1} -> {['alpha']: 1}. Shorthand
        // ({alpha}) and methods/getters keep their form (converting a
        // shorthand key would need a value re-write; methods are not
        // string-array friendly here).
        if let Prop::KeyValue(kv) = p {
            if let PropName::Ident(id) = &kv.key {
                let name = id.sym.to_string();
                if !self.skip.contains(&name) {
                    kv.key = PropName::Computed(Self::computed(name));
                }
            }
        }
    }
}

// ---- orchestration -----------------------------------------------------------------------

fn parse_snippet(cm: &Lrc<SourceMap>, name: &str, src: &str) -> Result<Vec<Stmt>> {
    let fm = cm.new_source_file(FileName::Custom(name.to_string()).into(), src.into());
    let lexer = Lexer::new(
        Syntax::Es(Default::default()),
        Default::default(),
        StringInput::from(&*fm),
        None,
    );
    let mut p = Parser::new_from(lexer)
        .parse_program()
        .map_err(|e| anyhow::anyhow!("internal parse of {}: {:?}", name, e))?;
    Ok(match &mut p {
        Program::Module(m) => m
            .body
            .drain(..)
            .filter_map(|i| match i {
                ModuleItem::Stmt(s) => Some(s),
                _ => None,
            })
            .collect(),
        Program::Script(s) => s.body.drain(..).collect(),
    })
}

/// Insert statements at the top of the program body, after any leading
/// directive-prologue statements ('use strict' etc.).
fn splice_top(program: &mut Program, stmts: Vec<Stmt>) {
    fn is_directive_stmt(s: &Stmt) -> bool {
        matches!(s, Stmt::Expr(e) if matches!(&*e.expr, Expr::Lit(Lit::Str(_))))
    }
    match program {
        Program::Module(m) => {
            let mut idx = 0;
            while idx < m.body.len() {
                match &m.body[idx] {
                    ModuleItem::Stmt(s) if is_directive_stmt(s) => idx += 1,
                    _ => break,
                }
            }
            for (off, s) in stmts.into_iter().enumerate() {
                m.body.insert(idx + off, ModuleItem::Stmt(s));
            }
        }
        Program::Script(s) => {
            let mut idx = 0;
            while idx < s.body.len() && is_directive_stmt(&s.body[idx]) {
                idx += 1;
            }
            for (off, st) in stmts.into_iter().enumerate() {
                s.body.insert(idx + off, st);
            }
        }
    }
}

fn collect_idents(program: &Program) -> Vec<String> {
    struct C {
        out: Vec<String>,
    }
    impl Visit for C {
        fn visit_ident(&mut self, id: &Ident) {
            self.out.push(id.sym.to_string());
        }
    }
    let mut c = C { out: Vec::new() };
    program.visit_with(&mut c);
    c.out
}

pub fn obfuscate_js(source: &str, filename: &str, is_ts: bool, opts: &JsOptions, rules: &[crate::rules::Rule]) -> Result<String> {
    // SWC's hygiene/syntax-context machinery requires the scoped GLOBALS.
    let globals = swc_common::Globals::default();
    swc_common::GLOBALS.set(&globals, || obfuscate_js_inner(source, filename, is_ts, opts, rules))
}

/// Browser license-guard snippet (empty when disabled). Must be prepended
/// BEFORE the anti-tamper hash is taken so the hash covers it.
fn domain_guard(opts: &JsOptions) -> String {
    if opts.domain_lock.is_empty() {
        return String::new();
    }
    let hosts: Vec<String> = opts.domain_lock.iter()
        .map(|h| h.trim().trim_start_matches("http://").trim_start_matches("https://").split('/').next().unwrap_or("").to_string())
        .filter(|h| !h.is_empty())
        .collect();
    if hosts.is_empty() {
        return String::new();
    }
    let arr = hosts.iter().map(|h| format!("{:?}", h)).collect::<Vec<_>>().join(",");
    // Browser: location.hostname. Node: os.hostname() - the same exact-or-
    // subdomain matcher doubles as a server host binding. No host source at
    // all (workers) -> no-op, as before.
    format!(
        "(function(){{var h=(typeof location!=='undefined'&&location.hostname)||'';if(!h&&typeof process!=='undefined'&&process.versions&&process.versions.node){{try{{h=require('os').hostname();}}catch(e){{}}}}if(h&&![{arr}].some(function(d){{return h===d||h.slice(h.length-d.length-1)==='.'+d;}})){{throw new Error('blocked host');}}}})();
",
    )
}

fn obfuscate_js_inner(source: &str, filename: &str, is_ts: bool, opts: &JsOptions, rules: &[crate::rules::Rule]) -> Result<String> {
    let cm: Lrc<SourceMap> = Default::default();
    let syntax = if is_ts {
        Syntax::Typescript(TsSyntax {
            tsx: filename.ends_with(".tsx"),
            ..Default::default()
        })
    } else {
        Syntax::Es(EsSyntax {
            jsx: filename.ends_with(".jsx"),
            ..Default::default()
        })
    };

    let mut program = {
        let fm = cm.new_source_file(FileName::Custom(filename.to_string()).into(), source.into());
        let lexer = Lexer::new(syntax, Default::default(), StringInput::from(&*fm), None);
        Parser::new_from(lexer)
            .parse_program()
            .map_err(|e| anyhow::anyhow!("parse {}: {:?}", filename, e))?
    };

    // resolve scopes so local bindings get a non-empty SyntaxContext
    let unresolved_mark = Mark::new();
    let top_level_mark = Mark::new();
    program = program.apply(&mut resolver(unresolved_mark, top_level_mark, is_ts));
    if is_ts {
        // TS -> JS: drop type annotations/interfaces/type aliases so the
        // emitter produces runnable JavaScript.
        program = program.apply(&mut strip(unresolved_mark, top_level_mark));
    }

    // SWC strip() emits namespace IIFEs as a bare `function(N){...}(...)`
    // expression statement (invalid JS: parsed as a function declaration).
    // Re-wrap statement-position function/class expressions and call callees
    // in parens. (`var N;` may trail the IIFE - hoisting covers that.)
    struct NamespaceFixup;
    impl VisitMut for NamespaceFixup {
        // strip() also emits `N || N = {}` - an assignment as a direct
        // logical operand is a SyntaxError; parens never change semantics.
        fn visit_mut_bin_expr(&mut self, b: &mut BinExpr) {
            b.visit_mut_children_with(self);
            for side in [&mut b.left, &mut b.right] {
                if matches!(&**side, Expr::Assign(_)) {
                    let inner = std::mem::replace(&mut **side, Expr::Invalid(Invalid { span: DUMMY_SP }));
                    **side = Expr::Paren(ParenExpr { span: DUMMY_SP, expr: Box::new(inner) });
                }
            }
        }
        fn visit_mut_expr_stmt(&mut self, s: &mut ExprStmt) {
            s.visit_mut_children_with(self);
            match &mut *s.expr {
                Expr::Call(c) => {
                    if let Callee::Expr(ce) = &mut c.callee {
                        wrap_callable(ce);
                    }
                }
                Expr::Fn(_) | Expr::Class(_) => {
                    let inner = std::mem::replace(
                        &mut *s.expr,
                        Expr::Invalid(Invalid { span: DUMMY_SP }),
                    );
                    *s.expr = Expr::Paren(ParenExpr {
                        span: DUMMY_SP,
                        expr: Box::new(inner),
                    });
                }
                _ => {}
            }
        }
    }
    fn wrap_callable(ce: &mut Box<Expr>) {
        if matches!(&**ce, Expr::Fn(_) | Expr::Class(_)) {
            let inner = std::mem::replace(&mut **ce, Expr::Invalid(Invalid { span: DUMMY_SP }));
            *ce = Box::new(Expr::Paren(ParenExpr {
                span: DUMMY_SP,
                expr: Box::new(inner),
            }));
        }
    }
    if is_ts {
        program.visit_mut_with(&mut NamespaceFixup);
    }

    let mut rng = crate::obf_rng::rng();
    let suf = format!("{:x}", rng.gen_range(0x1000u32..0xffff));
    let ary_name = format!("_0xa{suf}");
    let get_name = format!("_0xg{suf}");
    let dec_name = format!("_0xd{suf}");
    let b64c_name = format!("_0xb{suf}");
    let rc4_key = format!("{:08x}", rng.gen::<u32>());

    // Standard strategy rules (js/ts): keep-listed literals stay plaintext,
    // and members of keep-listed classes keep their names.
    let matched = crate::rules::rules_for_lib(rules, if is_ts { "ts" } else { "js" },
        filename.rsplit_once('.').map(|(s, _)| s).unwrap_or(filename));
    let rule_keep_literals: std::collections::HashSet<String> =
        crate::rules::keep_strings(&matched).into_iter().collect();
    let mut member_keep: std::collections::HashSet<String> = std::collections::HashSet::new();
    if !opts.keep_class_patterns.is_empty() {
        struct Collector {
            pats: Vec<String>,
            out: std::collections::HashSet<String>,
        }
        impl Visit for Collector {
            fn visit_class_decl(&mut self, d: &ClassDecl) {
                self.handle(&d.ident, &d.class);
            }
            fn visit_class_expr(&mut self, e: &ClassExpr) {
                if let Some(id) = &e.ident {
                    self.handle(id, &e.class);
                }
            }
        }
        impl Collector {
            fn handle(&mut self, id: &Ident, class: &Class) {
                if self.pats.iter().any(|p| crate::rules::class_matches(p, &id.sym.to_string())) {
                    self.out.insert(id.sym.to_string());
                    for m in &class.body {
                        match m {
                            ClassMember::Method(m) => match &m.key {
                                PropName::Ident(k) => { self.out.insert(k.sym.to_string()); }
                                PropName::Str(k) => { self.out.insert(k.value.to_string()); }
                                _ => {}
                            },
                            ClassMember::ClassProp(p) => match &p.key {
                                PropName::Ident(k) => { self.out.insert(k.sym.to_string()); }
                                PropName::Str(k) => { self.out.insert(k.value.to_string()); }
                                _ => {}
                            },
                            _ => {}
                        }
                    }
                }
            }
        }
        let mut col = Collector { pats: opts.keep_class_patterns.clone(), out: std::collections::HashSet::new() };
        program.visit_with(&mut col);
        member_keep = col.out;
    }
    let keep_literals: std::collections::HashSet<String> =
        opts.keep_literals.union(&rule_keep_literals).cloned().collect();

    // -1) function virtualization first: the injected interpreter and the
    // rewritten bodies then flow through every later layer (CFF, string
    // array, dead code, renaming) like ordinary code.
    if opts.fn_vm {
        let vm_suf: u32 = rng.gen();
        let vm_name = format!("_0xv{:x}", vm_suf);
        let mut fv = FnVmTransform { vm_name: &vm_name, cm: cm.clone(), count: 0, rng: &mut rng };
        program.visit_mut_with(&mut fv);
        if fv.count > 0 {
            let src = FNVM_INTERPRETER.replace("NAME", &vm_name);
            if let Ok(stmts) = parse_snippet(&cm, "fnvm-interp", &src) {
                splice_top(&mut program, stmts);
            }
            println!("  [ok] function virtualization: {} function(s) compiled to bytecode", fv.count);
        }
    }

    // -0.5) member-access conversion: dot -> computed so property names ride
    // the string array. Keep-listed literals and kept class members stay
    // dot-form (their names must remain greppable/stable).
    if opts.member_to_computed && opts.string_array {
        let mut skip: std::collections::HashSet<String> = keep_literals.clone();
        skip.extend(member_keep.iter().cloned());
        let mut mc = MemberToComputed { skip };
        program.visit_mut_with(&mut mc);
    }

    // 0) control flow flattening runs BEFORE any encryption layer: the flow
    // is restructured first, then string-array extraction / encoding lands
    // on top of the flattened program (javascript-obfuscator parity).
    let mut fl = FlattenTransform {
        threshold: opts.control_flow_threshold,
        flattened: 0,
    };
    if opts.control_flow_flattening {
        program.visit_mut_with(&mut fl);
    }

    // 1) string array: collect + replace usages
    // split long literals FIRST so each fragment is interned separately
    if opts.split_strings {
        let mut sst = SplitStrings {
            keep: keep_literals.clone(),
            min_len: 10,
            max_len: if opts.encrypt_resources { 48 } else { usize::MAX },
            split: 0,
        };
        program.visit_mut_with(&mut sst);
    }
    let mut st = StringTransform::new(get_name.clone(), keep_literals);
    if opts.string_array && opts.string_array_calls {
        st.aliases = vec![format!("_0xw{suf}a"), format!("_0xw{suf}b")];
    }
    st.encrypt_resources = opts.encrypt_resources;
    st.res_key = crate::obf_rng::rng().gen::<u8>();
    if opts.string_array || opts.encrypt_resources {
        program.visit_mut_with(&mut st);
    }

    // 2) numbers -> expressions
    let mut nt = NumbersTransform { changed: 0 };
    if opts.numbers_to_expressions {
        program.visit_mut_with(&mut nt);
    }

    // 3) dead code injection (blocks/functions only)
    let mut dc = DeadCodeTransform {
        threshold: opts.dead_code_threshold,
        injected: 0,
    };
    if opts.dead_code {
        program.visit_mut_with(&mut dc);
    }

    // 4) (flattening now runs first - see step 0)

    // 5) insert string-array helpers at the top
    if opts.string_array && !st.strings.is_empty() {
        let encoded: Vec<String> = st
            .strings
            .iter()
            .map(|s| match opts.string_array_encoding.as_str() {
                "hex" => hex_encode(s.as_bytes()),
                "base64" => b64_encode(s.as_bytes()),
                "rc4" => b64_encode(&rc4_crypt(rc4_key.as_bytes(), s.as_bytes())),
                "rot" => rot_encode(s, rot_key(&rc4_key)),
                _ => s.clone(),
            })
            .collect();
        let helpers = build_helper_source(
            &ary_name,
            &get_name,
            &dec_name,
            &b64c_name,
            &rc4_key,
            &encoded,
            &opts.string_array_encoding,
            opts.string_array_rotate,
            &st.aliases,
        );
        let helper_stmts = parse_snippet(&cm, "helpers.js", &helpers)?;
        splice_top(&mut program, helper_stmts);
    }

    // 6) debug protection
    if opts.debug_protection {
        let stmts = parse_snippet(&cm, "dp.js", DEBUG_PROTECTION_JS)?;
        splice_top(&mut program, stmts);
    }

    // 7) rename locals (helpers inserted above carry no resolved context, so
    //    they are untouched)
    if opts.rename_locals {
        let used: HashSet<String> = collect_idents(&program).into_iter().collect();
        let mut rt = RenameTransform {
            keep: member_keep,
            unresolved_mark,
            top_level_mark,
            counter: 1,
            used,
            cache: HashMap::new(),
            renamed: 0,
        };
        program.visit_mut_with(&mut rt);
    }

    // 7a) object-key transformation (conservative): rename provably-internal
    // object literal keys and their dot/string accesses
    if opts.control_flow_flattening || opts.dead_code {
        let mut usage = KeyUsage {
            dot: Default::default(),
            str: Default::default(),
            lit: Default::default(),
            other_str: Default::default(),
            ident: Default::default(),
        };
        program.visit_with(&mut usage);
        let mut okt = ObjectKeysTransform::new();
        okt.plan(&usage, &opts.keep_literals);
        if !okt.map.is_empty() {
            program.visit_mut_with(&mut okt);
        }
    }

    // 7b) function reordering: top-level function DECLARATIONS hoist, so
    // shuffling their declaration positions among their own slots changes
    // nothing semantically while defeating order-based diffing. Exported
    // declarations stay put.
    if opts.control_flow_flattening || opts.dead_code {
        use rand::seq::SliceRandom;
        let mut rng = crate::obf_rng::rng();
        match &mut program {
            swc_ecma_ast::Program::Module(m) => {
                let mut slots: Vec<usize> = m.body.iter().enumerate()
                    .filter(|(_, it)| matches!(it,
                        swc_ecma_ast::ModuleItem::Stmt(swc_ecma_ast::Stmt::Decl(
                            swc_ecma_ast::Decl::Fn(f))) if f.function.body.is_some()))
                    .map(|(i, _)| i).collect();
                if slots.len() > 1 {
                    let mut decls: Vec<swc_ecma_ast::ModuleItem> = slots.iter()
                        .map(|&i| std::mem::replace(&mut m.body[i],
                            swc_ecma_ast::ModuleItem::Stmt(swc_ecma_ast::Stmt::Empty(
                                swc_ecma_ast::EmptyStmt { span: Default::default() }))))
                        .collect();
                    decls.shuffle(&mut rng);
                    for (slot, d) in slots.iter().zip(decls) {
                        m.body[*slot] = d;
                    }
                }
            }
            swc_ecma_ast::Program::Script(s) => {
                let mut slots: Vec<usize> = s.body.iter().enumerate()
                    .filter(|(_, st)| matches!(st,
                        swc_ecma_ast::Stmt::Decl(swc_ecma_ast::Decl::Fn(f)) if f.function.body.is_some()))
                    .map(|(i, _)| i).collect();
                if slots.len() > 1 {
                    let mut decls: Vec<swc_ecma_ast::Stmt> = slots.iter()
                        .map(|&i| std::mem::replace(&mut s.body[i],
                            swc_ecma_ast::Stmt::Empty(
                                swc_ecma_ast::EmptyStmt { span: Default::default() })))
                        .collect();
                    decls.shuffle(&mut rng);
                    for (slot, d) in slots.iter().zip(decls) {
                        s.body[*slot] = d;
                    }
                }
            }
        }
    }

    // 8) codegen
    let mut buf = Vec::new();
    {
        let mut cfg = Config::default();
        cfg.minify = opts.compact;
        let writer = JsWriter::new(cm.clone(), "\n", &mut buf, None);
        let mut emitter = Emitter {
            cfg,
            cm: cm.clone(),
            comments: None,
            wr: writer,
        };
        emitter
            .emit_program(&program)
            .map_err(|e| anyhow::anyhow!("codegen: {}", e))?;
    }
    let out = String::from_utf8(buf).context("codegen utf8")?;
    // Self-verify: the obfuscated output must re-parse. Catches any
    // transform/codegen mismatch before it reaches the user.
    {
        let probe_cm: Lrc<SourceMap> = Default::default();
        let probe_fm = probe_cm.new_source_file(
            FileName::Custom("verify.js".to_string()).into(),
            out.clone().into(),
        );
        // JSX-bearing inputs (.tsx/.jsx) emit JSX syntax - verify with the
        // matching syntax, plain JS otherwise
        let verify_syntax = if filename.ends_with(".tsx") || filename.ends_with(".jsx") {
            Syntax::Typescript(TsSyntax { tsx: true, ..Default::default() })
        } else {
            Syntax::Es(Default::default())
        };
        let lexer = Lexer::new(
            verify_syntax,
            Default::default(),
            StringInput::from(&*probe_fm),
            None,
        );
        if let Err(e) = Parser::new_from(lexer).parse_program() {
            // TEMP-DEBUG: dump emitted output for diagnosis
            let _ = std::fs::write("obf-selfverify-dump.js", &out);
            return Err(anyhow::anyhow!("obfuscator self-verify failed (invalid JS emitted): {:?} (dumped to obf-selfverify-dump.js)", e));
        }
    }
    let guard = domain_guard(opts);
    let mut out = format!("{guard}{out}");
    // watermark goes INSIDE the integrity hashes: every wrap branch below
    // hashes `out`, and a line appended after the wrap would make the
    // runtime reconstruction mismatch (silent exit 1 on every launch)
    if let Some(wm) = &opts.watermark {
        out.push_str(&format!("
// {}
", crate::watermark::marker(wm)));
    }
    if opts.serial_seed.is_some() || opts.password_digest.is_some() {
        // Console prompts: Node reads fd 0 synchronously (TTY + piped);
        // browsers use prompt(). Environments with neither (workers) skip
        // the gate, mirroring the domain lock's no-location fail-open.
        let mut g = String::new();
        g.push_str("(function(){\n");
        g.push_str("var _isN=typeof process!=='undefined'&&process.versions&&process.versions.node;\n");
        g.push_str("var _die=function(){if(_isN){process.exit(1);}throw new Error('denied');};\n");
        g.push_str("var _rl=null;\n");
        g.push_str("if(_isN){_rl=function(pr){process.stdout.write(pr);var b=Buffer.alloc(1);var s='';for(;;){var n;try{n=require('fs').readSync(0,b,0,1,null);}catch(e){if(e.code==='EAGAIN')continue;break;}if(!n)break;var c=b.toString();if(c==='\\n')break;if(c!=='\\r')s+=c;if(s.length>256)break;}return s;};}\n");
        g.push_str("else if(typeof prompt==='function'){_rl=function(pr){var r=prompt(pr);return r===null?'':r;};}\n");
        g.push_str("else{return;}\n");
        if let Some(seed) = opts.serial_seed {
            g.push_str(&format!(
                "var _s=_rl('Enter serial: ').trim().toUpperCase();var _ok=false;\
if(_s.length===17&&_s[8]==='-'){{var _a={useed};for(var _i=0;_i<8;_i++){{_a=(_a*31+_s.charCodeAt(_i))>>>0;}}if(('00000000'+_a.toString(16).toUpperCase()).slice(-8)===_s.slice(9))_ok=true;}}\
if(!_ok)_die();\n", useed = seed as u32));
        }
        if let Some(dig) = &opts.password_digest {
            // compact sync SHA-1 (validated against node crypto on the FIPS
            // vectors + UTF-8 + multi-block inputs before shipping)
            g.push_str("function _sha1(s){var m=unescape(encodeURIComponent(s)),l=m.length,H=[0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0],w=new Array(80),ml=l*8,i,t;");
            g.push_str("m+=String.fromCharCode(0x80);while(m.length%64!=56)m+=String.fromCharCode(0);");
            g.push_str("m+=String.fromCharCode(0,0,0,0,(ml>>>24)&255,(ml>>>16)&255,(ml>>>8)&255,ml&255);");
            g.push_str("for(var blk=0;blk<m.length;blk+=64){for(t=0;t<16;t++)w[t]=(m.charCodeAt(blk+t*4)<<24)|(m.charCodeAt(blk+t*4+1)<<16)|(m.charCodeAt(blk+t*4+2)<<8)|m.charCodeAt(blk+t*4+3);");
            g.push_str("for(t=16;t<80;t++){var x=w[t-3]^w[t-8]^w[t-14]^w[t-16];w[t]=(x<<1)|(x>>>31);}");
            g.push_str("var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4];");
            g.push_str("for(t=0;t<80;t++){var f,k;if(t<20){f=(b&c)|(~b&d);k=0x5A827999;}else if(t<40){f=b^c^d;k=0x6ED9EBA1;}else if(t<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDC;}else{f=b^c^d;k=0xCA62C1D6;}");
            g.push_str("var tmp=((((a<<5)|(a>>>27))+f+e+k+w[t])|0);e=d;d=c;c=(b<<30)|(b>>>2);b=a;a=tmp;}");
            g.push_str("H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;}");
            g.push_str("var out='';for(i=0;i<5;i++){var hh=(H[i]>>>0).toString(16);while(hh.length<8)hh='0'+hh;out+=hh;}return out.toUpperCase();}\n");
            g.push_str(&format!(
                "var _pw=_rl('Enter password: ');\
if(_sha1(_pw)!=='{dig}')_die();\n"));
        }
        g.push_str("})();\n");
        let out2 = format!("{g}{out}");
        let out = out2;
        let out = if opts.anti_tamper { apply_js_anti_tamper(out) } else { out };
        return Ok(if opts.self_defend { self_defend_wrap(out) } else { out });
    }
    if opts.lock_hwid.is_some() || opts.lock_lic.is_some() {
        // Node-only machine/license locks (browser JS has no machine identity:
        // the guard is a no-op there). Injected before the integrity hashes.
        let mut g = String::new();
        g.push_str("(function(){\n");
        g.push_str("if(typeof process==='undefined'||!process.versions||!process.versions.node)return;\n");
        g.push_str("var _g=function(){try{var o=require('child_process').execSync('reg query \"HKLM\\\\SOFTWARE\\\\Microsoft\\\\Cryptography\" /v MachineGuid',{stdio:['ignore','pipe','ignore']}).toString();var m=o.match(/MachineGuid\\s+REG_SZ\\s+([0-9a-fA-F-]+)/);return m?m[1]:null;}catch(e){return null;}};\n");
        if let Some(hw) = opts.lock_hwid {
            g.push_str(&format!(
                "var _v=_g();if(_v!==null){{var h=require('crypto').createHash('sha1').update(_v,'utf8').digest();if(h.readBigUInt64LE(0)!=={hw}n)process.exit(1);}}\n"));
        }
        if let Some((blob64, siglen)) = &opts.lock_lic {
            g.push_str(&format!(
                "try{{\n\
var _p=__filename.replace(/\\.[^.\\\\/]*$/,'')+'.lic';\n\
var _d=require('fs').readFileSync(_p);\n\
if(_d.length<20+{siglen}||_d.readUInt32LE(0)!==0x3143494C)process.exit(1);\n\
var _e=_d.readBigInt64LE(12);\n\
if(_e!==0n){{var _nw=BigInt(Date.now()-new Date().getTimezoneOffset()*60000+62135596800000)*10000n;if(_nw>_e)process.exit(1);}}\n\
var _m=_d.readBigUInt64LE(4);\n\
if(_m!==0n){{var _v2=_g();if(_v2===null)process.exit(1);var _h2=require('crypto').createHash('sha1').update(_v2,'utf8').digest();if(_h2.readBigUInt64LE(0)!==_m)process.exit(1);}}\n\
var _b=Buffer.from('{blob64}','base64');\n\
var _bl=_b.readUInt32LE(12)/8,_ex=_b.readUInt32LE(16);\n\
function _u(x){{return x.toString('base64').replace(/\\+/g,'-').replace(/\\//g,'_').replace(/=+$/,'');}}\n\
var _eh=_ex.toString(16);if(_eh.length%2)_eh='0'+_eh;\n\
var _k=require('crypto').createPublicKey({{key:{{kty:'RSA',n:_u(Buffer.from(_b.slice(20,20+_bl)).reverse()),e:_u(Buffer.from(_eh,'hex'))}},format:'jwk'}});\n\
if(!require('crypto').verify('sha1',_d.slice(0,20),{{key:_k,padding:require('crypto').constants.RSA_PKCS1_PADDING}},_d.slice(20,20+{siglen})))process.exit(1);\n\
}}catch(_x){{process.exit(1);}}\n"));
        }
        g.push_str("})();
");
        let out2 = format!("{g}{out}");
        let out = out2;
        let out = if opts.anti_tamper { apply_js_anti_tamper(out) } else { out };
        return Ok(if opts.self_defend { self_defend_wrap(out) } else { out });
    }
    if let Some(ms) = opts.expire_ms {
        // Date.now() is UTC-based epoch ms, so this matches the native UTC
        // day boundary; the message is deliberately generic.
        let out2 = format!("(function(){{if(Date.now()>{ms}){{throw new Error('expired');}}}})();
{out}");
        let out = out2;
        let out = if opts.anti_tamper { apply_js_anti_tamper(out) } else { out };
        return Ok(if opts.self_defend { self_defend_wrap(out) } else { out });
    }
    if opts.anti_tamper {
        let out = apply_js_anti_tamper(out);
        return Ok(if opts.self_defend { self_defend_wrap(out) } else { out });
    }
    Ok(if opts.self_defend { self_defend_wrap(out) } else { out })
}

/// selfDefending wrap (see JsOptions::self_defend). The whole output becomes
/// the body of a named function; at startup its toString() is hashed
/// (FNV-1a-32, matching at obfuscation time) and compared to the constant
/// embedded in the wrapper. The constant is a fixed point of the hash over
/// the final text (iterated substitution converges in a couple of rounds),
/// so any edit - beautifiers included - desyncs the check.
fn self_defend_wrap(out: String) -> String {
    fn fnv32(s: &str) -> u32 {
        let mut h: u32 = 0x811c_9dc5;
        for b in s.bytes() {
            h ^= b as u32;
            h = h.wrapping_mul(0x0100_0193);
        }
        h
    }
    let mut holder = "_0xholder".to_string();
    while out.contains(&holder) { holder.push('_'); }
    let hasher = "_0xsdhash";
    // the runtime hashes holder.toString() = exactly this text (spec: the
    // function's source as written); the hash constant lives OUTSIDE the
    // holder, so a single pass - no fixed point needed
    let holder_src = format!("function(){{
{}
}}", out);
    let h = fnv32(&holder_src);
    format!(
        ";(function(){{function {hasher}(s){{var h=-2128831035;for(var i=0;i<s.length;i++){{h^=s.charCodeAt(i);h=Math.imul(h,16777619)>>>0}}return h>>>0}}var {holder}={holder_src};if({hasher}({holder}.toString())!=={h}){{while(1){{}}}}return {holder}();}})();",
    )
}

pub fn apply_js_anti_tamper(text: String) -> String {
    let marker = format!("//__AT__{:08x}__", crate::obf_rng::rng().gen::<u32>());
    // the body must end with a newline so the trailing marker line cannot
    // glue onto the last body line
    let text = if text.ends_with('\n') { text } else { format!("{text}\n") };
    // a shebang is only valid on line 1: emit it ABOVE the checker. It stays
    // part of the hashed body - the runtime filter strips only marker lines,
    // so its reconstruction still equals `text` byte for byte.
    let (head, body) = if text.starts_with("#!") {
        let i = text.find('\n').unwrap(); // guaranteed by the trailing-newline fixup
        (text[..=i].to_string(), text[i + 1..].to_string())
    } else {
        (String::new(), text.clone())
    };
    // The checker line and the trailing marker line both contain `marker`, so
    // the runtime filter removes exactly those two lines and rejoins the
    // remaining lines into the body bytes below (split/join on \n is the
    // identity for the untouched middle). Hashing the body directly keeps
    // both sides byte-identical with no circularity. Node-only: guarded by
    // typeof require and try/catch, so browsers/bundlers no-op safely.
    let hash = crate::sha256::sha256_hex(text.as_bytes());
    let checker = format!(
        "try{{if(typeof require==='function'){{const fs=require('fs'),c=require('crypto');const nm=fs.readFileSync(__filename,'utf8').split('\\n').filter(l=>!l.includes({marker:?})).join('\\n');if(c.createHash('sha256').update(nm).digest('hex')!=={hash:?})process.exit(1);}}}}catch(_){{}}\n"
    );
    format!("{head}{checker}{body}{marker} {hash}\n")
}

// ---------------------------------------------------------------- tests ----


// ---------------------------------------------------------------- tests ----
#[cfg(test)]
mod tests {
    use super::*;

    fn opts_all_on() -> JsOptions {
        JsOptions {
            fn_vm: false,
            member_to_computed: false,
            string_array: true,
            string_array_encoding: "base64".into(),
            string_array_rotate: true,
            string_array_calls: true,
            split_strings: true,
            rename_locals: true,
            numbers_to_expressions: true,
            dead_code: true,
            dead_code_threshold: 1.0,
            control_flow_flattening: true,
            control_flow_threshold: 1.0,
            debug_protection: true,
            encrypt_resources: false,
            anti_tamper: false,
            compact: true,
            keep_literals: Default::default(),
            keep_class_patterns: vec![],
            domain_lock: vec![],
            self_defend: false,
            watermark: None,
            expire_ms: None,
            lock_hwid: None,
            lock_lic: None,
            serial_seed: None,
            password_digest: None,
        }
    }

    #[test]
    fn cook_js_string_escapes() {
        assert_eq!(cook_js_string("hello").as_deref(), Some("hello"));
        assert_eq!(cook_js_string("\\u0041B\\u0042").as_deref(), Some("ABB"));
        assert_eq!(cook_js_string("\\x41\\x42").as_deref(), Some("AB"));
        // astral pair via escapes (SWC leaves Str.value raw for these)
        assert_eq!(
            cook_js_string("\\uD83D\\uDE00 emoji").as_deref(),
            Some("\u{1F600} emoji")
        );
        assert_eq!(cook_js_string("\\u{1F600}").as_deref(), Some("\u{1F600}"));
        assert_eq!(cook_js_string("a\\tb\\nc").as_deref(), Some("a\tb\nc"));
        assert_eq!(cook_js_string("q\\\"q").as_deref(), Some("q\"q"));
        assert_eq!(cook_js_string("back\\\\slash").as_deref(), Some("back\\slash"));
        // lone surrogates cannot be represented - must fall back
        assert!(cook_js_string("\\uD83D").is_none());
        // unknown escape = the char itself (JS semantics)
        assert_eq!(cook_js_string("\\d\\ ").as_deref(), Some("d "));
    }

    #[test]
    fn ts_namespace_emits_parseable_js() {
        let src = "namespace N { export const v = 1; }\nconsole.log(N.v);\n";
        let out = obfuscate_js(src, "t.ts", true, &opts_all_on(), &[]).unwrap();
        let globals = swc_common::Globals::default();
        swc_common::GLOBALS.set(&globals, || {
            let cm: Lrc<SourceMap> = Default::default();
            let fm = cm.new_source_file(FileName::Custom("v.js".into()).into(), out.into());
            let lexer = Lexer::new(
                Syntax::Es(Default::default()),
                Default::default(),
                StringInput::from(&*fm),
                None,
            );
            Parser::new_from(lexer)
                .parse_program()
                .expect("namespace output must re-parse");
        });
    }

    #[test]
    fn ts_namespace_roundtrip_structure() {
        let src = "namespace N { export function f() { return 42; } }\nconsole.log(N.f());\n";
        let out = obfuscate_js(src, "t.ts", true, &opts_all_on(), &[]).unwrap();
        assert!(
            out.contains("(function"),
            "IIFE must be parenthesized: {}",
            &out[..out.len().min(400)]
        );
    }

    #[test]
    fn strict_directive_survives_flattening() {
        let src = "function f() {\n    \"use strict\";\n    var a = 1;\n    var b = 2;\n    var c = 3;\n    var d = 4;\n    var e = 5;\n    return a + b + c + d + e;\n}\nconsole.log(f());\n";
        let out = obfuscate_js(src, "s.js", false, &opts_all_on(), &[]).unwrap();
        let pos_dir = out.find("\"use strict\"").expect("directive present");
        let fn_pos = out[..pos_dir].rfind("function").expect("inside function");
        let body_start = out[fn_pos..].find('{').map(|p| fn_pos + p).unwrap();
        let between = &out[body_start + 1..pos_dir];
        assert!(
            !between.contains("switch") && !between.contains("_0xs"),
            "directive must precede the flattened switch: {:?}",
            between
        );
    }

    #[test]
    fn astral_escaped_strings_roundtrip() {
        let src = "var g = \"\\uD83D\\uDE00 emoji\";\nconsole.log(g.length, [...g].length, g.codePointAt(0).toString(16));\n";
        let out = obfuscate_js(src, "a.js", false, &opts_all_on(), &[]).unwrap();
        assert!(
            !out.contains("\\uD83D"),
            "raw escape must not leak: {}",
            &out[..out.len().min(300)]
        );
    }
}

// ---------------------------------------------------------------- object keys

/// transformObjectKeys (conservative): renames object-literal keys that are
/// provably internal - the key name appears ONLY in property positions
/// (literal keys, dot accesses, and matching string-literal computed
/// accesses) and never as a plain identifier, never in an unrelated string
/// literal, and never on the builtin deny-list. Anything ambiguous is kept.
struct ObjectKeysTransform {
    map: std::collections::HashMap<String, String>,
}

/// Property names that must never be renamed (builtins / tooling / DOM).
const KEY_DENYLIST: &[&str] = &[
    "constructor", "prototype", "__proto__", "length", "name", "displayName",
    "toString", "toLocaleString", "valueOf", "hasOwnProperty", "isPrototypeOf",
    "propertyIsEnumerable", "toJSON", "value", "writable", "enumerable",
    "configurable", "get", "set", "apply", "call", "bind", "arguments",
    "caller", "callee", "this", "window", "document", "global", "globalThis",
    "default", "__esModule", "__await", "__rest", "__import", "__export",
    "then", "catch", "finally", "status", "type", "data", "target", "currentTarget",
    "preventDefault", "stopPropagation", "style", "className", "classList", "id",
    "href", "src", "width", "height", "top", "left", "right", "bottom", "title",
    "map", "filter", "reduce", "forEach", "find", "some", "every", "push", "pop",
    "shift", "unshift", "slice", "splice", "indexOf", "lastIndexOf", "join",
    "split", "trim", "toLowerCase", "toUpperCase", "replace", "search", "test",
    "exec", "match", "matchAll", "keys", "values", "entries", "add", "delete",
    "clear", "has", "next", "done", "message", "stack", "code", "errno",
    "Symbol", "iterator", "asyncIterator", "observable", "x", "y", "z",
    "error", "result", "response", "body", "headers", "method", "url", "path",
    "query", "params", "children", "props", "state", "setState", "render",
    "componentDidMount", "componentWillUnmount", "useState", "useEffect",
];

struct KeyUsage {
    dot: std::collections::HashSet<String>,
    str: std::collections::HashSet<String>,
    lit: std::collections::HashSet<String>,
    other_str: std::collections::HashSet<String>,
    ident: std::collections::HashSet<String>,
}

impl Visit for KeyUsage {
    fn visit_member_expr(&mut self, m: &swc_ecma_ast::MemberExpr) {
        match &m.prop {
            swc_ecma_ast::MemberProp::Ident(i) => { self.dot.insert(i.sym.to_string()); }
            swc_ecma_ast::MemberProp::Computed(c) => {
                if let swc_ecma_ast::Expr::Lit(swc_ecma_ast::Lit::Str(s)) = &*c.expr {
                    self.str.insert(s.value.to_string());
                }
            }
            _ => {}
        }
        m.visit_children_with(self);
    }
    fn visit_object_lit(&mut self, o: &swc_ecma_ast::ObjectLit) {
        for p in &o.props {
            if let swc_ecma_ast::PropOrSpread::Prop(prop) = p {
                match &**prop {
                    swc_ecma_ast::Prop::KeyValue(kv) => {
                        if let swc_ecma_ast::PropName::Ident(i) = &kv.key {
                            self.lit.insert(i.sym.to_string());
                        }
                    }
                    swc_ecma_ast::Prop::Method(m) => {
                        if let swc_ecma_ast::PropName::Ident(i) = &m.key {
                            self.lit.insert(i.sym.to_string());
                        }
                    }
                    _ => {}
                }
            }
        }
        o.visit_children_with(self);
    }
    fn visit_str(&mut self, s: &swc_ecma_ast::Str) {
        self.other_str.insert(s.value.to_string());
        s.visit_children_with(self);
    }
    fn visit_binding_ident(&mut self, i: &swc_ecma_ast::BindingIdent) {
        self.ident.insert(i.id.sym.to_string());
        i.visit_children_with(self);
    }
    fn visit_ident(&mut self, i: &swc_ecma_ast::Ident) {
        self.ident.insert(i.sym.to_string());
        i.visit_children_with(self);
    }
    // member-expression property identifiers are NOT plain identifiers:
    // override to avoid counting them (visit_member_expr already handles them)
    fn visit_ident_name(&mut self, _i: &swc_ecma_ast::IdentName) {}
}


impl ObjectKeysTransform {
    fn new() -> Self {
        Self { map: std::collections::HashMap::new() }
    }
    /// build the rename decision from usage facts
    fn plan(&mut self, usage: &KeyUsage, keep: &std::collections::HashSet<String>) {
        for name in &usage.lit {
            if name.len() < 3 || KEY_DENYLIST.contains(&name.as_str()) { continue }
            if keep.contains(name) { continue }
            if usage.ident.contains(name) { continue }        // used as a variable/binding
            if usage.other_str.contains(name) && !usage.str.contains(name) { continue } // loose string key
            if usage.dot.contains(name) && !usage.lit.contains(name) { continue }
            // appears in literal keys and (dot or matching computed-string) only
            let new = format!("_0xk{:06x}", crate::obf_rng::rng().gen::<u32>() & 0xffffff);
            self.map.insert(name.clone(), new);
        }
    }
}

impl VisitMut for ObjectKeysTransform {
    fn visit_mut_prop_name(&mut self, n: &mut swc_ecma_ast::PropName) {
        n.visit_mut_children_with(self);
        if let swc_ecma_ast::PropName::Ident(i) = n {
            if let Some(new) = self.map.get(&i.sym.to_string()) {
                i.sym = new.as_str().into();
                i.span = swc_common::Span::default();
            }
        }
    }
    fn visit_mut_member_expr(&mut self, m: &mut swc_ecma_ast::MemberExpr) {
        m.visit_mut_children_with(self);
        if let swc_ecma_ast::MemberProp::Ident(i) = &mut m.prop {
            if let Some(new) = self.map.get(&i.sym.to_string()) {
                i.sym = new.as_str().into();
                i.span = swc_common::Span::default();
            }
        }
    }
    fn visit_mut_expr(&mut self, e: &mut swc_ecma_ast::Expr) {
        e.visit_mut_children_with(self);
        // computed string-literal access: obj["key"] -> obj["new"]
        if let swc_ecma_ast::Expr::Member(m) = e {
            if let swc_ecma_ast::MemberProp::Computed(c) = &mut m.prop {
                if let swc_ecma_ast::Expr::Lit(swc_ecma_ast::Lit::Str(s)) = &mut *c.expr {
                    if let Some(new) = self.map.get(&s.value.to_string()) {
                        s.value = new.as_str().into();
                        s.raw = None;
                    }
                }
            }
        }
    }
}
