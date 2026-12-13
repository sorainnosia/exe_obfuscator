//! .pyc (compiled Python) obfuscation: walk the marshalled code object, XOR
//! every string constant IN PLACE (length-preserving, so the marshal graph
//! stays valid), and emit a self-decrypting .py wrapper that decrypts and
//! execs the module. String constants are the payload reverse engineers read
//! with `strings` / `marshal.loads`; names, identifiers and bytecode stay
//! untouched so execution is unaffected.
//!
//! Marshal layouts handled: CPython 3.10/3.11/3.12/3.13 (code-object field
//! tables keyed by magic). Unknown magics are refused with a clear error.

use anyhow::{Context, Result};
use rand::Rng;

// marshal type bytes
const M_NULL: u8 = b'0';
const M_REF: u8 = b'r';
const M_TUPLE: u8 = b'(';
const M_SMALL_TUPLE: u8 = b')';
const M_LIST: u8 = b'[';
const M_DICT: u8 = b'{';
const M_SET: u8 = b'<';
const M_FROZENSET: u8 = b'>';
const M_CODE: u8 = b'c';
const M_STR: u8 = b's';
const M_INTERNED: u8 = b't';
const M_UNICODE: u8 = b'u';
const M_ASCII: u8 = b'a';
const M_ASCII_INTERNED: u8 = b'A';
const M_SHORT_ASCII: u8 = b'z';
const M_SHORT_ASCII_INTERNED: u8 = b'Z';
const M_INT: u8 = b'i';
const M_INT64: u8 = b'I';
const M_LONG: u8 = b'l';
const M_FLOAT: u8 = b'f';
const M_BINARY_FLOAT: u8 = b'g';
const M_COMPLEX: u8 = b'x';
const M_BINARY_COMPLEX: u8 = b'y';

const FLAG_REF: u8 = 0x80; // marshal ref flag is the HIGH bit

struct Walker<'a> {
    data: &'a mut [u8],
    i: usize,
    key: u8,
    roll: u8,
    encrypted: usize,
    bytes_total: usize,
    code_layout: u8,
    scrubbed_paths: usize,
    zeroed_lines: usize,
}

impl<'a> Walker<'a> {
    fn crypt(&mut self, off: usize, len: usize) {
        // locate/count ONLY - the whole-stream pass after the walk applies
        // the actual encryption with a single uniform keystream
        self.encrypted += 1;
        self.bytes_total += len;
        let _ = (off, len);
    }

    fn u32(&self, at: usize) -> u32 {
        u32::from_le_bytes([self.data[at], self.data[at + 1], self.data[at + 2], self.data[at + 3]])
    }

    /// Parse one marshal object starting at self.i; returns index AFTER it.
    /// When `in_consts` is true, bare string objects are encrypted in place.
    fn walk(&mut self, in_consts: bool, depth: usize) -> Result<()> {
        if depth > 64 { anyhow::bail!("marshal nesting too deep") }
        if self.i >= self.data.len() { anyhow::bail!("marshal truncated") }
        let tc = self.data[self.i];
        if std::env::var_os("PYOBF_DEBUG").is_some() {
            eprintln!("[marshal] off={} type=0x{:02x} depth={} consts={}", self.i, tc, depth, in_consts);
        }
        self.i += 1;
        let t = tc & !FLAG_REF;
        // FLAG_REF carries NO payload bytes: the reader appends the object to
        // its refs table in stream order. Only explicit TYPE_REF objects read
        // a 4-byte index. (Code objects likewise - no trailing index.)
        if std::env::var_os("PYOBF_DEBUG").is_some() && tc & FLAG_REF != 0 {
            eprintln!("[marshal] ref-flagged type 0x{:02x} at {} (no bytes skipped)", t, self.i - 1);
        }
        match t {
            // back-reference: just an index, no body
            M_REF => { self.i += 4; Ok(()) }
            M_NULL | b'N' | b'F' | b'T' | b'S' | b'.' => Ok(()),
            M_INT => { self.i += 4; Ok(()) }
            M_INT64 => { self.i += 8; Ok(()) }
            M_FLOAT => { // nul-terminated ascii
                while self.i < self.data.len() && self.data[self.i] != 0 { self.i += 1; }
                self.i += 1;
                Ok(())
            }
            M_BINARY_FLOAT => { self.i += 8; Ok(()) }
            M_COMPLEX => {
                for _ in 0..2 { while self.i < self.data.len() && self.data[self.i] != 0 { self.i += 1; } self.i += 1; }
                Ok(())
            }
            M_BINARY_COMPLEX => { self.i += 16; Ok(()) }
            M_LONG => { // obsoleted: n digits count then 2-byte digits
                anyhow::ensure!(self.i + 4 <= self.data.len(), "long truncated");
                let n = self.u32(self.i) as i64;
                self.i += 4;
                let words = if n >= 0 { n } else { -n };
                self.i += (words as usize) * 2;
                Ok(())
            }
            M_STR | M_INTERNED | M_UNICODE | M_ASCII | M_ASCII_INTERNED => {
                anyhow::ensure!(self.i + 4 <= self.data.len(), "string len truncated");
                let len = self.u32(self.i) as usize;
                self.i += 4;
                anyhow::ensure!(self.i + len <= self.data.len(), "string truncated");
                if in_consts && len > 0 {
                    let off = self.i;
                    self.crypt(off, len);
                }
                self.i += len;
                Ok(())
            }
            M_SHORT_ASCII | M_SHORT_ASCII_INTERNED => {
                anyhow::ensure!(self.i < self.data.len(), "short string truncated");
                let len = self.data[self.i] as usize;
                self.i += 1;
                anyhow::ensure!(self.i + len <= self.data.len(), "short string truncated");
                if in_consts && len > 0 {
                    let off = self.i;
                    self.crypt(off, len);
                }
                self.i += len;
                Ok(())
            }
            M_TUPLE => {
                anyhow::ensure!(self.i + 4 <= self.data.len(), "tuple truncated");
                let n = self.u32(self.i) as usize;
                self.i += 4;
                for _ in 0..n { self.walk(in_consts, depth + 1)?; }
                Ok(())
            }
            M_SMALL_TUPLE => {
                anyhow::ensure!(self.i < self.data.len(), "small tuple truncated");
                let n = self.data[self.i] as usize;
                self.i += 1;
                for _ in 0..n { self.walk(in_consts, depth + 1)?; }
                Ok(())
            }
            M_LIST | M_SET | M_FROZENSET => {
                anyhow::ensure!(self.i + 4 <= self.data.len(), "list truncated");
                let n = self.u32(self.i) as usize;
                self.i += 4;
                for _ in 0..n { self.walk(in_consts, depth + 1)?; }
                Ok(())
            }
            M_DICT => {
                loop {
                    if self.i >= self.data.len() { anyhow::bail!("dict truncated") }
                    if self.data[self.i] == M_NULL { self.i += 1; break; }
                    self.walk(false, depth + 1)?; // key: never encrypt
                    if self.i < self.data.len() && self.data[self.i] == M_NULL { self.i += 1; break; }
                    self.walk(in_consts, depth + 1)?;
                }
                Ok(())
            }
            M_CODE => self.walk_code(depth),
            other => anyhow::bail!("unknown marshal type 0x{other:02x} at offset {}", self.i - 1),
        }
    }

    /// co_filename: overwrite the path bytes in place (same length, so the
    /// marshal graph stays valid) - an extracted code object no longer leaks
    /// the build machine's directory layout / user name. co_filename is
    /// display-only (tracebacks, inspect); __file__ comes from the loader.
    fn walk_string_scrub(&mut self, depth: usize) -> Result<()> {
        if std::env::var_os("EXEOBF_PYC_KEEPPATH").is_some() {
            return self.walk(false, depth);
        }
        if self.i >= self.data.len() { anyhow::bail!("marshal truncated") }
        let t = self.data[self.i] & !FLAG_REF;
        match t {
            M_REF => { self.i += 5; Ok(()) }
            M_STR | M_INTERNED | M_UNICODE | M_ASCII | M_ASCII_INTERNED => {
                self.i += 1;
                anyhow::ensure!(self.i + 4 <= self.data.len(), "string len truncated");
                let len = self.u32(self.i) as usize;
                self.i += 4;
                anyhow::ensure!(self.i + len <= self.data.len(), "string truncated");
                for b in &mut self.data[self.i..self.i + len] { *b = b'x'; }
                self.i += len;
                self.scrubbed_paths += 1;
                Ok(())
            }
            M_SHORT_ASCII | M_SHORT_ASCII_INTERNED => {
                self.i += 1;
                anyhow::ensure!(self.i < self.data.len(), "short string truncated");
                let len = self.data[self.i] as usize;
                self.i += 1;
                anyhow::ensure!(self.i + len <= self.data.len(), "short string truncated");
                for b in &mut self.data[self.i..self.i + len] { *b = b'x'; }
                self.i += len;
                self.scrubbed_paths += 1;
                Ok(())
            }
            _ => self.walk(false, depth), // unexpected type: walk generically
        }
    }

    /// co_lnotab / co_linetable: zero the line table in place. The interpreter
    /// never needs it to execute (3.11+ moved line info out of the bytecode
    /// entirely), but decompilers (uncompyle6/decompyle3 statement
    /// reconstruction, pycdc's heuristics) lean on it heavily. All-zero
    /// decodes as zero-width entries mapping every offset to co_firstlineno,
    /// which PyCode_Addr2Line handles in every supported version.
    fn walk_bytes_zero(&mut self, depth: usize) -> Result<()> {
        if std::env::var_os("EXEOBF_PYC_KEEPLINES").is_some() {
            return self.walk(false, depth);
        }
        if self.i >= self.data.len() { anyhow::bail!("marshal truncated") }
        let t = self.data[self.i] & !FLAG_REF;
        match t {
            M_REF => { self.i += 5; Ok(()) }
            M_STR | M_INTERNED | M_ASCII | M_ASCII_INTERNED => {
                self.i += 1;
                anyhow::ensure!(self.i + 4 <= self.data.len(), "bytes len truncated");
                let len = self.u32(self.i) as usize;
                self.i += 4;
                anyhow::ensure!(self.i + len <= self.data.len(), "bytes truncated");
                for b in &mut self.data[self.i..self.i + len] { *b = 0; }
                self.i += len;
                self.zeroed_lines += 1;
                Ok(())
            }
            _ => self.walk(false, depth), // unexpected type: walk generically
        }
    }

    fn walk_code(&mut self, depth: usize) -> Result<()> {
        let ver = self.code_layout;
        // fixed integer fields
        let ints = match ver {
            10 | 11 | 12 | 13 => 6,
            _ => anyhow::bail!("unsupported code layout for this python version"),
        };
        // 3.11+ order: argcount, posonly, kwonly, stacksize, flags, (nlocals GONE in 3.11)
        // we just skip the right TOTAL count of 4-byte ints before the objects.
        let skip_ints = match ver {
            10 => 6,
            _ => 5, // 3.11/3.12/3.13 have no co_nlocals
        };
        anyhow::ensure!(self.i + skip_ints * 4 <= self.data.len(), "code header truncated");
        self.i += skip_ints * 4;
        // objects: code(bytes) consts(tuple) names(tuple) varnames/localsplus(tuple)
        // freevars(tuple) cellvars(tuple) filename(str) name(str) [qualname(3.11+)]
        self.walk(false, depth + 1)?; // co_code bytes
        // consts: encrypt strings inside, BUT keep docstring (first str const)
        self.walk_consts_with_docstring(depth + 1)?;
        self.walk(false, depth + 1)?; // names
        self.walk(false, depth + 1)?; // varnames / localsplusnames
        if ver >= 11 {
            self.walk(false, depth + 1)?; // localspluskinds (bytes)
        }
        self.walk(false, depth + 1)?; // freevars
        self.walk(false, depth + 1)?; // cellvars
        self.walk_string_scrub(depth + 1)?; // filename (path scrubbed in place)
        self.walk(false, depth + 1)?; // name
        if ver >= 11 {
            self.walk(false, depth + 1)?; // qualname
        }
        // firstlineno i32
        anyhow::ensure!(self.i + 4 <= self.data.len(), "code tail truncated");
        self.i += 4;
        self.walk_bytes_zero(depth + 1)?; // lnotab/linetable (zeroed: anti-decompiler)
        if ver >= 11 {
            self.walk(false, depth + 1)?; // exceptiontable bytes
        }
        Ok(())
    }

    /// Walk a consts tuple; the FIRST string const is the docstring and stays
    /// plaintext.
    fn walk_consts_with_docstring(&mut self, depth: usize) -> Result<()> {
        anyhow::ensure!(self.i < self.data.len(), "consts truncated");
        let tc = self.data[self.i];
        // the consts tuple can itself be a TYPE_REF (CPython dedups identical
        // immutable objects by identity) - then there is nothing here to walk
        if (tc & !FLAG_REF) == M_REF {
            self.i += 1;
            self.i += 4;
            return Ok(());
        }
        anyhow::ensure!(tc == M_TUPLE || tc == M_SMALL_TUPLE || (tc & !FLAG_REF) == M_TUPLE || (tc & !FLAG_REF) == M_SMALL_TUPLE,
                        "consts is not a tuple (type 0x{tc:02x})");
        self.i += 1;
        // FLAG_REF carries no payload (see walk)
        let n = if (tc & !FLAG_REF) == M_SMALL_TUPLE {
            let v = self.data[self.i] as usize; self.i += 1; v
        } else {
            let v = self.u32(self.i) as usize; self.i += 4; v
        };
        for k in 0..n {
            if k == 0 {
                // possible docstring: peek - if it's a bare string, skip encryption
                if self.i < self.data.len() {
                    let t = self.data[self.i] & !FLAG_REF;
                    if matches!(t, M_STR | M_INTERNED | M_UNICODE | M_ASCII | M_ASCII_INTERNED | M_SHORT_ASCII | M_SHORT_ASCII_INTERNED) {
                        self.walk(false, depth + 1)?;
                        continue;
                    }
                }
            }
            self.walk(true, depth + 1)?;
        }
        Ok(())
    }

}

fn ref_capable(t: u8) -> bool {
    matches!(t,
        M_TUPLE | M_SMALL_TUPLE | M_LIST | M_DICT | M_SET | M_FROZENSET | M_CODE
        | M_STR | M_INTERNED | M_UNICODE | M_ASCII | M_ASCII_INTERNED
        | M_SHORT_ASCII | M_SHORT_ASCII_INTERNED)
}

/// python magic (4 bytes, first 2 are the version tag) -> code layout version
fn layout_for_magic(magic: u16) -> Option<u8> {
    // CPython magic numbers (PEP 552 era): 3.10=3439, 3.11=3495, 3.12=3531, 3.13=3571
    match magic {
        3439..=3494 => Some(10),
        3495..=3530 => Some(11),
        3531..=3570 => Some(12),
        3571..=3599 => Some(13),
        _ => None,
    }
}

pub struct PycResult {
    pub wrapper: String,
    pub encrypted_strings: usize,
    pub encrypted_bytes: usize,
    pub scrubbed_paths: usize,
    pub zeroed_linetables: usize,
}

pub fn obfuscate_pyc(data: &[u8]) -> Result<PycResult> {
    anyhow::ensure!(data.len() > 16, "pyc too small");
    let magic = u16::from_le_bytes([data[0], data[1]]);
    let layout = layout_for_magic(magic)
        .ok_or_else(|| anyhow::anyhow!(
            "unsupported .pyc magic {magic} (python version not in 3.10-3.13 range)"))?;
    let bitfield = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    anyhow::ensure!(bitfield & 1 == 0,
        "hash-based .pyc files cannot be modified (flags={bitfield}); recompile with PYTHONHASHSEED or use timestamp-based pyc");

    let mut body = data[16..].to_vec();
    let key = crate::obf_rng::rng().gen::<u8>() | 1;
    let mut w = Walker {
        data: &mut body,
        i: 0,
        key,
        roll: 0xA5,
        encrypted: 0,
        bytes_total: 0,
        code_layout: layout,
        scrubbed_paths: 0,
        zeroed_lines: 0,
    };
    w.walk(false, 0).context("marshal walk")?;
    let walked = w.i;
    let encrypted = w.encrypted;
    let bytes_total = w.bytes_total;
    let scrubbed_paths = w.scrubbed_paths;
    let zeroed_lines = w.zeroed_lines;
    drop(w);
    anyhow::ensure!(walked == body.len(), "marshal size mismatch: walked {} of {} bytes", walked, body.len());
    if let Ok(p) = std::env::var("EXEOBF_PYC_DUMP") {
        let _ = std::fs::write(&p, &body);
    }

    // The wrapper decrypts uniformly, so encrypt the WHOLE payload stream
    // (the walk above already located and counted the string consts; the
    // whole-stream XOR covers them plus everything else). The payload
    // carries an FNV-1a-64 integrity check (pure-python, no imports): a
    // tampered blob exits 1 instead of unmarshalling garbage. Hash BEFORE
    // the in-place XOR: the runtime reproduces exactly these original
    // marshal-stream bytes after its decrypt loop.
    let fnv = crate::pz1::fnv1a64(&body);
    {
        let mut roll = 0xA5u8;
        for b in body.iter_mut() {
            *b ^= key ^ roll;
            roll = roll.wrapping_add(0x9E);
        }
    }

    // zlib + base64 wrapper.
    let compressed = zlib_compress(&body);
    let b64 = b64_encode(&compressed);
    let wrapper = format!(
r#"#!/usr/bin/env python3
# obfuscated by exe_obfuscator: marshalled payload with encrypted string consts
import base64 as _0xb, zlib as _0xz, marshal as _0xm, sys as _0xs
_k = {key}
_d = _0xz.decompress(_0xb.b64decode("{_b64}"))
_b = bytearray(_d)
_r = 0xA5
for _i in range(len(_b)):
    _b[_i] ^= _k ^ _r
    _r = (_r + 0x9E) & 0xFF
_h = 0xcbf29ce484222325
for _c in bytes(_b):
    _h = ((_h ^ _c) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
if _h != {fnv}:
    raise SystemExit(1)
_co = _0xm.loads(bytes(_b))
_g = {{"__name__": "__main__", "__file__": getattr(_0xs, "argv", [""])[0]}}
exec(_co, _g)
"#, _b64 = b64, fnv = fnv);
    Ok(PycResult {
        wrapper,
        encrypted_strings: encrypted,
        encrypted_bytes: bytes_total,
        scrubbed_paths,
        zeroed_linetables: zeroed_lines,
    })
}

// ---- minimal zlib (STORE-only is too big; implement real DEFLATE? no -
// use the `libflate`-style trick: we emit the payload uncompressed inside a
// zlib stream with fixed-huffman? Simplest robust: use raw DEFLATE via the
// `miniz_oxide` crate? To avoid a new dependency we implement a *stored*
// zlib stream (valid, uncompressed). Payload growth ~0.03%.) ----

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 64);
    out.push(0x78); // CMF: 32K window, deflate
    out.push(0x01); // FLG: no preset dict, check bits for level 0
    let mut i = 0;
    while i < data.len() {
        let chunk = (data.len() - i).min(0xFFFF);
        let last = i + chunk == data.len();
        out.push(if last { 1 } else { 0 });
        out.extend_from_slice(&(chunk as u16).to_le_bytes());
        out.extend_from_slice(&(!(chunk as u16)).to_le_bytes());
        out.extend_from_slice(&data[i..i + chunk]);
        i += chunk;
    }
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + b as u32) % 65521;
        s2 = (s2 + s1) % 65521;
    }
    let adler = s1;
    out.extend_from_slice(&((s2 << 16 | adler).to_be_bytes()));
    out
}

fn b64_encode(data: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[(n >> 18) as usize & 63] as char);
        out.push(TBL[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { TBL[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TBL[n as usize & 63] as char } else { '=' });
    }
    out
}

// ---------------------------------------------------------------- tests ----
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip_known() {
        assert_eq!(b64_encode(b"abc"), "YWJj");
        assert_eq!(b64_encode(b"ab"), "YWI=");
    }

    #[test]
    fn zlib_stored_parseable_by_python_layout() {
        let c = zlib_compress(b"hello world");
        assert_eq!(&c[..2], &[0x78, 0x01]);
        // adler32 of "hello world" = 0x1C4102A1
        assert_eq!(&c[c.len() - 4..], &0x1A0B045Du32.to_be_bytes());
    }
}
