//! PZ1 — PE-aware structural compressor (EXE analog of WZ1 for wasm; see wasm_obfuscator/src/wz1.rs).
//!
//! Structural analysis: the PE is demuxed into homogeneous streams — headers, one stream per
//! section, overlay — and each stream gets the encoding that fits its content:
//!   * executable sections -> x86 BCJ pre-transform (E8/E9 rel32 -> file-relative absolute,
//!     a bijective byte transform that makes call/jmp targets compress), then the codec
//!   * asset sections (.rsrc/.rdata) and streams beyond the codec window -> exact-match
//!     1 KiB block dedup (same scheme as WZ1), then the codec
//! Every stream keeps the *smallest* of its candidate encodings, and `compress()` verifies a
//! full byte-exact round-trip, falling back to a single stored stream otherwise, so
//! `decompress(compress(x)) == x` always.
//!
//! Container (little-endian):
//!   "PZ1R" | u32 n_sections
//!   header stream, then one stream per section (in section-table order), then overlay stream.
//!   A raw fallback blob has n_sections = 0: header stream = whole file, overlay empty.
//!   Each stream = u8 method | [u8 preset] | u32 comp_len | u32 raw_len | comp_len bytes.
//!   (LZMA methods 4-6 carry one extra u8 preset right after the method byte — see put_stream.)
//!   method: 0 = stored, 1-3 = brotli(raw/dedup/bcj), 4-6 = lzma2(raw/dedup/bcj),
//!   7-9 = nrv-style LZ77(raw/dedup/bcj). NRV methods carry no preset byte.
//!
//! The decode half has no `encode` feature dependency, so the loader exe links only the
//! decode-only codec crates (mirrors how wz1_loader shares wz1.rs).

// Backend codecs = Brotli and LZMA2. ENCODE uses the full `brotli` crate + `lzma-rust2` encoder
// (CLI only, behind the `encode` feature). DECODE uses `brotli-decompressor` and `lzma-rust2`
// decode-only — the loader exe never links an encoder.
//
// `quality` is the CLI `-l` level: brotli quality 0-11, or LZMA preset 0-9 (10-11 clamp to 9).
use crate::byteio::{Reader, Writer};

#[cfg(feature = "encode")]
fn backend_compress(data: &[u8], quality: i32) -> Vec<u8> {
    let mut out = Vec::new();
    let mut params = brotli::enc::BrotliEncoderParams::default();
    params.quality = quality.clamp(0, 11);
    // Brotli restricts the window to <= 18 at quality 0-1; clamp so low levels never error.
    params.lgwin = if params.quality >= 2 { 24 } else { 18 };
    let mut r: &[u8] = data;
    brotli::BrotliCompress(&mut r, &mut out, &params).expect("brotli encode");
    out
}
fn backend_decompress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut r: &[u8] = data;
    brotli_decompressor::BrotliDecompress(&mut r, &mut out).expect("brotli decode");
    out
}

/// Compression algorithm selector for `-c` (`--algo`): brotli (default), lzma, or nrv.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algo {
    /// Brotli (quality via `-l`, 0-11). Fast, good ratio.
    Brotli,
    /// LZMA2 (preset via `-l`, 0-9; 10-11 clamp to 9). Best ratio on PE images, slower to pack.
    Lzma,
    /// NRV-style LZ77 bitstream (search effort via `-l`, 0-11). Tiny decompressor (a few hundred
    /// bytes of code, ~64 KiB window), the best choice when a small loader matters more than ratio.
    Nrv,
}

impl Algo {
    pub fn from_name(name: &str) -> Option<Algo> {
        match name {
            "brotli" => Some(Algo::Brotli),
            "lzma" => Some(Algo::Lzma),
            "nrv" => Some(Algo::Nrv),
            _ => None,
        }
    }
}

// ---- NRV-style LZ77 bitstream codec ----------------------------------------------------------------------
// An original implementation in the SPIRIT of the NRV family (UPX's small-memory LZ77 codecs):
// LSB-first bitstream, literal/match tokens, small window, tiny decode loop. The token format is
// OUR OWN (see below) — it is NOT the NRV2B/NRV2E bit format, so nothing here is derived from
// UPX's GPL sources; this file stays freely licensable like the rest of the project.
//
// Token stream (decoded until `raw_len` bytes have been produced; the container carries raw_len,
// so no end-of-stream token is needed):
//   flag bit 0 : literal — the next 8 bits are the byte.
//   flag bit 1 : match  — length, then distance.
//     length : 2 bits b; b<3 -> len = b+2 (2..4); b==3 -> unary extension: count the 1-bits
//              before the next 0-bit (u), len = 5+u.
//     distance : 8 bits lo; lo != 0xFF -> dist = lo+1 (1..255); lo == 0xFF -> 16 more bits hi,
//              dist = 0x100+hi (256..65791). Distances are 1-based; matches may overlap.
const NRV_WIN: usize = 65791; // max encoder lookback = max encodable distance

#[cfg(feature = "encode")]
fn nrv_compress(data: &[u8], level: i32) -> Vec<u8> {
    // Match search: 4-byte hash -> most recent position, resolved through a short chain whose
    // depth scales with the level (1 = fastest, 11 = most thorough). Single-pass, O(n*depth).
    const HBITS: usize = 17;
    let mut head = vec![u32::MAX; 1 << HBITS];
    let mut prev = vec![u32::MAX; data.len()];
    let depth_cap = 4 + 6 * level.clamp(0, 11) as usize; // 4..70 candidate chain steps

    let hash4 = |d: &[u8], i: usize| -> usize {
        let v = u32::from_le_bytes([d[i], d[i + 1], d[i + 2], d[i + 3]]);
        (v.wrapping_mul(0x9E37_79B1) >> (32 - HBITS as u32)) as usize
    };

    let mut bw = BitWriter::new();
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + 4 <= n {
            let h = hash4(data, i);
            let mut cand = head[h];
            let mut steps = 0usize;
            let limit = i.saturating_sub(NRV_WIN);
            while cand != u32::MAX && steps < depth_cap {
                let c = cand as usize;
                if c < limit { break; }
                // Quick reject on the byte that would extend the current best.
                if best_len == 0 || (i + best_len < n && data[c + best_len] == data[i + best_len]) {
                    let maxl = (n - i).min(0xFFFF_FFFFusize);
                    let mut l = 0usize;
                    while l < maxl && data[c + l] == data[i + l] { l += 1; }
                    if l > best_len { best_len = l; best_dist = i - c; }
                }
                cand = prev[c];
                steps += 1;
            }
        }
        if best_len >= 2 {
            // Emit match token. Lengths 2..4 use the 2-bit form only when the distance is short
            // enough that the whole token stays compact — long distances cost ~25 bits anyway, so
            // a 2-byte match there is a net loss vs two literals.
            let short = best_dist <= 255;
            let len_bits = if best_len >= 5 || (short && best_len >= 2) { best_len } else { 0 };
            if len_bits == 0 {
                // Rare: long distance + tiny match — cheaper as literals.
                for _ in 0..best_len { bw.put_bit(0); bw.put_bits(data[i] as u32, 8); i += 1; }
                continue;
            }
            bw.put_bit(1);
            if len_bits <= 4 {
                bw.put_bits((len_bits - 2) as u32, 2);
            } else {
                bw.put_bits(3, 2);
                for _ in 5..len_bits { bw.put_bit(1); }
                bw.put_bit(0);
            }
            let d = best_dist - 1;
            if d < 0xFF {
                bw.put_bits(d as u32, 8);
            } else {
                bw.put_bits(0xFF, 8);
                bw.put_bits((d - 0xFF) as u32, 16);
            }
            // Register positions covered by the match into the hash chains (skip the tail bytes
            // whose 4-byte probe would run past the end).
            let end = i + best_len;
            while i < end {
                if i + 4 <= n {
                    let h = hash4(data, i);
                    prev[i] = head[h];
                    head[h] = i as u32;
                }
                i += 1;
            }
        } else {
            bw.put_bit(0);
            bw.put_bits(data[i] as u32, 8);
            if i + 4 <= n {
                let h = hash4(data, i);
                prev[i] = head[h];
                head[h] = i as u32;
            }
            i += 1;
        }
    }
    bw.finish()
}

/// Decode an NRV-style stream (see format notes above). `raw_len` comes from the container's
/// stream header. Available in every build — the loader needs it.
fn nrv_decompress(data: &[u8], raw_len: usize) -> Vec<u8> {
    let mut br = BitReader::new(data);
    let mut out: Vec<u8> = Vec::with_capacity(raw_len);
    while out.len() < raw_len {
        if br.get_bit() == 0 {
            out.push(br.get_bits(8) as u8);
        } else {
            let b = br.get_bits(2);
            let len = if b < 3 {
                (b + 2) as usize
            } else {
                let mut len = 5usize;
                while br.get_bit() == 1 { len += 1; }
                len
            };
            let lo = br.get_bits(8);
            let dist = if lo != 0xFF {
                (lo + 1) as usize
            } else {
                0x100 + br.get_bits(16) as usize
            };
            let start = out.len() - dist; // matches may overlap: copy forward byte by byte
            for k in 0..len {
                let byte = out[start + k];
                out.push(byte);
            }
        }
    }
    out
}

#[cfg(feature = "encode")]
struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    nbits: u32,
}

#[cfg(feature = "encode")]
impl BitWriter {
    fn new() -> Self { BitWriter { out: Vec::with_capacity(64), acc: 0, nbits: 0 } }
    #[inline]
    fn put_bit(&mut self, b: u32) { self.put_bits(b & 1, 1); }
    #[inline]
    fn put_bits(&mut self, v: u32, n: u32) {
        self.acc |= (v as u64) << self.nbits;
        self.nbits += n;
        while self.nbits >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.nbits -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.nbits > 0 { self.out.push(self.acc as u8); }
        self.out
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,   // byte position
    acc: u64,     // bit buffer, next bit in LSB
    nbits: u32,   // valid bits in acc
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self { BitReader { data, pos: 0, acc: 0, nbits: 0 } }
    #[inline]
    fn get_bit(&mut self) -> u32 { self.get_bits(1) }
    #[inline]
    fn get_bits(&mut self, n: u32) -> u32 {
        while self.nbits < n {
            let byte = if self.pos < self.data.len() { self.data[self.pos] } else { 0 };
            self.pos += 1;
            self.acc |= (byte as u64) << self.nbits;
            self.nbits += 8;
        }
        let v = (self.acc & ((1u64 << n) - 1)) as u32;
        self.acc >>= n;
        self.nbits -= n;
        v
    }
}

/// LZMA2 dictionary size for a preset (the standard xz/7-Zip preset table). Raw LZMA2 chunks do
/// NOT carry the dictionary size, so the container stores the preset byte (methods 4-6) and both
/// sides derive the dict size from it.
fn lzma_dict_size(preset: u8) -> u32 {
    const PRESET_TO_DICT_SIZE: [u32; 10] = [
        1 << 18, 1 << 20, 1 << 21, 1 << 22, 1 << 22,
        1 << 23, 1 << 23, 1 << 24, 1 << 25, 1 << 26,
    ];
    PRESET_TO_DICT_SIZE[(preset.min(9)) as usize]
}

/// LZMA2 backend — the best-ratio codec for executable images (7-Zip/xz family). `quality` is
/// the CLI `-l` level: 0-9 map to LZMA presets 0-9, 10-11 clamp to 9 (the max preset).
/// Returns (preset, compressed) so the caller can record the preset in the stream header.
#[cfg(feature = "encode")]
fn backend_compress_lzma(data: &[u8], quality: i32) -> (u8, Vec<u8>) {
    use lzma_rust2::{Lzma2Options, Lzma2Writer};
    use std::io::Write as _;
    let preset = (quality.clamp(0, 11) as u8).min(9);
    let options = Lzma2Options::with_preset(preset as u32);
    let mut w = Lzma2Writer::new(Vec::new(), options);
    w.write_all(data).expect("lzma2 encode");
    let out = w.finish().expect("lzma2 finish");
    (preset, out)
}

/// Decode a raw LZMA2 chunk. `dict_size` comes from the preset byte stored in the stream header
/// (see lzma_dict_size); it must be >= the encoder's dictionary or decoding fails.
fn backend_decompress_lzma(data: &[u8], dict_size: u32, raw_len: usize) -> Vec<u8> {
    use lzma_rust2::Lzma2Reader;
    use std::io::Read as _;
    let mut r = Lzma2Reader::new(data, dict_size, None);
    let mut out = Vec::with_capacity(raw_len);
    let mut buf = [0u8; 0x10000];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => panic!("lzma2 decode: {e:?}"),
        }
    }
    out
}

// ---- exact-match cross-asset dedup (byte-exact, optional) --------------------------------------------
// Identical to the WZ1 scheme: replaces every exact-duplicate 1 KiB block with a back-reference
// to its first occurrence, so cross-asset duplication (e.g. repeated resources) survives into the
// Brotli stage. Kept only when it shrinks the stream, so it never regresses.
#[cfg(feature = "encode")]
const DEDUP_BLOCK: usize = 1024;

/// Serialize: uLEB(raw_len) | structure | literals.  structure = per block a uLEB token: 0 = literal
/// (block bytes appended to `literals`), else (first_index + 1) = back-reference.
#[cfg(feature = "encode")]
fn dedup(raw: &[u8]) -> Vec<u8> {
    use std::collections::HashMap;
    let n = raw.len();
    let nblocks = (n + DEDUP_BLOCK - 1) / DEDUP_BLOCK;
    let mut first: HashMap<u64, Vec<usize>> = HashMap::new(); // content hash -> block indices (collision-safe: verify)
    let mut structure = Writer::new();
    let mut literals = Vec::new();
    structure.put_uleb(n as u64);
    for bi in 0..nblocks {
        let s = bi * DEDUP_BLOCK;
        let e = (s + DEDUP_BLOCK).min(n);
        let block = &raw[s..e];
        let h = fnv1a(block);
        let mut refidx = None;
        if let Some(cands) = first.get(&h) {
            for &j in cands {
                let js = j * DEDUP_BLOCK;
                let je = (js + DEDUP_BLOCK).min(n);
                if &raw[js..je] == block { refidx = Some(j); break; } // exact-match verify (no hash-collision risk)
            }
        }
        match refidx {
            Some(j) => structure.put_uleb((j as u64) + 1),
            None => { structure.put_uleb(0); literals.extend_from_slice(block); first.entry(h).or_default().push(bi); }
        }
    }
    let structure = structure.into_vec();
    let mut out = Writer::with_capacity(structure.len() + literals.len() + 8);
    out.put_uleb(structure.len() as u64);
    out.put_bytes(&structure);
    out.put_bytes(&literals);
    out.into_vec()
}

#[cfg(feature = "encode")]
fn fnv1a(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &x in b { h ^= x as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

/// Reverse `dedup`. Available in every build (the loader needs it).
fn undedup(d: &[u8]) -> Vec<u8> {
    let mut top = Reader::new(d);
    let slen = top.get_uleb() as usize;
    let structure = top.take(slen);
    let mut lits = Reader::new(d);
    lits.seek(top.pos());
    let mut sp = Reader::new(structure);
    let n = sp.get_uleb() as usize;
    let nblocks = (n + 1023) / 1024;
    let mut out = Vec::with_capacity(n);
    let mut starts = Vec::with_capacity(nblocks);
    for bi in 0..nblocks {
        let blen = (n - bi * 1024).min(1024);
        starts.push(out.len());
        let tok = sp.get_uleb();
        if tok == 0 {
            out.extend_from_slice(lits.take(blen));
        } else {
            let j = (tok - 1) as usize;
            let js = starts[j];
            let jlen = (n - j * 1024).min(1024);
            out.extend_from_within(js..js + jlen);
        }
    }
    out
}

// ---- x86 BCJ pre-transform (executable sections) ------------------------------------------------------
// Bijective: converts the rel32 of every E8 (call) / E9 (jmp) to a file-position-relative absolute
// target (wrapping add of the instruction-end offset). Repeated calls to the same target then produce
// identical 4-byte sequences, which Brotli matches far better than position-varying rel32s. False
// positives inside other instructions' data are harmless — the transform is reversed byte-for-byte
// because both directions scan the same opcode bytes and skip the same 5 bytes after a hit.

fn bcj_encode(buf: &mut [u8]) {
    let n = buf.len();
    let mut i = 0usize;
    while i + 5 <= n {
        if buf[i] == 0xE8 || buf[i] == 0xE9 {
            let v = u32::from_le_bytes(buf[i + 1..i + 5].try_into().unwrap());
            let v = v.wrapping_add((i + 5) as u32);
            buf[i + 1..i + 5].copy_from_slice(&v.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

fn bcj_decode(buf: &mut [u8]) {
    let n = buf.len();
    let mut i = 0usize;
    while i + 5 <= n {
        if buf[i] == 0xE8 || buf[i] == 0xE9 {
            let v = u32::from_le_bytes(buf[i + 1..i + 5].try_into().unwrap());
            let v = v.wrapping_sub((i + 5) as u32);
            buf[i + 1..i + 5].copy_from_slice(&v.to_le_bytes());
            i += 5;
        } else {
            i += 1;
        }
    }
}

// ---- LEB128 lives in byteio (Reader::get_uleb / Writer::put_uleb) ----

// ---- PE structural analysis (no external deps; shared with the loader) ------------------------------

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_IAT: usize = 12;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Clone)]
pub struct PeSection {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_ptr: u32,
    pub characteristics: u32,
}

#[derive(Debug, Clone)]
pub struct PeInfo {
    pub machine: u16,
    pub pe32: bool, // true = PE32 (magic 0x10B), false = PE32+ (magic 0x20B)
    pub image_base: u64,
    pub entry_point: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub subsystem: u16,
    pub number_of_rva_and_sizes: u32,
    pub sections: Vec<PeSection>,
    pub data_dir: [(u32, u32); 16],
}

impl PeInfo {
    /// Parse DOS/PE/COFF/optional headers. Returns None if the buffer is not a valid PE image we can
    /// understand. Tolerant of truncated optional headers (fills missing data directories with 0).
    pub fn parse(b: &[u8]) -> Option<PeInfo> {
        if b.len() < 0x40 || &b[0..2] != b"MZ" { return None; }
        let pe = u32::from_le_bytes(b[0x3C..0x40].try_into().unwrap()) as usize;
        if pe + 24 > b.len() || &b[pe..pe + 4] != b"PE\0\0" { return None; }
        let machine = u16::from_le_bytes(b[pe + 4..pe + 6].try_into().unwrap());
        let nsec = u16::from_le_bytes(b[pe + 6..pe + 8].try_into().unwrap()) as usize;
        let opt_size = u16::from_le_bytes(b[pe + 20..pe + 22].try_into().unwrap()) as usize;
        let opt = pe + 24;
        if opt + 2 > b.len() { return None; }
        let magic = u16::from_le_bytes(b[opt..opt + 2].try_into().unwrap());
        let pe32 = match magic { 0x10B => true, 0x20B => false, _ => return None };

        let size_of_headers = if opt + 60 + 4 <= b.len() { u32::from_le_bytes(b[opt + 60..opt + 64].try_into().unwrap()) } else { 0 };
        let size_of_image = if opt + 56 + 4 <= b.len() { u32::from_le_bytes(b[opt + 56..opt + 60].try_into().unwrap()) } else { 0 };
        let entry_point = if opt + 16 + 4 <= b.len() { u32::from_le_bytes(b[opt + 16..opt + 20].try_into().unwrap()) } else { 0 };
        let subsystem = if opt + 68 + 2 <= b.len() { u16::from_le_bytes(b[opt + 68..opt + 70].try_into().unwrap()) } else { 0 };
        let image_base = if pe32 {
            if opt + 28 + 4 <= b.len() { u32::from_le_bytes(b[opt + 28..opt + 32].try_into().unwrap()) as u64 } else { 0 }
        } else {
            if opt + 24 + 8 <= b.len() { u64::from_le_bytes(b[opt + 24..opt + 32].try_into().unwrap()) } else { 0 }
        };
        let (dd_count, dd_offset) = if pe32 {
            (if opt + 92 + 4 <= b.len() { u32::from_le_bytes(b[opt + 92..opt + 96].try_into().unwrap()) } else { 0 }, opt + 96)
        } else {
            (if opt + 108 + 4 <= b.len() { u32::from_le_bytes(b[opt + 108..opt + 112].try_into().unwrap()) } else { 0 }, opt + 112)
        };
        // NumberOfRvaAndSizes is advisory: lld writes 0 for native images whose
        // data directories are nonetheless fully populated and honored by the
        // Windows loader. The optional-header size is the authoritative bound
        // for how many directory slots actually exist.
        let dd_rel = if pe32 { 96usize } else { 112 };
        let avail = (opt_size as usize).saturating_sub(dd_rel) / 8;
        let count = avail.min(16);
        let mut data_dir = [(0u32, 0u32); 16];
        for i in 0..count {
            let o = dd_offset + i * 8;
            if o + 8 <= b.len() {
                data_dir[i] = (u32::from_le_bytes(b[o..o + 4].try_into().unwrap()),
                                u32::from_le_bytes(b[o + 4..o + 8].try_into().unwrap()));
            }
        }

        let table = opt + opt_size;
        if table + nsec * 40 > b.len() { return None; }
        let mut sections = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let o = table + i * 40;
            let mut name = [0u8; 8];
            name.copy_from_slice(&b[o..o + 8]);
            let virtual_size = u32::from_le_bytes(b[o + 8..o + 12].try_into().unwrap());
            let virtual_address = u32::from_le_bytes(b[o + 12..o + 16].try_into().unwrap());
            let raw_size = u32::from_le_bytes(b[o + 16..o + 20].try_into().unwrap());
            let raw_ptr = u32::from_le_bytes(b[o + 20..o + 24].try_into().unwrap());
            let characteristics = u32::from_le_bytes(b[o + 36..o + 40].try_into().unwrap());
            sections.push(PeSection { name, virtual_size, virtual_address, raw_size, raw_ptr, characteristics });
        }
        Some(PeInfo { machine, pe32, image_base, entry_point, size_of_image, size_of_headers, subsystem, number_of_rva_and_sizes: dd_count, sections, data_dir })
    }

    pub fn dir(&self, idx: usize) -> Option<(u32, u32)> {
        if idx < self.data_dir.len() { Some(self.data_dir[idx]) } else { None }
    }
}

impl PeSection {
    pub fn is_code(&self) -> bool { self.characteristics & IMAGE_SCN_MEM_EXECUTE != 0 }
    pub fn is_readable(&self) -> bool { self.characteristics & IMAGE_SCN_MEM_READ != 0 }
    pub fn is_writable(&self) -> bool { self.characteristics & IMAGE_SCN_MEM_WRITE != 0 }
    /// Asset analysis: resource and read-only data sections hold the embedded assets.
    #[cfg(feature = "encode")]
    pub fn is_asset(&self) -> bool {
        let n = self.name;
        let eq = |s: &[u8]| n[..s.len()] == *s;
        eq(b".rsrc") || eq(b".rdata") || eq(b".data")
    }
}

// Internal layout-only parse used by compress/decompress. Also exposed for reuse.
fn parse_pe_layout(b: &[u8], check_raw_ranges: bool) -> Option<(usize, Vec<PeSection>)> {
    let info = PeInfo::parse(b)?;
    // The header region must contain the ENTIRE section table: some packed /
    // multi-stub images have a table that runs slightly past SizeOfHeaders
    // into the first section's raw data, and decompress re-parses the header
    // stream alone — a split inside the table would break it.
    let pe_off = u32::from_le_bytes(b[0x3C..0x40].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(b[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let table_end = pe_off + 24 + opt_size + info.sections.len() * 40;
    let min_raw = info.sections.iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| s.raw_ptr as usize)
        .min()?;
    let header_len = min_raw.max(table_end);
    if check_raw_ranges && !section_bodies_ok(b, header_len, &info.sections) {
        return None;
    }
    Some((header_len, info.sections))
}

/// Raw-range sanity for the section split. The first section may begin
/// slightly BEFORE the header split point (an overgrown section table
/// overrunning into its raw data); its body stream re-writes the overlap on
/// rebuild, which round-trips byte-exactly. Later sections must be ordered
/// and non-overlapping.
fn section_bodies_ok(pe: &[u8], header_len: usize, secs: &[PeSection]) -> bool {
    let mut end = 0usize;
    for (i, s) in secs.iter().enumerate() {
        if s.raw_size == 0 { continue }
        let start = s.raw_ptr as usize;
        if start + s.raw_size as usize > pe.len() { return false }
        if i > 0 && start < end { return false }
        if i == 0 && start > header_len { return false }
        end = start + s.raw_size as usize;
    }
    true
}

// ---- container ----
const MAGIC: &[u8; 4] = b"PZ1R";

/// FNV-1a 64-bit hash - the payload-integrity trailer algorithm. The C
/// loaders (c_loader/src/pz1.h) implement the identical constant so the
/// encoder and every loader can never drift.
pub fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(feature = "encode")]
/// Streams larger than Brotli's window always get a dedup attempt (cross-asset duplicates may be
/// farther apart than the window can reach); asset sections always get one too.
const DEDUP_MIN: usize = 16 * 1024 * 1024;

#[cfg(feature = "encode")]
fn put_stream(out: &mut Writer, raw: &[u8], try_dedup: bool, try_bcj: bool, quality: i32, algo: Algo) {
    // One LZMA preset for the whole stream (level is fixed per call), so a single preset byte in
    // the header covers whichever LZMA method wins.
    let mut preset: u8 = 0;
    let (mut method, mut payload): (u8, Vec<u8>) = if raw.is_empty() {
        (0, Vec::new())
    } else {
        match algo {
            Algo::Brotli => (1, backend_compress(raw, quality)),      // brotli(raw)
            Algo::Lzma => {
                let (p, c) = backend_compress_lzma(raw, quality);      // lzma2(raw)
                preset = p;
                (4, c)
            }
            Algo::Nrv => (7, nrv_compress(raw, quality)),             // nrv(raw)
        }
    };
    // NRV is excluded from dedup: the container stores ONE length (raw.len()),
    // and nrv_decompress needs the EXACT intermediate length to stop - for a
    // dedup'd payload that is dedup(raw).len(), not raw.len(). brotli/lzma
    // decoders infer the intermediate size from the stream, so their dedup is
    // fine; nrv over-read with a garbage tail and undedup then panicked on a
    // bogus length prefix (byteio take out-of-bounds), silently downgrading
    // every section-structured NRV build to the whole-file stored fallback.
    if !raw.is_empty() && try_dedup && !matches!(algo, Algo::Nrv) {
        let cand = match algo {
            Algo::Brotli => backend_compress(&dedup(raw), quality),
            Algo::Lzma => backend_compress_lzma(&dedup(raw), quality).1,
            Algo::Nrv => nrv_compress(&dedup(raw), quality),
        };
        if cand.len() < payload.len() {
            method = match algo { Algo::Lzma => 5, Algo::Nrv => 8, _ => 2 }; // *(dedup(raw))
            payload = cand;
        }
    }
    if !raw.is_empty() && try_bcj {
        let mut t = raw.to_vec();
        bcj_encode(&mut t);
        let cand = match algo {
            Algo::Brotli => backend_compress(&t, quality),
            Algo::Lzma => backend_compress_lzma(&t, quality).1,
            Algo::Nrv => nrv_compress(&t, quality),
        };
        if cand.len() < payload.len() {
            method = match algo { Algo::Lzma => 6, Algo::Nrv => 9, _ => 3 }; // *(bcj(raw))
            payload = cand;
        }
    }
    if raw.len() < payload.len() { method = 0; payload = raw.to_vec(); }   // stored beats compression
    out.put_u8(method);
    if (4..=6).contains(&method) { out.put_u8(preset); }
    out.put_u32le(payload.len() as u32);
    out.put_u32le(raw.len() as u32);
    out.put_bytes(&payload);
}

fn get_stream(r: &mut Reader) -> Vec<u8> {
    let method = r.get_u8();
    let preset = if (4..=6).contains(&method) { r.get_u8() } else { 0 };
    let clen = r.get_u32le() as usize;
    let rlen = r.get_u32le() as usize;
    let payload = r.take(clen);
    match method {
        0 => payload.to_vec(),
        1 => backend_decompress(payload),
        2 => undedup(&backend_decompress(payload)),
        3 => { let mut v = backend_decompress(payload); bcj_decode(&mut v); v }
        4 => backend_decompress_lzma(payload, lzma_dict_size(preset), rlen),
        5 => undedup(&backend_decompress_lzma(payload, lzma_dict_size(preset), rlen)),
        6 => { let mut v = backend_decompress_lzma(payload, lzma_dict_size(preset), rlen); bcj_decode(&mut v); v }
        7 => nrv_decompress(payload, rlen),
        8 => undedup(&nrv_decompress(payload, rlen)),
        9 => { let mut v = nrv_decompress(payload, rlen); bcj_decode(&mut v); v }
        m => panic!("unknown stream method {m}"),
    }
}

/// Whole-file stored fallback: structurally valid PZ1R with n_sections = 0.
#[cfg(feature = "encode")]
fn raw_fallback(pe: &[u8], quality: i32, algo: Algo) -> Vec<u8> {
    let mut out = Writer::with_capacity(pe.len() / 2 + 64);
    out.put_bytes(MAGIC);
    out.put_u32le(0); // n_sections = 0: whole-file stored fallback
    put_stream(&mut out, pe, false, false, quality, algo); // header stream = whole file (codec may still shrink it)
    put_stream(&mut out, &[], false, false, quality, algo); // empty overlay
    out.put_u64le(fnv1a64(pe));
    out.into_vec()
}

/// Compress a PE image. `dedup_on` enables exact-match cross-asset dedup on asset sections and on
/// streams larger than the codec window; it's kept only when it shrinks the stream, so it never
/// regresses. `quality` is `-l`: brotli quality 0-11, or LZMA preset 0-9 (10-11 clamp to 9).
/// `algo` picks the codec. Verifies a byte-exact round-trip and falls back to `raw_fallback`.
#[cfg(feature = "encode")]
pub fn compress(pe: &[u8], dedup_on: bool, quality: i32, algo: Algo) -> Vec<u8> {
    // The round-trip verify must never panic its caller: an internal error
    // (unexpected layout, codec fault) downgrades to the stored fallback.
    match compress_structured(pe, dedup_on, quality, algo) {
        Some(blob) if {
            let rt = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decompress(&blob)));
            match rt {
                Ok(v) => v == pe,
                Err(_) => {
                    if std::env::var_os("PZ1_DEBUG").is_some() {
                        eprintln!("[pz1] round-trip decompress failed; falling back to stored stream");
                    }
                    false
                }
            }
        } => blob,
        _ => raw_fallback(pe, quality, algo),
    }
}

#[cfg(feature = "encode")]
fn compress_structured(pe: &[u8], dedup_on: bool, quality: i32, algo: Algo) -> Option<Vec<u8>> {
    let (header_len, secs) = parse_pe_layout(pe, true)?;
    // Section raw ranges must be ordered and non-overlapping; the FIRST
    // section may begin slightly inside the header region (an overgrown
    // section table) — its body re-writes the overlap on rebuild, byte-exact.
    let mut end = 0usize;
    for (i, s) in secs.iter().enumerate() {
        if s.raw_size == 0 { continue; }
        let start = s.raw_ptr as usize;
        if i > 0 && start < end { return None; }
        if i == 0 && start > header_len { return None; }
        end = end.max(start + s.raw_size as usize);
    }
    let overlay = &pe[end..];

    let mut out = Writer::with_capacity(pe.len() / 2 + 256);
    out.put_bytes(MAGIC);
    out.put_u32le(secs.len() as u32);
    put_stream(&mut out, &pe[..header_len], false, false, quality, algo);
    for s in &secs {
        let raw = if s.raw_size > 0 {
            &pe[s.raw_ptr as usize..s.raw_ptr as usize + s.raw_size as usize]
        } else { &[] };
        let try_dd = dedup_on && (s.is_asset() || raw.len() > DEDUP_MIN);
        put_stream(&mut out, raw, try_dd, s.is_code(), quality, algo);
    }
    put_stream(&mut out, overlay, dedup_on && overlay.len() > DEDUP_MIN, false, quality, algo);
    // Payload-integrity trailer: FNV-1a-64 over the ORIGINAL image (exactly
    // what a faithful rebuild produces). The C loaders verify it after
    // reconstruction; a tampered stored stream (method 0 has no codec check
    // of its own) is refused instead of being mapped and executed.
    out.put_u64le(fnv1a64(pe));
    Some(out.into_vec())
}

/// Rebuild the original PE image from a PZ1R blob. Panics on malformed input (the blob is always
/// produced by `compress`, which round-trip-verifies, so this is an internal-error path only).
pub fn decompress(blob: &[u8]) -> Vec<u8> {
    assert!(blob.len() >= 8 && &blob[0..4] == MAGIC, "bad magic");
    let mut r = Reader::new(blob);
    r.skip(4); // MAGIC
    let nsec = r.get_u32le() as usize;
    let header = get_stream(&mut r);
    if nsec == 0 {
        // raw fallback: header stream IS the whole file (overlay is empty)
        let overlay = get_stream(&mut r);
        let mut out = header;
        out.extend_from_slice(&overlay);
        check_trailer(&mut r, &out);
        return out;
    }
    // Section placement metadata lives in the header stream itself.
    let (_, secs) = parse_pe_layout(&header, false).expect("PZ1R: header stream is not a PE header");
    assert_eq!(secs.len(), nsec, "PZ1R: section count mismatch");
    let mut bodies = Vec::with_capacity(nsec);
    for s in &secs {
        let body = get_stream(&mut r);
        assert_eq!(body.len(), s.raw_size as usize, "PZ1R: section stream size mismatch");
        bodies.push(body);
    }
    let overlay = get_stream(&mut r);

    let mut total = header.len();
    for s in &secs {
        if s.raw_size > 0 { total = total.max(s.raw_ptr as usize + s.raw_size as usize); }
    }
    let mut out = vec![0u8; total];
    out[..header.len()].copy_from_slice(&header);
    for (s, body) in secs.iter().zip(bodies) {
        if s.raw_size > 0 {
            let o = s.raw_ptr as usize;
            out[o..o + s.raw_size as usize].copy_from_slice(&body);
        }
    }
    out.extend_from_slice(&overlay);
    check_trailer(&mut r, &out);
    out
}

/// When a trailer is present (blobs produced by this encoder always carry
/// one), verify the FNV-1a-64 of the reconstructed image. Absent trailer =
/// legacy blob: accept silently so old payloads still load.
fn check_trailer(r: &mut Reader, rebuilt: &[u8]) {
    if r.remaining() >= 8 {
        let expect = r.get_u64le();
        assert_eq!(fnv1a64(rebuilt), expect, "PZ1R: payload integrity check failed");
    }
}
