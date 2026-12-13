//! WZ1 — WASM-aware structural compressor (Rust port of wasm_compress/wz1.py), byte-exact.
//!
//! Reorganizes a `.wasm` into homogeneous streams (section demux + code-section opcode/operand role split)
//! so a generic backend (here: DEFLATE via miniz_oxide, pure-Rust so it also runs inside the loader wasm)
//! compresses far better. `compress()` verifies the code transform round-trips before trusting it and
//! falls back to raw storage otherwise, so `decompress(compress(x)) == x` always.
//!
//! Container (little-endian):
//!   "WZ1R" | u32 n_sections | n×{ u8 id, u8 kind(0=raw,1=code) }
//!   then, in section order, each section's stream(s); a raw section = 1 stream, a code section = 18
//!   streams in CODE_ORDER. Each stream = u32 comp_len | u32 raw_len | comp_len bytes (DEFLATE).

// Backend codec = Brotli. ENCODE uses the full `brotli` crate (CLI only, behind the `encode` feature).
// DECODE uses `brotli-decompressor` — a small decode-only crate — so the loader wasm never links the
// encoder at all (cuts the loader roughly in half vs pulling the full brotli crate).
#[cfg(feature = "encode")]
fn backend_compress(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut params = brotli::enc::BrotliEncoderParams::default();
    params.quality = 11;
    params.lgwin = 24;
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

// ---- exact-match cross-asset dedup (byte-exact, optional) --------------------------------------------
// A large stream (the Data section = embedded assets, compressed or not) may hold identical blocks farther
// apart than Brotli's 16 MB window can reach. This pre-pass replaces every exact-duplicate 1 KiB block with
// a back-reference to its first occurrence, so cross-asset duplication survives into the Brotli stage. It's
// content-agnostic (works whether an asset is already-compressed or raw) and only *kept* when it actually
// makes the compressed stream smaller (so it never regresses; see `put_stream`).
#[cfg(feature = "encode")]
const DEDUP_BLOCK: usize = 1024;

/// Serialize: uLEB(raw_len) | structure | literals.  structure = per block a uLEB token: 0 = literal
/// (block bytes appended to `literals`), else (first_index + 1) = back-reference to an earlier identical block.
#[cfg(feature = "encode")]
fn dedup(raw: &[u8]) -> Vec<u8> {
    use std::collections::HashMap;
    let n = raw.len();
    let nblocks = (n + DEDUP_BLOCK - 1) / DEDUP_BLOCK;
    let mut first: HashMap<u64, Vec<usize>> = HashMap::new(); // content hash -> block indices (collision-safe: verify)
    let mut structure = Vec::new();
    let mut literals = Vec::new();
    enc_uleb(n as u64, &mut structure);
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
            Some(j) => enc_uleb((j as u64) + 1, &mut structure),
            None => { enc_uleb(0, &mut structure); literals.extend_from_slice(block); first.entry(h).or_default().push(bi); }
        }
    }
    let mut out = Vec::with_capacity(structure.len() + literals.len() + 8);
    enc_uleb(structure.len() as u64, &mut out);
    out.extend_from_slice(&structure);
    out.extend_from_slice(&literals);
    out
}

#[cfg(feature = "encode")]
fn fnv1a(b: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &x in b { h ^= x as u64; h = h.wrapping_mul(0x100000001b3); }
    h
}

/// Reverse `dedup`. Available in every build (the loader needs it).
fn undedup(d: &[u8]) -> Vec<u8> {
    let mut p = 0usize;
    let slen = read_uleb(d, &mut p) as usize;
    let structure = &d[p..p + slen];
    let mut lit_p = p + slen;
    let mut sp = 0usize;
    let n = read_uleb(structure, &mut sp) as usize;
    let nblocks = (n + 1023) / 1024;
    let mut out = Vec::with_capacity(n);
    let mut starts = Vec::with_capacity(nblocks);
    for bi in 0..nblocks {
        let blen = (n - bi * 1024).min(1024);
        starts.push(out.len());
        let tok = read_uleb(structure, &mut sp);
        if tok == 0 {
            out.extend_from_slice(&d[lit_p..lit_p + blen]); lit_p += blen;
        } else {
            let j = (tok - 1) as usize;
            let js = starts[j];
            let jlen = (n - j * 1024).min(1024);
            out.extend_from_within(js..js + jlen);
        }
    }
    out
}

// ---- LEB128 ----
#[inline]
fn read_uleb(b: &[u8], p: &mut usize) -> u64 {
    let (mut res, mut shift) = (0u64, 0u32);
    loop {
        let x = b[*p]; *p += 1;
        res |= ((x & 0x7f) as u64) << shift;
        if x & 0x80 == 0 { return res; }
        shift += 7;
    }
}
#[inline]
fn skip_leb(b: &[u8], p: &mut usize) { while b[*p] & 0x80 != 0 { *p += 1; } *p += 1; }
fn enc_uleb(mut v: u64, out: &mut Vec<u8>) {
    loop { let x = (v & 0x7f) as u8; v >>= 7; if v != 0 { out.push(x | 0x80); } else { out.push(x); break; } }
}

// ---- instruction immediate length (returns None on an opcode we don't model -> raw fallback) ----
fn imm_len(b: &[u8], p: usize) -> Option<usize> {
    let op = b[p];
    let mut q = p + 1;
    match op {
        0x00|0x01|0x05|0x0B|0x0F|0x1A|0x1B|0xD1|0xD4|0xD3 => Some(0),
        0x02|0x03|0x04 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x0C|0x0D => { skip_leb(b,&mut q); Some(q-p-1) }
        0x0E => { let n=read_uleb(b,&mut q); for _ in 0..n+1 { skip_leb(b,&mut q); } Some(q-p-1) }
        0x10|0x12 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x11|0x13 => { skip_leb(b,&mut q); skip_leb(b,&mut q); Some(q-p-1) }
        0x14|0x15|0xD5|0xD6|0xD0 => { skip_leb(b,&mut q); Some(q-p-1) }
        0xD2 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x1C => { let n=read_uleb(b,&mut q); q+=n as usize; Some(q-p-1) }
        0x20..=0x22 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x23|0x24 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x25|0x26 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x28..=0x3E => { skip_leb(b,&mut q); skip_leb(b,&mut q); Some(q-p-1) }
        0x3F|0x40 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x41|0x42 => { skip_leb(b,&mut q); Some(q-p-1) }
        0x43 => Some(4),
        0x44 => Some(8),
        0x45..=0xC4 => Some(0),
        0xFC => {
            let sub = read_uleb(b,&mut q);
            match sub {
                0..=7 => Some(q-p-1),
                8 => { skip_leb(b,&mut q); Some(q-p-1+1) }
                9 => { skip_leb(b,&mut q); Some(q-p-1) }
                10 => Some(q-p-1+2),
                11 => Some(q-p-1+1),
                12|14 => { skip_leb(b,&mut q); skip_leb(b,&mut q); Some(q-p-1) }
                13|15|16|17 => { skip_leb(b,&mut q); Some(q-p-1) }
                _ => None,
            }
        }
        0xFD => {
            let sub = read_uleb(b,&mut q);
            let memarg = |b:&[u8], q:&mut usize| { skip_leb(b,q); skip_leb(b,q); };
            match sub {
                12|13 => Some(q-p-1+16),
                0..=11|92|93 => { memarg(b,&mut q); Some(q-p-1) }
                84..=91 => { memarg(b,&mut q); Some(q-p-1+1) }
                21..=34 => Some(q-p-1+1),
                _ => Some(q-p-1),
            }
        }
        0xFE => {
            let sub = read_uleb(b,&mut q);
            if sub==3 { Some(q-p-1+1) } else { skip_leb(b,&mut q); skip_leb(b,&mut q); Some(q-p-1) }
        }
        _ => None,
    }
}

// ---- code-section role split ----
pub const CODE_ORDER: [&str; 18] = ["nfuncs","body_sizes","locals_lens","instr_counts","locals_bytes",
    "opcodes","bt","br","call","cidx","func","loc","glob","mem","ci32","ci64","cf","misc"];
const R_OP:usize=5; const R_BT:usize=6; const R_BR:usize=7; const R_CALL:usize=8; const R_CIDX:usize=9;
const R_FUNC:usize=10; const R_LOC:usize=11; const R_GLOB:usize=12; const R_MEM:usize=13;
const R_CI32:usize=14; const R_CI64:usize=15; const R_CF:usize=16; const R_MISC:usize=17;

fn split_code(payload: &[u8]) -> Option<[Vec<u8>; 18]> {
    let b = payload;
    let mut s: [Vec<u8>; 18] = Default::default();
    let mut p = 0usize;
    let nfuncs_v = read_uleb(b, &mut p);
    enc_uleb(nfuncs_v, &mut s[0]);
    // helper to route a leb field's raw bytes
    macro_rules! rleb { ($role:expr) => {{ let st=p; skip_leb(b,&mut p); s[$role].extend_from_slice(&b[st..p]); }} }
    for _ in 0..nfuncs_v {
        let bsz = read_uleb(b, &mut p) as usize;
        let body_start = p; let body_end = p + bsz;
        // locals
        let mut q = p; let nl = read_uleb(b, &mut q);
        for _ in 0..nl { read_uleb(b, &mut q); q += 1; }
        let locals_len = q - body_start;
        enc_uleb(locals_len as u64, &mut s[2]);
        s[4].extend_from_slice(&b[body_start..q]);
        enc_uleb(bsz as u64, &mut s[1]);
        // instructions
        let mut ic = 0u64; p = q;
        while p < body_end {
            let op = b[p];
            let il = imm_len(b, p)?;             // None -> bail
            s[R_OP].push(op);
            let ist = p + 1;
            // route immediates by role (raw bytes), mirroring imm_len's consumption
            match op {
                0x02|0x03|0x04 => { let st=p+1; let mut t=st; skip_leb(b,&mut t); s[R_BT].extend_from_slice(&b[st..t]); }
                0x0C|0x0D|0x0E => { s[R_BR].extend_from_slice(&b[ist..ist+il]); }
                0x10|0x12 => { s[R_CALL].extend_from_slice(&b[ist..ist+il]); }
                0x11|0x13|0x25|0x26 => { s[R_CIDX].extend_from_slice(&b[ist..ist+il]); }
                0x14|0x15|0xD5|0xD6|0xD0|0x1C|0x3F|0x40 => { s[R_MISC].extend_from_slice(&b[ist..ist+il]); }
                0xD2 => { s[R_FUNC].extend_from_slice(&b[ist..ist+il]); }
                0x20..=0x22 => { s[R_LOC].extend_from_slice(&b[ist..ist+il]); }
                0x23|0x24 => { s[R_GLOB].extend_from_slice(&b[ist..ist+il]); }
                0x28..=0x3E => { s[R_MEM].extend_from_slice(&b[ist..ist+il]); }
                0x41 => { s[R_CI32].extend_from_slice(&b[ist..ist+il]); }
                0x42 => { s[R_CI64].extend_from_slice(&b[ist..ist+il]); }
                0x43|0x44 => { s[R_CF].extend_from_slice(&b[ist..ist+il]); }
                0xFC|0xFD|0xFE => { s[R_MISC].extend_from_slice(&b[ist..ist+il]); }
                _ => { /* no immediate */ }
            }
            p += 1 + il; ic += 1;
        }
        if p != body_end { return None; }
        enc_uleb(ic, &mut s[3]);
    }
    Some(s)
}

fn join_code(s: &[Vec<u8>; 18]) -> Vec<u8> {
    let mut ptr = [0usize; 18];
    macro_rules! rd { ($role:expr) => {{ read_uleb(&s[$role], &mut ptr[$role]) }} }
    let nfuncs = { let mut q=0; read_uleb(&s[0], &mut q) };
    ptr[0] = { let mut q=0; skip_leb(&s[0], &mut q); q };
    let mut out = Vec::new(); enc_uleb(nfuncs, &mut out);
    // read a leb's raw bytes from a role stream into body
    macro_rules! pull { ($role:expr, $body:expr) => {{
        let st = ptr[$role]; skip_leb(&s[$role], &mut ptr[$role]); $body.extend_from_slice(&s[$role][st..ptr[$role]]);
    }} }
    for _ in 0..nfuncs {
        let bsz = rd!(1) as usize;
        let locals_len = rd!(2) as usize;
        let ic = rd!(3) as u64;
        let mut body = Vec::with_capacity(bsz);
        // locals bytes
        let lp = ptr[4]; body.extend_from_slice(&s[4][lp..lp+locals_len]); ptr[4] += locals_len;
        for _ in 0..ic {
            let op = s[R_OP][ptr[R_OP]]; ptr[R_OP] += 1; body.push(op);
            match op {
                0x00|0x01|0x05|0x0B|0x0F|0x1A|0x1B|0xD1|0xD4|0xD3 => {}
                0x02|0x03|0x04 => { pull!(R_BT, body); }
                0x0C|0x0D => { pull!(R_BR, body); }
                0x0E => { let mut q=ptr[R_BR]; let n=read_uleb(&s[R_BR], &mut q); pull!(R_BR, body); for _ in 0..n+1 { pull!(R_BR, body); } }
                0x10|0x12 => { pull!(R_CALL, body); }
                0x11|0x13 => { pull!(R_CIDX, body); pull!(R_CIDX, body); }
                0x25|0x26 => { pull!(R_CIDX, body); }
                0x14|0x15|0xD5|0xD6|0xD0 => { pull!(R_MISC, body); }
                0x1C => { let mut q=ptr[R_MISC]; let n=read_uleb(&s[R_MISC], &mut q); pull!(R_MISC, body); let st=ptr[R_MISC]; body.extend_from_slice(&s[R_MISC][st..st+n as usize]); ptr[R_MISC]+=n as usize; }
                0x3F|0x40 => { pull!(R_MISC, body); }
                0xD2 => { pull!(R_FUNC, body); }
                0x20..=0x22 => { pull!(R_LOC, body); }
                0x23|0x24 => { pull!(R_GLOB, body); }
                0x28..=0x3E => { pull!(R_MEM, body); pull!(R_MEM, body); }
                0x41 => { pull!(R_CI32, body); }
                0x42 => { pull!(R_CI64, body); }
                0x43 => { let st=ptr[R_CF]; body.extend_from_slice(&s[R_CF][st..st+4]); ptr[R_CF]+=4; }
                0x44 => { let st=ptr[R_CF]; body.extend_from_slice(&s[R_CF][st..st+8]); ptr[R_CF]+=8; }
                0x45..=0xC4 => {}
                0xFC|0xFD|0xFE => { pull_prefixed(op, s, &mut ptr, &mut body); }
                _ => panic!("bad opcode"),
            }
        }
        debug_assert_eq!(body.len(), bsz);
        enc_uleb(bsz as u64, &mut out); out.extend_from_slice(&body);
    }
    out
}

fn pull_prefixed(op: u8, s: &[Vec<u8>; 18], ptr: &mut [usize; 18], body: &mut Vec<u8>) {
    macro_rules! pull { () => {{ let st=ptr[R_MISC]; skip_leb(&s[R_MISC], &mut ptr[R_MISC]); body.extend_from_slice(&s[R_MISC][st..ptr[R_MISC]]); }} }
    macro_rules! fixn { ($n:expr) => {{ let st=ptr[R_MISC]; body.extend_from_slice(&s[R_MISC][st..st+$n]); ptr[R_MISC]+=$n; }} }
    let mut q = ptr[R_MISC]; let sub = read_uleb(&s[R_MISC], &mut q);
    pull!(); // sub-opcode
    match op {
        0xFC => match sub {
            0..=7 => {}, 8 => { pull!(); fixn!(1); }, 9 => { pull!(); }, 10 => { fixn!(2); }, 11 => { fixn!(1); },
            12|14 => { pull!(); pull!(); }, 13|15|16|17 => { pull!(); }, _ => {}
        },
        0xFD => match sub {
            12|13 => { fixn!(16); }, 0..=11|92|93 => { pull!(); pull!(); }, 84..=91 => { pull!(); pull!(); fixn!(1); },
            21..=34 => { fixn!(1); }, _ => {}
        },
        0xFE => { if sub==3 { fixn!(1); } else { pull!(); pull!(); } },
        _ => {}
    }
}

// ---- sections ----
fn parse_sections(b: &[u8]) -> Vec<(u8, &[u8])> {
    let mut v = Vec::new(); let mut p = 8;
    while p < b.len() {
        let id = b[p]; p += 1;
        let size = read_uleb(b, &mut p) as usize;
        v.push((id, &b[p..p+size])); p += size;
    }
    v
}

// ---- container ----
// Each stream: u8 method | u32 comp_len | u32 raw_len | comp_len bytes.
// method 0 = stored, 1 = brotli(raw), 2 = brotli(dedup(raw)).
const MAGIC: &[u8; 4] = b"WZ1R";

/// FNV-1a 64-bit hash - the payload-integrity trailer algorithm (same
/// constant as the PZ1 trailer so both containers behave identically).
#[cfg(feature = "encode")]
fn fnv1a64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(feature = "encode")]
fn put_stream(out: &mut Vec<u8>, raw: &[u8], try_dedup: bool) {
    let (mut method, mut payload): (u8, Vec<u8>) = if raw.is_empty() {
        (0, Vec::new())
    } else {
        (1, backend_compress(raw))                                   // brotli(raw)
    };
    if try_dedup && !raw.is_empty() {
        let ddc = backend_compress(&dedup(raw));                     // brotli(dedup(raw)) — kept only if smaller
        if ddc.len() < payload.len() { method = 2; payload = ddc; }
    }
    if raw.len() < payload.len() { method = 0; payload = raw.to_vec(); }   // stored beats compression
    out.push(method);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
}
fn get_stream(b: &[u8], p: &mut usize) -> Vec<u8> {
    let method = b[*p]; *p += 1;
    let clen = u32::from_le_bytes(b[*p..*p+4].try_into().unwrap()) as usize; *p += 4;
    let _rlen = u32::from_le_bytes(b[*p..*p+4].try_into().unwrap()) as usize; *p += 4;
    let payload = &b[*p..*p+clen]; *p += clen;
    match method {
        0 => payload.to_vec(),
        1 => backend_decompress(payload),
        2 => undedup(&backend_decompress(payload)),
        m => panic!("unknown stream method {m}"),
    }
}

/// Compress a wasm module. `dedup` enables exact-match cross-asset dedup on streams larger than Brotli's
/// window (the Data section); it's kept only when it shrinks the stream, so it never regresses.
#[cfg(feature = "encode")]
pub fn compress(wasm: &[u8], dedup: bool) -> Vec<u8> {
    let secs = parse_sections(wasm);
    let mut out = Vec::new(); out.extend_from_slice(MAGIC);
    out.extend_from_slice(&(secs.len() as u32).to_le_bytes());
    let mut kinds = Vec::new();
    let mut bodies: Vec<(Vec<u8>, bool)> = Vec::new();   // (stream bytes, try_dedup)
    for (id, payload) in &secs {
        if *id == 10 {
            if let Some(sp) = split_code(payload) {
                if join_code(&sp) == *payload {
                    kinds.push((*id, 1u8));
                    for st in sp { bodies.push((st, false)); }
                    continue;
                }
            }
        }
        kinds.push((*id, 0u8));
        // Only the Data section (assets) exceeds Brotli's 16 MB window, so only try dedup there.
        let try_dd = dedup && payload.len() > 16 * 1024 * 1024;
        bodies.push((payload.to_vec(), try_dd));
    }
    for (id, kind) in &kinds { out.push(*id); out.push(*kind); }
    for (st, dd) in &bodies { put_stream(&mut out, st, *dd); }
    // Payload-integrity trailer: FNV-1a-64 over the ORIGINAL module; the
    // loader verifies it after reconstruction and traps on any mismatch, so
    // a tampered stored stream is never instantiated.
    out.extend_from_slice(&fnv1a64(wasm).to_le_bytes());
    out
}

pub fn decompress(blob: &[u8]) -> Vec<u8> {
    assert_eq!(&blob[0..4], MAGIC, "bad magic");
    let n = u32::from_le_bytes(blob[4..8].try_into().unwrap()) as usize;
    let mut p = 8;
    let mut kinds = Vec::with_capacity(n);
    for _ in 0..n { let id = blob[p]; let kind = blob[p+1]; p += 2; kinds.push((id, kind)); }
    let mut out = Vec::new(); out.extend_from_slice(b"\0asm"); out.extend_from_slice(&1u32.to_le_bytes());
    for (id, kind) in kinds {
        let payload = if kind == 1 {
            let mut s: [Vec<u8>; 18] = Default::default();
            for i in 0..18 { s[i] = get_stream(blob, &mut p); }
            join_code(&s)
        } else {
            get_stream(blob, &mut p)
        };
        out.push(id); enc_uleb(payload.len() as u64, &mut out); out.extend_from_slice(&payload);
    }
    // Trailer present (encoder always writes one): verify FNV-1a-64 of the
    // rebuilt module. Absent = legacy blob from an older build: accept.
    if blob.len() - p >= 8 {
        let expect = u64::from_le_bytes(blob[p..p + 8].try_into().unwrap());
        let mut h: u64 = 0xcbf29ce484222325;
        for &b in &out {
            h ^= b as u64;
            h = h.wrapping_mul(0x100000001b3);
        }
        assert_eq!(h, expect, "WZ1R: payload integrity check failed");
    }
    out
}
