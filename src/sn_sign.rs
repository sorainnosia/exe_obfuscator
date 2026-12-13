//! Strong-name re-signing for obfuscated .NET assemblies.
//!
//! Previously, strong-named assemblies were DE-SIGNED before obfuscation so
//! the metadata edits would not invalidate the signature; references from
//! OUTSIDE the batch then failed to bind. This module instead RE-SIGNS every
//! strong-named assembly with the tool's embedded key (strong-name is an
//! integrity identifier, not a security boundary - the key ships in the
//! binary on purpose), re-points in-batch AssemblyRefs at the new public-key
//! token, and writes a fresh signature at the very end of the pipeline so
//! every metadata transform is covered by the hash.
//!
//! The public-key blob layout and the token rule (SHA-1(blob)[12..20]
//! reversed) were validated against real assemblies via
//! [Reflection.AssemblyName]::SetPublicKey / GetPublicKeyToken.

use crate::sn_key::{SN_D, SN_N};

const NW: usize = 16;

// ---------------------------------------------------------------- SHA-1 ---

pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut ctx = Sha1Ctx::new();
    ctx.update(data);
    ctx.finish()
}

pub struct Sha1Ctx {
    h: [u32; 5],
    buf: [u8; 64],
    buflen: usize,
    total: u64,
}

impl Sha1Ctx {
    pub fn new() -> Self {
        Sha1Ctx {
            h: [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
            buf: [0; 64],
            buflen: 0,
            total: 0,
        }
    }
    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);
        if self.buflen > 0 {
            let take = (64 - self.buflen).min(data.len());
            self.buf[self.buflen..self.buflen + take].copy_from_slice(&data[..take]);
            self.buflen += take;
            data = &data[take..];
            if self.buflen == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buflen = 0;
            }
        }
        while data.len() >= 64 {
            let (block, rest) = data.split_at(64);
            let mut b = [0u8; 64];
            b.copy_from_slice(block);
            self.compress(&b);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buflen = data.len();
        }
    }
    pub fn finish(mut self) -> [u8; 20] {
        let bitlen = self.total.wrapping_mul(8);
        self.update(&[0x80]);
        while self.buflen != 56 {
            self.update(&[0]);
        }
        let mut block = [0u8; 64];
        block[..56].copy_from_slice(&self.buf[..56]);
        block[56..64].copy_from_slice(&bitlen.to_be_bytes());
        self.compress(&block);
        let mut out = [0u8; 20];
        for i in 0..5 {
            out[i * 4..i * 4 + 4].copy_from_slice(&self.h[i].to_be_bytes());
        }
        out
    }
    fn compress(&mut self, chunk: &[u8; 64]) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (self.h[0], self.h[1], self.h[2], self.h[3], self.h[4]);
        for i in 0..80 {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDC),
                _ => (b ^ c ^ d, 0xCA62C1D6),
            };
            let tmp = a.rotate_left(5).wrapping_add(f).wrapping_add(e).wrapping_add(k).wrapping_add(w[i]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        self.h[0] = self.h[0].wrapping_add(a);
        self.h[1] = self.h[1].wrapping_add(b);
        self.h[2] = self.h[2].wrapping_add(c);
        self.h[3] = self.h[3].wrapping_add(d);
        self.h[4] = self.h[4].wrapping_add(e);
    }
}

// ------------------------------------------------------- bignum helpers ---

fn ge(a: &[u64; NW], b: &[u64; NW]) -> bool {
    for i in (0..NW).rev() {
        if a[i] != b[i] { return a[i] > b[i]; }
    }
    true
}

fn sub_n(a: &mut [u64; NW], b: &[u64; NW]) {
    let mut borrow = 0i128;
    for i in 0..NW {
        let cur = a[i] as i128 - b[i] as i128 - borrow;
        a[i] = cur as u64;
        borrow = if cur < 0 { 1 } else { 0 };
    }
}

/// REDC Montgomery reduction: out = a*b*R^-1 mod n with R = 2^1024.
fn mont_mul(a: &[u64; NW], b: &[u64; NW], n: &[u64; NW], n0inv: u64) -> [u64; NW] {
    let mut t = [0u64; 2 * NW + 2];
    for i in 0..NW {
        let mut carry: u128 = 0;
        for j in 0..NW {
            let cur = t[i + j] as u128 + a[j] as u128 * b[i] as u128 + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + NW;
        while carry > 0 {
            let cur = t[k] as u128 + carry;
            t[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    for i in 0..NW {
        let m = t[i].wrapping_mul(n0inv) as u128;
        let cur0 = t[i] as u128 + m * n[0] as u128;
        t[i] = cur0 as u64;
        let mut cy: u128 = cur0 >> 64;
        for j in 1..NW {
            let cur = t[i + j] as u128 + m * n[j] as u128 + cy;
            t[i + j] = cur as u64;
            cy = cur >> 64;
        }
        let mut k = i + NW;
        while cy > 0 {
            let cur = t[k] as u128 + cy;
            t[k] = cur as u64;
            cy = cur >> 64;
            k += 1;
        }
    }
    // T/2^1024 = t[2NW]*2^1024 + out, and the low NW limbs are zero. The high
    // word can be 1 when T crosses 2^2048 - fold it back in via 2^1024 mod n
    // before the final conditional subtracts.
    let mut out = [0u64; NW];
    out.copy_from_slice(&t[NW..2 * NW]);
    if t[2 * NW] != 0 {
        // out += 2^1024 mod n, with carry tracked in a virtual 17th word
        let mut r_mod = [0u64; NW];
        r_mod[0] = 1;
        for _ in 0..1024 {
            let mut carry = 0u64;
            for w in r_mod.iter_mut() {
                let nv = (*w << 1) | carry;
                carry = *w >> 63;
                *w = nv;
            }
            if carry != 0 || ge(&r_mod, n) {
                sub_n(&mut r_mod, n);
            }
        }
        let mut cy: u128 = 0;
        for i in 0..NW {
            let cur = out[i] as u128 + r_mod[i] as u128 + cy;
            out[i] = cur as u64;
            cy = cur >> 64;
        }
        // a carry out of word NW means value >= 2^1024 > n: subtract n once
        // per remaining wrap; with our magnitudes one pass suffices
        if cy != 0 {
            sub_n(&mut out, n);
        }
    }
    let mut folds = 0;
    while ge(&out, n) && folds < 4 {
        sub_n(&mut out, n);
        folds += 1;
    }
    debug_assert!(folds < 4, "mont reduction did not converge");
    out
}

fn to_limbs(be: &[u8]) -> [u64; NW] {
    let mut out = [0u64; NW];
    for i in 0..NW {
        let j = be.len() - 8 * (i + 1);
        out[i] = u64::from_be_bytes([be[j], be[j + 1], be[j + 2], be[j + 3], be[j + 4], be[j + 5], be[j + 6], be[j + 7]]);
    }
    out
}

fn limbs_to_be(out: &mut [u8], a: &[u64; NW]) {
    for i in 0..NW {
        let j = out.len() - 8 * (i + 1);
        out[j..j + 8].copy_from_slice(&a[i].to_be_bytes());
    }
}

/// RSA PKCS#1 v1.5 (SHA-1) signature: s = EM^d mod n.
pub fn rsa_sign_sha1(digest: &[u8; 20]) -> [u8; 128] {
    let n = SN_N;
    let n0inv = {
        let mut x = 1u64;
        for _ in 0..6 {
            x = x.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(x)));
        }
        x.wrapping_neg()
    };
    const DI: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    let mut em = [0u8; 128];
    em[0] = 0x00;
    em[1] = 0x01;
    let ps_len = 128 - 3 - DI.len() - 20;
    for i in 0..ps_len {
        em[2 + i] = 0xFF;
    }
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..3 + ps_len + 15].copy_from_slice(&DI);
    em[3 + ps_len + 15..3 + ps_len + 35].copy_from_slice(digest);

    // R mod n and R^2 mod n by repeated doubling mod n
    let dbl = |mut v: [u64; NW]| {
        let mut carry = 0u64;
        for w in v.iter_mut() {
            let nv = (*w << 1) | carry;
            carry = *w >> 63;
            *w = nv;
        }
        if carry != 0 || ge(&v, &n) {
            sub_n(&mut v, &n);
        }
        v
    };
    let mut r_mod = [0u64; NW];
    r_mod[0] = 1;
    for _ in 0..1024 {
        r_mod = dbl(r_mod);
    }
    let mut r2 = r_mod;
    for _ in 0..1024 {
        r2 = dbl(r2);
    }

    let m = to_limbs(&em);
    let m_mont = mont_mul(&m, &r2, &n, n0inv);
    let one = [1u64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let mut acc = mont_mul(&one, &r2, &n, n0inv);
    for i in (0..1024).rev() {
        acc = mont_mul(&acc, &acc, &n, n0inv);
        if (SN_D[i / 64] >> (i % 64)) & 1 == 1 {
            acc = mont_mul(&acc, &m_mont, &n, n0inv);
        }
    }
    let s = mont_mul(&acc, &one, &n, n0inv);
    let mut out = [0u8; 128];
    limbs_to_be(&mut out, &s);
    out
}

// ------------------------------------------------------------ key blobs ---

/// The tool's strong-name public-key blob (160 bytes; layout validated
/// against real assemblies).
pub fn public_key_blob() -> Vec<u8> {
    if let Ok(g) = USER_KEY.read() {
        if let Some(k) = g.as_ref() {
            return k.blob.clone();
        }
    }
    // Assembly.PublicKey field (ECMA II.22.4): SigAlgId + HashAlgId +
    // cbPublicKey + the Win32 PUBLICKEYBLOB (BLOBHEADER + RSAPUBKEY +
    // modulus). 160 bytes total for a 1024-bit RSA key. This exact layout
    // was verified against csc-produced assemblies; do NOT drop the
    // 12-byte prefix (the loader then rejects the key: 0x8013141E).
    let mut blob = Vec::with_capacity(160);
    blob.extend_from_slice(&0x2400u32.to_le_bytes()); // SigAlgId = CALG_RSA_SIGN
    blob.extend_from_slice(&0x8004u32.to_le_bytes()); // HashAlgId = CALG_SHA1
    blob.extend_from_slice(&148u32.to_le_bytes());   // cbPublicKey
    blob.extend_from_slice(&0x206u32.to_le_bytes()); // BLOBHEADER: type=6, version=2
    blob.extend_from_slice(&0x2400u32.to_le_bytes()); // aiKeyAlg = CALG_RSA_SIGN
    blob.extend_from_slice(b"RSA1");
    blob.extend_from_slice(&1024u32.to_le_bytes());
    blob.extend_from_slice(&65537u32.to_le_bytes());
    for limb in SN_N.iter() {
        blob.extend_from_slice(&limb.to_le_bytes());
    }
    blob
}


/// Public-key token: SHA-1(blob)[12..20] reversed (validated against .NET).
pub fn public_key_token() -> [u8; 8] {
    let h = sha1(&public_key_blob());
    let mut t = [0u8; 8];
    for i in 0..8 {
        t[i] = h[19 - i];
    }
    t
}

/// Compute the strong-name signature over the FINAL PE image bytes.
pub fn compute_signature(
    data: &[u8],
    sn_file_off: usize,
    sn_size: usize,
    checksum_off: usize,
    dd_sec_off: usize,
) -> Vec<u8> {
    let mut img = data.to_vec();
    if checksum_off + 4 <= img.len() {
        img[checksum_off..checksum_off + 4].fill(0);
    }
    if dd_sec_off + 8 <= img.len() {
        img[dd_sec_off..dd_sec_off + 8].fill(0);
    }
    // ECMA-335 II.25.3.3: the CLI StrongNameSignature directory entry is
    // HASHED (only the signature blob itself, the PE checksum and the
    // Certificate Table directory entry are excluded). Zeroing the CLI
    // directory entry produced signatures that `sn -vf` rejected.
    let mut h = Sha1Ctx::new();
    let rd16 = |o: usize| -> Option<usize> { img.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize) };
    let rd32 = |o: usize| -> Option<usize> { img.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) };
    let mut hashed_sections = false;
    if let Some(pe) = img.get(0x3c..0x40).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize) {
        let opt = pe + 24;
        if let (Some(hdr), Some(nsec), Some(optsz)) = (rd32(opt + 60), rd16(pe + 6), rd16(pe + 20)) {
            let sec_base = opt + optsz;
            if hdr <= img.len() && sec_base + nsec * 40 <= img.len() {
                h.update(&img[..hdr]);
                let sn_end = sn_file_off.saturating_add(sn_size);
                for i in 0..nsec {
                    let s = sec_base + i * 40;
                    if let (Some(rs), Some(ra)) = (rd32(s + 16), rd32(s + 20)) {
                        let end = (ra + rs).min(img.len());
                        if ra >= end { continue }
                        if ra < sn_end && end > sn_file_off {
                            if ra < sn_file_off { h.update(&img[ra..sn_file_off.min(end)]); }
                            if end > sn_end { h.update(&img[sn_end.max(ra)..end]); }
                        } else {
                            h.update(&img[ra..end]);
                        }
                    }
                }
                hashed_sections = true;
            }
        }
    }
    if !hashed_sections {
        let end = img.len().min(sn_file_off);
        h.update(&img[..end]);
        if sn_file_off + sn_size < img.len() {
            h.update(&img[sn_file_off + sn_size..]);
        }
    }
    let digest = h.finish();
    if let Ok(g) = USER_KEY.read() {
        if let Some(k) = g.as_ref() {
            return rsa_sign_with(k, &digest);
        }
    }
    rsa_sign_sha1(&digest).to_vec()
}

// ------------------------------------------------------ user key support ---
//
// --snk (JIEJIE.NET snk= parity): sign outputs with a user-supplied CAPI
// PRIVATEKEYBLOB instead of the embedded tool key. The bignum below mirrors
// the fixed 1024-bit implementation with a dynamic limb count so 2048/4096-
// bit keys work; the fixed path (and its test vectors) is untouched.

pub struct UserSnKey {
    pub n: Vec<u64>,
    pub d: Vec<u64>,
    pub bits: usize,
    pub blob: Vec<u8>, // full Assembly.PublicKey field blob
}

static USER_KEY: std::sync::RwLock<Option<UserSnKey>> = std::sync::RwLock::new(None);

pub fn set_user_key(k: UserSnKey) {
    if let Ok(mut g) = USER_KEY.write() {
        *g = Some(k);
    }
}

pub fn has_user_key() -> bool {
    USER_KEY.read().map(|g| g.is_some()).unwrap_or(false)
}

/// Parse a .snk (CAPI PRIVATEKEYBLOB): BLOBHEADER(type=7) + RSAPUBKEY("RSA2")
/// + modulus + primes/exponents + private exponent, all little-endian.
pub fn parse_snk(data: &[u8]) -> Result<UserSnKey, String> {
    if data.len() < 20 { return Err("file too small for a key blob".into()) }
    if data[0] != 0x07 { return Err("not a PRIVATEKEYBLOB (.snk) file".into()) }
    if &data[8..12] != b"RSA2" { return Err("not an RSA private key blob".into()) }
    let bitlen = u32::from_le_bytes(data[12..16].try_into().unwrap()) as usize;
    if bitlen < 512 || bitlen % 64 != 0 || bitlen > 4096 {
        return Err(format!("unsupported key size {bitlen} (need a 64-bit multiple, 512..=4096)"));
    }
    let pubexp = u32::from_le_bytes(data[16..20].try_into().unwrap());
    let klen = bitlen / 8;
    let need = 20 + klen + 5 * (klen / 2) + klen;
    if data.len() < need { return Err("truncated key blob".into()) }
    let n_off = 20;
    let d_off = 20 + klen + 5 * (klen / 2);
    let mut n_be = data[n_off..n_off + klen].to_vec();
    n_be.reverse();
    let mut d_be = data[d_off..d_off + klen].to_vec();
    d_be.reverse();
    let nw = bitlen / 64;
    let to_limbs_dyn = |be: &[u8]| -> Vec<u64> {
        let mut out = vec![0u64; nw];
        for (i, o) in out.iter_mut().enumerate() {
            let j = be.len() - 8 * (i + 1);
            *o = u64::from_be_bytes(be[j..j + 8].try_into().unwrap());
        }
        out
    };
    // Assembly.PublicKey field blob (ECMA II.22.4; layout as in public_key_blob)
    let mut blob = Vec::with_capacity(32 + klen);
    blob.extend_from_slice(&0x2400u32.to_le_bytes()); // SigAlgId
    blob.extend_from_slice(&0x8004u32.to_le_bytes()); // HashAlgId
    blob.extend_from_slice(&((8 + 12 + klen) as u32).to_le_bytes()); // cbPublicKey
    blob.extend_from_slice(&0x206u32.to_le_bytes()); // BLOBHEADER public
    blob.extend_from_slice(&0x2400u32.to_le_bytes()); // aiKeyAlg
    blob.extend_from_slice(b"RSA1");
    blob.extend_from_slice(&(bitlen as u32).to_le_bytes());
    blob.extend_from_slice(&pubexp.to_le_bytes());
    // PUBLICKEYBLOB stores the modulus little-endian overall: least-
    // significant limb first, each limb little-endian (matches SN_N.iter())
    let n_limbs = to_limbs_dyn(&n_be);
    for i in 0..nw {
        blob.extend_from_slice(&n_limbs[i].to_le_bytes());
    }
    Ok(UserSnKey { n: to_limbs_dyn(&n_be), d: to_limbs_dyn(&d_be), bits: bitlen, blob })
}

fn ge_d(a: &[u64], b: &[u64]) -> bool {
    for i in (0..a.len()).rev() {
        if a[i] != b[i] { return a[i] > b[i]; }
    }
    true
}

fn sub_n_d(a: &mut [u64], b: &[u64]) {
    let mut borrow = 0i128;
    for i in 0..a.len() {
        let cur = a[i] as i128 - b[i] as i128 - borrow;
        a[i] = cur as u64;
        borrow = if cur < 0 { 1 } else { 0 };
    }
}

/// Dynamic-limb Montgomery reduction: out = a*b*R^-1 mod n, R = 2^(64*n.len()).
fn mont_mul_d(a: &[u64], b: &[u64], n: &[u64], n0inv: u64) -> Vec<u64> {
    let nw = n.len();
    let mut t = vec![0u64; 2 * nw + 2];
    for i in 0..nw {
        let mut carry: u128 = 0;
        for j in 0..nw {
            let cur = t[i + j] as u128 + a[j] as u128 * b[i] as u128 + carry;
            t[i + j] = cur as u64;
            carry = cur >> 64;
        }
        let mut k = i + nw;
        while carry > 0 {
            let cur = t[k] as u128 + carry;
            t[k] = cur as u64;
            carry = cur >> 64;
            k += 1;
        }
    }
    for i in 0..nw {
        let m = t[i].wrapping_mul(n0inv) as u128;
        let cur0 = t[i] as u128 + m * n[0] as u128;
        t[i] = cur0 as u64;
        let mut cy: u128 = cur0 >> 64;
        for j in 1..nw {
            let cur = t[i + j] as u128 + m * n[j] as u128 + cy;
            t[i + j] = cur as u64;
            cy = cur >> 64;
        }
        let mut k = i + nw;
        while cy > 0 {
            let cur = t[k] as u128 + cy;
            t[k] = cur as u64;
            cy = cur >> 64;
            k += 1;
        }
    }
    let mut out = vec![0u64; nw];
    out.copy_from_slice(&t[nw..2 * nw]);
    if t[2 * nw] != 0 {
        // fold 2^(64*nw) mod n back in (same wrap handling as the fixed path)
        let mut r_mod = vec![0u64; nw];
        r_mod[0] = 1;
        for _ in 0..(64 * nw) {
            let mut carry = 0u64;
            for w in r_mod.iter_mut() {
                let nv = (*w << 1) | carry;
                carry = *w >> 63;
                *w = nv;
            }
            if carry != 0 || ge_d(&r_mod, n) {
                sub_n_d(&mut r_mod, n);
            }
        }
        let mut cy: u128 = 0;
        for i in 0..nw {
            let cur = out[i] as u128 + r_mod[i] as u128 + cy;
            out[i] = cur as u64;
            cy = cur >> 64;
        }
        if cy != 0 {
            sub_n_d(&mut out, n);
        }
    }
    let mut folds = 0;
    while ge_d(&out, n) && folds < 4 {
        sub_n_d(&mut out, n);
        folds += 1;
    }
    out
}

/// RSA PKCS#1 v1.5 (SHA-1) signature with a user key: s = EM^d mod n.
fn rsa_sign_with(key: &UserSnKey, digest: &[u8; 20]) -> Vec<u8> {
    let nw = key.n.len();
    let k = key.bits / 8;
    let n0inv = {
        let mut x = 1u64;
        for _ in 0..6 {
            x = x.wrapping_mul(2u64.wrapping_sub(key.n[0].wrapping_mul(x)));
        }
        x.wrapping_neg()
    };
    const DI: [u8; 15] = [
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
    let mut em = vec![0u8; k];
    em[0] = 0x00;
    em[1] = 0x01;
    let ps_len = k - 3 - DI.len() - 20;
    for i in 0..ps_len {
        em[2 + i] = 0xFF;
    }
    em[2 + ps_len] = 0x00;
    em[3 + ps_len..3 + ps_len + 15].copy_from_slice(&DI);
    em[3 + ps_len + 15..3 + ps_len + 35].copy_from_slice(digest);

    let dbl = |mut v: Vec<u64>, n: &[u64]| {
        let mut carry = 0u64;
        for w in v.iter_mut() {
            let nv = (*w << 1) | carry;
            carry = *w >> 63;
            *w = nv;
        }
        if carry != 0 || ge_d(&v, n) {
            sub_n_d(&mut v, n);
        }
        v
    };
    let mut r_mod = vec![0u64; nw];
    r_mod[0] = 1;
    for _ in 0..key.bits {
        r_mod = dbl(r_mod, &key.n);
    }
    let mut r2 = r_mod.clone();
    for _ in 0..key.bits {
        r2 = dbl(r2, &key.n);
    }
    let mut m = vec![0u64; nw];
    for (i, o) in m.iter_mut().enumerate() {
        let j = em.len() - 8 * (i + 1);
        *o = u64::from_be_bytes(em[j..j + 8].try_into().unwrap());
    }
    let m_mont = mont_mul_d(&m, &r2, &key.n, n0inv);
    let mut one = vec![0u64; nw];
    one[0] = 1;
    let mut acc = mont_mul_d(&one, &r2, &key.n, n0inv);
    for i in (0..key.bits).rev() {
        acc = mont_mul_d(&acc, &acc, &key.n, n0inv);
        if (key.d[i / 64] >> (i % 64)) & 1 == 1 {
            acc = mont_mul_d(&acc, &m_mont, &key.n, n0inv);
        }
    }
    let s = mont_mul_d(&acc, &one, &key.n, n0inv);
    let mut out = vec![0u8; k];
    for (i, w) in s.iter().enumerate() {
        let j = out.len() - 8 * (i + 1);
        out[j..j + 8].copy_from_slice(&w.to_be_bytes());
    }
    out
}

/// Sign a SHA-1 digest with a user key (license-file signing).
pub fn sign_digest_user_key(key: &UserSnKey, digest: &[u8; 20]) -> Vec<u8> {
    rsa_sign_with(key, digest)
}

#[cfg(test)]
mod tests {
    // sig = EM^d mod n for digest=[0x42;20], computed with pycryptodome
    const EXPECTED_SIG_42: &str = include_str!("../expected_sig.txt");

    #[test]
    fn sha1_vectors() {
        assert_eq!(
            super::sha1(b"abc").to_vec(),
            vec![0xa9u8, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                 0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d]);
        assert_eq!(
            super::sha1(b"").to_vec(),
            vec![0xdau8, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d, 0x32, 0x55,
                 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09]);
    }

    #[test]
    fn mont_mul_vectors() {
        let n = super::SN_N;
        let n0inv = {
            let mut x = 1u64;
            for _ in 0..6 { x = x.wrapping_mul(2u64.wrapping_sub(n[0].wrapping_mul(x))); }
            x.wrapping_neg()
        };
        let cases: [([u64; 16], [u64; 16], [u64; 16]); 6] = [
        ([0xc735df5ef7697fba, 0x1de9ea6670d3da1f, 0x17346b4501eaf614, 0xf149f542e935b870, 0xce97b5bdf073eed1, 0x08f0ebd4950cddd9, 0xb16e2d5cabeb9592, 0x19322fed157cf9c6, 0x5ac96628c4381836, 0x04762a223c9f90c9, 0xfc9799a707e36d60, 0x040e1e30c9ed0248, 0xa5f80a0a58994953, 0x7bf78a4d9f8f5ffb, 0x76ab14759da618fd, 0x175e99412607ad5f], [0xc735df5ef7697fba, 0x1de9ea6670d3da1f, 0x17346b4501eaf614, 0xf149f542e935b870, 0xce97b5bdf073eed1, 0x08f0ebd4950cddd9, 0xb16e2d5cabeb9592, 0x19322fed157cf9c6, 0x5ac96628c4381836, 0x04762a223c9f90c9, 0xfc9799a707e36d60, 0x040e1e30c9ed0248, 0xa5f80a0a58994953, 0x7bf78a4d9f8f5ffb, 0x76ab14759da618fd, 0x175e99412607ad5f], [0x1186eca063f36dd0, 0x4ff78baa0b1382a9, 0x3dc5c63e9261f9f8, 0x0ee227630a48dac3, 0x32e6d9b56dbe5c9f, 0x7d304fbeed07efd6, 0x40e4684a7694219c, 0x15d4d5fccb9ef094, 0xf14222f6bbcaf581, 0x60ecf4893e19767e, 0x3a48fc3414f45386, 0xe1c57731e3a06a38, 0xbc2662f5d3511d14, 0xf5b3aaf407dbf003, 0x23cb385f42489b96, 0x047bd9ab4864d03a]),
        ([0xb6a20bb02edf0744, 0xd868c2cf1d4a2b12, 0x80ca17b703be0e66, 0xe16682717c9bbfae, 0x3ff4bb8cf703c9ff, 0xaad1426810872756, 0xe98d7c358a84c15c, 0x118dc10e774520d7, 0xacd51e6699f9823c, 0x83d9fca716c40a33, 0x0bc4621b94398520, 0xd30aad4b45038e22, 0x1025dbe58e725d57, 0x4d6bfd8fa506bfc5, 0xd9a54a0d7b25331f, 0x443658625af0f3e0], [0xa7cda6c23fc86ee7, 0x33354fc7eefadf23, 0xe065e3eb74113cb0, 0xaa58695187b8a518, 0xf1048aa604f0d0f2, 0x121213ca8212f7c6, 0x5560eaba017ad051, 0xb5c36ec124ce01e1, 0xa8486261790b2f7c, 0x2ac7e1da6099d795, 0x138411eb0dde6d08, 0x7f1ff9fe966844aa, 0x1348486129fc1d9d, 0x37106d208ead31c8, 0x06f1e77124ed49b1, 0x58a295d4eff35b61], [0xf8cda699abe7b49f, 0xd1ddfd53d4d0d3e0, 0xea4d4cbd9541d227, 0x0332ba4fc875c50f, 0x84cfd128c54214e4, 0x6f7d57b4e482014c, 0xc40ea07257c04764, 0xeb1cd836084530a0, 0x3233e0c0402f1e38, 0xf9fc8f04a23e9d7c, 0x06bdaef7ded2c0a5, 0x58458e934a31f2fe, 0xb5867cfc143aca7d, 0x8d145d7e02a30fc1, 0xc834752b6f5769d1, 0x56fc4c6a4cf4b990]),
        ([0x1ac8d9c0e6f3f2f0, 0x2b8565f950fe9db6, 0xf940bda1088630f1, 0xb85ad36e93e66612, 0x76333ec0f4da546a, 0x2bf6b9485121d756, 0x3166b958775bc17e, 0x3af0299f6e75d43a, 0x4fb19622a763495d, 0x68006b7180ce9f0c, 0x14b5496bcbd32312, 0x662fa1127ed15b8f, 0x81f3f6327f640477, 0x832d82957dfb2e40, 0x695a3a4481e0ca57, 0xc70e98148cfd74a0], [0x607741867c362492, 0xd11776a4d15703e0, 0x4166c3fba8094805, 0x31007342a41b657a, 0x1bb039fa5868c99b, 0xb33bfa31b3e174eb, 0xf6a11b92cf58440c, 0x949606b3283c4412, 0xf1689e5fe87212b0, 0xf8d07ea044f2d5a4, 0xd911b0dc27a40502, 0xfbd67b31d729a460, 0x52d037e4b85a4eab, 0xc9782a58cb26e7a5, 0xb87ec0d17259023b, 0x14180ee8121e3cc4], [0xee6a5c97e886d18f, 0x0ea671a5e2a50715, 0x4745c0c5428b1325, 0xc8e6bcf95ed82e9b, 0x3b7b96644677c1a6, 0xac19b3e59927b832, 0x6e6c00838cb935ec, 0xb41d318546cb5a4a, 0x0576e3e54c2632b7, 0x412ea903b7b3415b, 0xc0699a0d776218de, 0x6f701a5fa3f598cb, 0x80948351b3a78f8b, 0xebeddd63b0610e0e, 0x1899052574aaeb70, 0x23b3c24de5f02d89]),
        ([0x36d288d4652ea614, 0xe50008d80c386144, 0xcdabc3ea49400b81, 0x382a0c2d09ba039a, 0xd4621dc481b81040, 0xcaf4a2a116716583, 0xf0604517eecda947, 0xff977125b30b0b98, 0x4e3d69675125ff0f, 0x75f93a5ff1eeddee, 0x95c13a7910f44ac0, 0xdb44062d41e6dc09, 0xb0575eb712b01ad0, 0xf312c9346d22469d, 0x19ee50c433af81d9, 0x31d17176658aa25d], [0x1ac8d9c0e6f3f2f0, 0x2b8565f950fe9db6, 0xf940bda1088630f1, 0xb85ad36e93e66612, 0x76333ec0f4da546a, 0x2bf6b9485121d756, 0x3166b958775bc17e, 0x3af0299f6e75d43a, 0x4fb19622a763495d, 0x68006b7180ce9f0c, 0x14b5496bcbd32312, 0x662fa1127ed15b8f, 0x81f3f6327f640477, 0x832d82957dfb2e40, 0x695a3a4481e0ca57, 0xc70e98148cfd74a0], [0x538697d974e5b043, 0x6711b0d0caaae73e, 0x185829fcf649e362, 0xa9c210ed39b74009, 0xc1e26e567e3f782d, 0x22fcfeb331e5c998, 0x998c003afca8a525, 0xbba2bc5c400efa85, 0x280a801e9bd6625a, 0x4299db76c6e9df5a, 0xbc1194c83416f655, 0x4662ca2a1d5816b4, 0xa15eb97ba0f6244c, 0x890c05028f5ff76c, 0x6712f294e3d08e57, 0x5f8d74a42f6fc85d]),
        ([0xacb9cf9fd2a570df, 0xefb725cd619664f3, 0xea4bf216dfd13150, 0x47b133eef5c42d3e, 0xa1c09da38998cb80, 0x4df5f4a8ebcb1200, 0x51a6efbb6c0a9bba, 0x93e7605daf6ddc59, 0x26c340cdd8cf04ae, 0x885b13d2d6b97c44, 0xc3ac088d17c6405e, 0x472c577042a40dc8, 0x666ac88a6906ab68, 0x90a01965db9a6092, 0x869adcef46d8992e, 0xb39fe58d1d1dfe49], [0x4633acc96016d60f, 0x4c256abe36c138a4, 0xd64e5604b75b48a1, 0x65f982359667060c, 0x597a86640d709248, 0xd5a272e5e09f46eb, 0x3b84edf770c837ea, 0x7d917f7bc6e211a0, 0x616b2db62a527521, 0x00a074ef4ed3a8d1, 0x7aeed6af12c58309, 0x4c6552be651e1ca5, 0xd7846e536dcd11cc, 0xd3e0ed84aecbbccf, 0x2f821d3c7ac6450d, 0xa0df733e6687f211], [0x10b8b3cd04a9c5bf, 0x23500e1926d35ba4, 0xb0e09ab467eee491, 0xc38fb8c0c5af7892, 0x6b272be8c9924e2c, 0x76e33d2181a786f2, 0x84f402a0584d9157, 0x143a8e5f84612fd6, 0x4a8a556a730bad53, 0x83369c35e94852b1, 0x8068b4b453ad5394, 0xa1e5bf949dd60596, 0xc14e44accf3cbf7b, 0xd1cfbaae4597a858, 0x910fc0e23b88a2d0, 0x23e5521e34741292]),
        ([0x283da2c37a5bb777, 0x976cb84e4800ae9e, 0xa7bcee9f5e993811, 0x58b3098c99b9f557, 0x2b42611a34c0df18, 0xff074b2584d44ac4, 0x916a0b9aedff0776, 0xcdc4a66675194f64, 0x79740d27ab1665d7, 0x073e4d07a8eb7bd6, 0xcbada6a0cd24f4ec, 0x77c7c9e9b9bdab68, 0xcca2da50a9241885, 0x06e3acb31a8ccaf8, 0xf81184f95ddbb589, 0x79cf0607cb478aac], [0xea84727e10b07892, 0xe363bad923d83263, 0xe5357be9e7c5af18, 0x54ef7f9596885018, 0x5950a263faec571d, 0xc0c16b36c0eaa2d1, 0x4a26acd1fee4c01f, 0xae78c1bd4c7253d9, 0x9543f3e3afa16656, 0x901715a354a1552c, 0xf399f3ddf22b18b0, 0x9001f9094b3540c8, 0x825867c731cf194d, 0xbfe389a3d074f080, 0x128e58f7476ed0d1, 0xb18ed7e488b66e13], [0xe0eeecad89d15e6c, 0x9de1a9cf60ce0e75, 0x69418d5b35196dfd, 0x164a7c429054433b, 0xa50bee9e892c05b0, 0x08a4d864629432d1, 0x4aad16b1e786f29f, 0xdb7624d53955d200, 0x31ec873a703e4b17, 0x348db30ff18396d5, 0x684e3a42a96b2c1a, 0x2ff92e39625b81a9, 0x46446abba642cbd0, 0xc060548e92bf92a1, 0x83144fd026e8643d, 0x8815acdb97e0101a]),
        ];
        for (a, b, r) in cases {
            assert_eq!(super::mont_mul(&a, &b, &n, n0inv), r);
        }
    }

    #[test]
    fn rsa_against_reference() {
        let digest = [0x42u8; 20];
        let sig = super::rsa_sign_sha1(&digest);
        let hex: String = EXPECTED_SIG_42.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        let expected: Vec<u8> = (0..128)
            .map(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
            .collect();
        assert_eq!(sig.to_vec(), expected);
    }
}
