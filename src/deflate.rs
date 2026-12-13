//! Minimal raw-DEFLATE encoder (RFC 1951, fixed-Huffman blocks + LZ77).
//! Produces the stream format System.IO.Compression.DeflateStream reads
//! (raw deflate, no zlib header/trailer). Deterministic greedy matcher with
//! a hash chain; quality is secondary to correctness and auditability.

const LEN_SYMS: usize = 29;
const DIST_SYMS: usize = 30;

/// length -> (symbol, extra_bits)
fn len_sym(l: usize) -> (usize, u32, u32) {
    // RFC 1951 3.2.5
    const BASE: [usize; LEN_SYMS] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
    const EXTRA: [u32; LEN_SYMS] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
    for s in (0..LEN_SYMS).rev() {
        if l >= BASE[s] {
            return (257 + s, (l - BASE[s]) as u32, EXTRA[s]);
        }
    }
    (257, 0, 0)
}

fn dist_sym(d: usize) -> (usize, u32, u32) {
    const BASE: [usize; DIST_SYMS] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577];
    const EXTRA: [u32; DIST_SYMS] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
    for s in (0..DIST_SYMS).rev() {
        if d >= BASE[s] {
            return (s, (d - BASE[s]) as u32, EXTRA[s]);
        }
    }
    (0, 0, 0)
}

struct BitWriter {
    out: Vec<u8>,
    bitbuf: u32,
    bitcnt: u32,
}

impl BitWriter {
    fn new() -> Self {
        BitWriter { out: Vec::new(), bitbuf: 0, bitcnt: 0 }
    }
    /// write `n` bits of `v`, LSB-first
    fn bits(&mut self, v: u32, n: u32) {
        self.bitbuf |= v << self.bitcnt;
        self.bitcnt += n;
        while self.bitcnt >= 8 {
            self.out.push((self.bitbuf & 0xFF) as u8);
            self.bitbuf >>= 8;
            self.bitcnt -= 8;
        }
    }
    fn finish(mut self) -> Vec<u8> {
        if self.bitcnt > 0 {
            self.out.push((self.bitbuf & 0xFF) as u8);
        }
        self.out
    }
}

/// fixed-Huffman literal/length code (RFC 1951 3.2.6) -> (code, bits)
fn fixed_lit(sym: usize) -> (u32, u32) {
    if sym < 144 {
        (0x30 + sym as u32, 8)
    } else if sym < 256 {
        (0x190 + (sym as u32 - 144), 9)
    } else if sym < 280 {
        (sym as u32 - 256, 7)
    } else {
        (0xC0 + (sym as u32 - 280), 8)
    }
}

/// fixed-Huffman distance code: 5-bit, bit-reversed
fn fixed_dist(sym: usize) -> (u32, u32) {
    ((sym as u32).reverse_bits() >> (32 - 5), 5)
}

const HASH_BITS: usize = 15;
const HASH_SIZE: usize = 1 << HASH_BITS;
const WINDOW: usize = 32768;
const MAX_CHAIN: usize = 32;
const MIN_MATCH: usize = 3;
const MAX_MATCH: usize = 258;

fn hash3(d: &[u8], i: usize) -> usize {
    let v = (d[i] as u32) | ((d[i + 1] as u32) << 8) | ((d[i + 2] as u32) << 16);
    (v.wrapping_mul(0x9E37_79B1) >> (32 - HASH_BITS)) as usize
}

/// Raw-deflate `data`. Always emits at least one block (empty input -> empty
/// stored block is avoided; an empty fixed block with just EOB is smaller).
pub fn deflate(data: &[u8]) -> Vec<u8> {
    let mut w = BitWriter::new();
    // one fixed-Huffman block, final
    w.bits(1, 1);
    w.bits(1, 2);
    let mut head = vec![usize::MAX; HASH_SIZE];
    let mut prev = vec![usize::MAX; data.len().max(1)];
    let mut i = 0usize;
    let n = data.len();
    while i < n {
        let mut best_len = 0usize;
        let mut best_dist = 0usize;
        if i + MIN_MATCH <= n {
            let h = hash3(data, i);
            let mut cand = head[h];
            let mut chain = 0;
            let limit = i.saturating_sub(WINDOW);
            while cand != usize::MAX && cand >= limit && chain < MAX_CHAIN {
                if data[cand + best_len] == data[i + best_len] || best_len == 0 {
                    let mut l = 0usize;
                    let max_l = MAX_MATCH.min(n - i);
                    while l < max_l && data[cand + l] == data[i + l] {
                        l += 1;
                    }
                    if l > best_len {
                        best_len = l;
                        best_dist = i - cand;
                        if l >= max_l {
                            break;
                        }
                    }
                }
                cand = prev[cand];
                chain += 1;
            }
        }
        if best_len >= MIN_MATCH {
            let (ls, lex, lb) = len_sym(best_len);
            let (code, bits) = fixed_lit(ls);
            w.bits(code.reverse_bits() >> (32 - bits), bits);
            if lb > 0 {
                w.bits(lex, lb);
            }
            let (ds, dex, db) = dist_sym(best_dist);
            let (dcode, dbits) = fixed_dist(ds);
            w.bits(dcode, dbits);
            if db > 0 {
                w.bits(dex, db);
            }
            // insert hash entries for the covered span
            let end = i + best_len;
            while i < end {
                if i + MIN_MATCH <= n {
                    let h = hash3(data, i);
                    prev[i] = head[h];
                    head[h] = i;
                }
                i += 1;
            }
        } else {
            let (code, bits) = fixed_lit(data[i] as usize);
            w.bits(code.reverse_bits() >> (32 - bits), bits);
            if i + MIN_MATCH <= n {
                let h = hash3(data, i);
                prev[i] = head[h];
                head[h] = i;
            }
            i += 1;
        }
    }
    let (code, bits) = fixed_lit(256); // end of block
    w.bits(code.reverse_bits() >> (32 - bits), bits);
    w.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inflate_zlib_raw(data: &[u8]) -> Vec<u8> {
        // reference-decode via python for roundtrip validation
        use std::io::Write;
        let mut child = std::process::Command::new("python")
            .arg("-c")
            .arg("import sys,zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read(), wbits=-15))")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(data).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "python inflate failed");
        out.stdout
    }

    #[test]
    fn roundtrip() {
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"a".to_vec(),
            b"hello world hello world hello world".to_vec(),
            (0..=255u8).cycle().take(100_000).collect(),
            vec![0u8; 70_000],
            b"abcabcabcabd".repeat(5000),
        ];
        for (k, case) in cases.iter().enumerate() {
            let comp = deflate(case);
            let back = inflate_zlib_raw(&comp);
            assert_eq!(&back, case, "case {k} mismatch (comp {} -> {})", case.len(), comp.len());
        }
    }

    #[test]
    fn compresses_repetitive() {
        let data = b"the quick brown fox jumps over the lazy dog. ".repeat(1000);
        let comp = deflate(&data);
        assert!(comp.len() < data.len() / 4, "{} !< {}", comp.len(), data.len() / 4);
    }
}
