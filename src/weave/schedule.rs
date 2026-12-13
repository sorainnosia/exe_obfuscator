//! The weave key schedule. Every operation is expressible with the same three
//! primitives on every target (xor, 64-bit rotate, 64-bit multiply), which is
//! what makes the dual Rust/IL/native implementations provably identical.

/// splitmix64 finalizer - the KDF at the heart of the schedule.
#[inline]
pub fn mix64(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

pub const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// Per-method schedule: key0 plus one constant per planned crossing.
#[derive(Debug, Clone)]
pub struct KeySchedule {
    pub key0: u64,
    pub consts: Vec<u64>,
}

impl KeySchedule {
    /// `build_secret` is drawn from the seeded build RNG; `method_token` is
    /// the MethodDef token so every method weaves under a distinct schedule.
    pub fn new(build_secret: u64, method_token: u32, crossings: usize) -> Self {
        let key0 = mix64(build_secret ^ (method_token as u64).wrapping_mul(GOLDEN));
        let mut consts = Vec::with_capacity(crossings);
        let mut s = mix64(key0 ^ 0xC0FF_EE00_0000_0001);
        for _ in 0..crossings {
            consts.push(s);
            s = mix64(s);
        }
        KeySchedule { key0, consts }
    }

    /// Rotate amount for crossing i - data-dependent but deterministic.
    #[inline]
    pub fn rot_for(key: u64) -> u32 {
        ((mix64(key) & 63) | 1) as u32
    }

    /// Encode a live value for crossing i.
    #[inline]
    pub fn encode(key: u64, callsite: u32, value: u64) -> u64 {
        value ^ mix64(key ^ callsite as u64)
    }

    /// Decode is encode (XOR is an involution).
    #[inline]
    pub fn decode(key: u64, callsite: u32, enc: u64) -> u64 {
        Self::encode(key, callsite, enc)
    }

    /// Roll the key forward after crossing i carried `value` (the PLAINTEXT
    /// value - both sides of the channel know it after decode).
    #[inline]
    pub fn roll(&self, i: usize, key: u64, value: u64) -> u64 {
        key.rotate_left(Self::rot_for(key)) ^ mix64(value) ^ self.consts[i]
    }
}

// ---------------------------------------------------------------- IL emit ---
// ECMA-335 byte emitters for the runtime side of the schedule. Kept tiny and
// verified against the Rust semantics by the tests below (the test simulates
// the emitted IL for the mix function on random inputs).

/// IL for `static long Mix(long x)` - the splitmix64 finalizer:
///   z = x + GOLDEN; z = (z ^ z>>30) * C1; z = (z ^ z>>27) * C2; z ^ z>>31
pub fn emit_il_mix64() -> Vec<u8> {
    let mut il = Vec::with_capacity(48);
    // z = x + GOLDEN
    il.push(0x02); // ldarg.0
    il.extend_from_slice(&[0x21]); il.extend_from_slice(&GOLDEN.to_le_bytes()); // ldc.i8 GOLDEN
    il.push(0x58); // add
    // z = (z ^ z>>30) * C1
    for (shift, c) in [(30i8, 0xBF58_476D_1CE4_E5B9u64), (27, 0x94D0_49BB_1331_11EB)] {
        il.push(0x25); // dup
        il.push(0x1F); il.push(shift as u8); // ldc.i4.s shift
        il.push(0x64); // shr.un (int64: count mod 64)
        il.push(0x61); // xor
        il.extend_from_slice(&[0x21]); il.extend_from_slice(&c.to_le_bytes()); // ldc.i8 C
        il.push(0x5A); // mul
    }
    // z ^ z>>31
    il.push(0x25); // dup
    il.push(0x1F); il.push(31); // ldc.i4.s 31
    il.push(0x64); // shr.un
    il.push(0x61); // xor
    il.push(0x2A); // ret
    il
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_roundtrip() {
        let ks = KeySchedule::new(0xDEAD_BEEF, 0x0600_0042, 8);
        let mut key = ks.key0;
        for i in 0..8 {
            let v = mix64(i as u64 * 12345);
            let enc = KeySchedule::encode(key, i as u32, v);
            assert_eq!(KeySchedule::decode(key, i as u32, enc), v);
            assert_ne!(enc, v, "encoding must actually change the value");
            key = ks.roll(i, key, v);
        }
    }

    #[test]
    fn schedules_differ_per_method_and_secret() {
        let a = KeySchedule::new(1, 0x0600_0001, 4);
        let b = KeySchedule::new(1, 0x0600_0002, 4);
        let c = KeySchedule::new(2, 0x0600_0001, 4);
        assert_ne!(a.key0, b.key0);
        assert_ne!(a.key0, c.key0);
        assert_ne!(a.consts, b.consts);
    }

    #[test]
    fn schedule_deterministic() {
        let a = KeySchedule::new(42, 7, 6);
        let b = KeySchedule::new(42, 7, 6);
        assert_eq!(a.key0, b.key0);
        assert_eq!(a.consts, b.consts);
    }

    /// Simulate the emitted Mix IL and check it equals the Rust mix64.
    #[test]
    fn emitted_il_matches_rust_mix() {
        let il = emit_il_mix64();
        // expected opcode skeleton
        assert_eq!(il[0], 0x02);
        assert_eq!(*il.last().unwrap(), 0x2A);
        // stack-machine simulation of exactly this instruction sequence
        fn sim(il: &[u8], arg: u64) -> u64 {
            let mut st: Vec<u64> = Vec::new();
            let mut p = 0usize;
            while p < il.len() {
                match il[p] {
                    0x02 => { st.push(arg); p += 1 }
                    0x21 => { st.push(u64::from_le_bytes(il[p + 1..p + 9].try_into().unwrap())); p += 9 }
                    0x1F => { st.push((il[p + 1] as i8) as i64 as u64); p += 2 }
                    0x25 => { let v = *st.last().unwrap(); st.push(v); p += 1 }
                    0x58 => { let b = st.pop().unwrap(); let a = st.pop().unwrap(); st.push(a.wrapping_add(b)); p += 1 }
                    0x5A => { let b = st.pop().unwrap(); let a = st.pop().unwrap(); st.push(a.wrapping_mul(b)); p += 1 }
                    0x61 => { let b = st.pop().unwrap(); let a = st.pop().unwrap(); st.push(a ^ b); p += 1 }
                    0x64 => { let b = st.pop().unwrap(); let a = st.pop().unwrap(); st.push(a >> (b & 63)); p += 1 }
                    0x2A => break,
                    op => panic!("unexpected op {op:#x}"),
                }
            }
            st.pop().unwrap()
        }
        for x in [0u64, 1, 0xDEAD_BEEF, u64::MAX, 0x1234_5678_9ABC_DEF0] {
            assert_eq!(sim(&il, x), mix64(x), "IL/Rust mix divergence at {x:#x}");
        }
    }
}
