//! Fixed strong-name signing key for --resign-dotnet (embedded, not
//! secret: strong-name is an integrity identifier, not a security boundary).

/// RSA-1024 modulus, 16 little-endian u64 limbs.
pub const SN_N: [u64; 16] = [
    0x1ac8d9c0e6f3f2f1, 0x2b8565f950fe9db6, 0xf940bda1088630f1, 0xb85ad36e93e66612,
    0x76333ec0f4da546a, 0x2bf6b9485121d756, 0x3166b958775bc17e, 0x3af0299f6e75d43a,
    0x4fb19622a763495d, 0x68006b7180ce9f0c, 0x14b5496bcbd32312, 0x662fa1127ed15b8f,
    0x81f3f6327f640477, 0x832d82957dfb2e40, 0x695a3a4481e0ca57, 0xc70e98148cfd74a0,
];

/// Private exponent, 16 little-endian u64 limbs.
pub const SN_D: [u64; 16] = [
    0x49d99895b45e59c9, 0x03e97f706ede527e, 0x9b02bf61eda40810, 0x6aec8de6c1ccc156,
    0x8847663e64bb13dc, 0x6a914caaac17d951, 0xba04ce7703feb75c, 0x60f498fea99d474f,
    0xfb756380f4cd3e32, 0x2f13c2322c8e49ed, 0xf63ae444058584c7, 0x3554ad6b893e41c5,
    0x6e632706f79732e2, 0x36358b4993438c59, 0xf172a0e78bef7d00, 0x00818f5e2d021775,
];

pub const SN_E: u32 = 65537;
pub const SN_BITS: u32 = 1024;
