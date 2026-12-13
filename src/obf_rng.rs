//! Process-global seedable RNG for reproducible builds (`--seed N`).
//!
//! Every random choice in the obfuscation pipeline (identifier names, keys,
//! salts, junk bytes) draws from this RNG. Unseeded it delegates to
//! `rand::thread_rng()` (identical behavior to before); after `set_seed`
//! all draws come from a deterministic StdRng stream, so the same input +
//! flags + seed reproduce the same output bytes.

use rand::rngs::StdRng;
use rand::{RngCore, SeedableRng};
use std::sync::Mutex;

static SEEDED: Mutex<Option<StdRng>> = Mutex::new(None);
static DRAWS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Number of RNG draws since process start (diagnostic for --seed desync
/// hunts: log it at pass boundaries and diff two runs).
pub fn draw_count() -> u64 {
    DRAWS.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_seed(seed: u64) {
    *SEEDED.lock().unwrap() = Some(StdRng::seed_from_u64(seed));
}

/// True when --seed put the pipeline in reproducible mode. Passes that mix
/// wall-clock time into their output (timestamps, time-seeded junk) must
/// consult this and use a fixed/time-free source instead.
pub fn is_seeded() -> bool {
    SEEDED.lock().unwrap().is_some()
}

/// Parse a --seed value: decimal/hex u64, or any string (FNV-1a folded to
/// 64 bits) so words work as seeds too.
pub fn parse_seed(s: &str) -> u64 {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        if let Ok(v) = u64::from_str_radix(h, 16) {
            return v;
        }
    }
    if let Ok(v) = t.parse::<u64>() {
        return v;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in t.as_bytes() {
        h = (h ^ *b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

pub struct ObfRng;

impl RngCore for ObfRng {
    fn next_u32(&mut self) -> u32 {
        DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = SEEDED.lock().unwrap();
        match g.as_mut() {
            Some(r) => r.next_u32(),
            None => rand::thread_rng().next_u32(),
        }
    }
    fn next_u64(&mut self) -> u64 {
        DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = SEEDED.lock().unwrap();
        match g.as_mut() {
            Some(r) => r.next_u64(),
            None => rand::thread_rng().next_u64(),
        }
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        DRAWS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = SEEDED.lock().unwrap();
        match g.as_mut() {
            Some(r) => r.fill_bytes(dest),
            None => rand::thread_rng().fill_bytes(dest),
        }
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

pub fn rng() -> ObfRng {
    ObfRng
}
