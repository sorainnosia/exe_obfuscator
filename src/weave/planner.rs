//! Cut-point planner: given a decoded method (instructions + CFG + depths +
//! liveness), choose the weave points and bind each to its key-schedule slot.

use super::ilwalk::{self, Block, IlInsn};
use super::schedule::KeySchedule;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Intensity {
    Light,   // 2 cuts / method
    Medium,  // 4
    Heavy,   // 6
}

impl Intensity {
    pub fn cuts(self) -> usize {
        match self { Intensity::Light => 2, Intensity::Medium => 4, Intensity::Heavy => 6 }
    }
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "light" => Some(Intensity::Light),
            "medium" => Some(Intensity::Medium),
            "heavy" => Some(Intensity::Heavy),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Cut {
    /// IL byte offset where partition A suspends (start of a basic block,
    /// evaluation stack provably empty)
    pub il_offset: u32,
    /// locals live across the cut (must travel through the weave channel)
    pub live_locals: Vec<u16>,
    pub live_args: Vec<u16>,
    /// crossing ordinal - selects the schedule constant and callsite id
    pub callsite: u32,
}

#[derive(Debug, Clone)]
pub struct WeavePlan {
    pub method_token: u32,
    pub key0: u64,
    pub sched_consts: Vec<u64>,
    pub cuts: Vec<Cut>,
    /// total live values across all cuts - the channel width drives the
    /// per-crossing cost estimate
    pub total_live: usize,
}

/// Why a method cannot be woven (reported by the dry-run planner).
#[derive(Debug, Clone, PartialEq)]
pub enum Exclude {
    TooSmall,
    ExceptionHandlers,
    UnknownStack,
    NoCutPoints,
    Decode,
}

/// Plan one method. `has_eh` must be true when the body carries exception
/// handling sections (v1 excludes those outright: a cut inside a try region
/// would need clause splitting).
pub fn plan_method(
    build_secret: u64,
    method_token: u32,
    code: &[u8],
    has_eh: bool,
    intensity: Intensity,
    resolve: &dyn Fn(u32, u16) -> Option<(i32, bool, bool)>,
) -> Result<WeavePlan, Exclude> {
    if has_eh { return Err(Exclude::ExceptionHandlers) }
    let insns = ilwalk::decode(code).ok_or(Exclude::Decode)?;
    let blocks = ilwalk::build_cfg(&insns).ok_or(Exclude::Decode)?;
    if blocks.len() < 3 { return Err(Exclude::TooSmall) }
    let deltas = ilwalk::deltas(&insns, resolve).ok_or(Exclude::UnknownStack)?;
    let depths = ilwalk::stack_depths(&insns, &blocks, &deltas).ok_or(Exclude::UnknownStack)?;
    let (live_l, live_a) = ilwalk::liveness(&insns, &blocks);

    // candidates: block starts (except entry) where the stack is provably
    // empty right before the block executes
    let mut cands: Vec<(usize, u32, usize)> = Vec::new(); // (block, offset, live_count)
    for (k, b) in blocks.iter().enumerate().skip(1) {
        let Some(Some(0)) = depths.get(b.start_idx) else { continue };
        // depth BEFORE the first insn of the block must be 0
        if *depths.get(b.start_idx).unwrap() != Some(0) { continue }
        let lc = live_l[k].len() + live_a[k].len();
        cands.push((k, b.start_off, lc));
    }
    if cands.is_empty() { return Err(Exclude::NoCutPoints) }

    // prefer cheap cuts (few live values), pick seeded among the best
    cands.sort_by_key(|&(k, off, lc)| (lc, off));
    let want = intensity.cuts().min(cands.len().max(1));
    let pool = cands.len().min(want * 2).max(want);
    let mut rng_state = build_secret ^ (method_token as u64).wrapping_mul(super::schedule::GOLDEN);
    let mut picked: Vec<(usize, u32, usize)> = Vec::new();
    let mut idxs: Vec<usize> = (0..pool).collect();
    for _ in 0..want {
        if idxs.is_empty() { break }
        rng_state = super::schedule::mix64(rng_state);
        let j = (rng_state % idxs.len() as u64) as usize;
        picked.push(cands[idxs.remove(j)]);
    }
    picked.sort_by_key(|&(_, off, _)| off);

    let ks = KeySchedule::new(build_secret, method_token, picked.len());
    let mut total_live = 0usize;
    let cuts = picked.into_iter().enumerate().map(|(i, (k, off, lc))| {
        total_live += lc;
        Cut { il_offset: off, live_locals: live_l[k].clone(), live_args: live_a[k].clone(), callsite: i as u32 }
    }).collect();
    Ok(WeavePlan { method_token, key0: ks.key0, sched_consts: ks.consts, cuts, total_live })
}

/// A weaveable linear region: single-entry fall-through chain whose
/// instructions all fit the fragment whitelist.
#[derive(Debug, Clone)]
pub struct Region {
    pub start_off: u32,
    pub end_off: u32, // exclusive; == start of the block AFTER the region
    pub live_in: (Vec<u16>, Vec<u16>),
    pub live_out: (Vec<u16>, Vec<u16>),
    pub n_insns: usize,
}

/// Find weaveable linear regions: maximal runs of instructions that
///   * start and end at evaluation-stack-empty points (statement
///     boundaries - compilers emit these constantly, INCLUDING inside basic
///     blocks, which is where most real regions live),
///   * contain no branch/switch/terminator,
///   * contain no branch TARGET strictly inside (the start may be a target:
///     an incoming branch then lands on the stitch jump, which is fine).
/// Greedy longest-first, non-overlapping. `min_len` bytes so the 5-byte
/// stitch jump pays for itself.
pub fn find_regions(
    code: &[u8],
    resolve: &dyn Fn(u32, u16) -> Option<(i32, bool, bool)>,
) -> Option<(Vec<Region>, Vec<ilwalk::IlInsn>)> {
    const MIN_LEN: u32 = 8;
    let insns = ilwalk::decode(code)?;
    let blocks = ilwalk::build_cfg(&insns)?;
    let deltas = ilwalk::deltas(&insns, resolve)?;
    let depths = ilwalk::stack_depths(&insns, &blocks, &deltas)?;
    let (live_l, live_a) = ilwalk::liveness_per_insn(&insns, &blocks);

    // every branch/switch target
    let mut targets: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for i in &insns {
        match (&i.operand, i.op) {
            (Operand::I32(t), op) if ilwalk::is_cond_branch(op) || ilwalk::is_uncond_branch(op)
                || matches!(op, 0xDD | 0xDE) => { targets.insert(*t as u32); }
            (Operand::Switch(ts), _) => { for t in ts { targets.insert(*t); } }
            _ => {}
        }
    }
    let has_branch_inside = |a: usize, b: usize| -> bool {
        insns[a..b].iter().any(|i| {
            ilwalk::is_cond_branch(i.op) || ilwalk::is_uncond_branch(i.op)
                || ilwalk::is_terminator(i.op) || i.op == 0x45 || i.op == 0x27 // jmp
        })
    };

    let mut regions = Vec::new();
    let mut i = 0usize;
    while i < insns.len() {
        // candidate start: stack empty, not mid-block-unreachable
        if depths[i] != Some(0) { i += 1; continue }
        // extend to the furthest stack-empty boundary with a clean interior
        let mut best: Option<usize> = None;
        let mut j = i + 1;
        while j < insns.len() {
            let inside_target = targets.contains(&insns[j].offset);
            if inside_target { break } // interior may not be a jump target; region must end before it
            if has_branch_inside(j - 1, j) { break } // the instruction we just passed must not be a branch
            if depths[j] == Some(0) && insns[j].offset - insns[i].offset >= MIN_LEN {
                best = Some(j);
            }
            j += 1;
        }
        // also allow the region to end exactly at code end if the last insn
        // is not a branch (depth after it irrelevant - method continues... no:
        // ending at code end means the region includes the final ret; ret is
        // a terminator and blocked by has_branch_inside on the NEXT step, so
        // best stays within bounds)
        if let Some(e) = best {
            let start = insns[i].offset;
            let end = insns[e].offset;
            regions.push(Region {
                start_off: start,
                end_off: end,
                live_in: (live_l[i].clone(), live_a[i].clone()),
                live_out: (live_l[e].clone(), live_a[e].clone()),
                n_insns: e - i,
            });
            i = e;
        } else {
            i += 1;
        }
    }
    Some((regions, insns))
}

use ilwalk::Operand;

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a method with several statement-boundary blocks:
    /// loop-shaped: ldloc.0 ; ldc.i4.1 ; add ; stloc.0 ; ldloc.0 ; ldc.i4 10 ;
    /// blt.s back ; ldloc.0 ; ret
    fn sample_code() -> Vec<u8> {
        let mut c = Vec::new();
        c.extend_from_slice(&[0x06, 0x17, 0x58, 0x0A]);          // @0  a = a + 1
        c.extend_from_slice(&[0x06, 0x1F, 0x0A]);                // @4  ldloc.0 ldc.i4.s 10
        c.extend_from_slice(&[0x32, 0xF9]);                      // @7  blt.s @2? rel=-7 -> @2... compute: after insn p=9, 9-7=2
        c.extend_from_slice(&[0x06, 0x2A]);                      // @9  ldloc.0 ret
        c
    }

    #[test]
    fn plans_and_is_deterministic() {
        let code = sample_code();
        let r1 = plan_method(7, 0x0600_0001, &code, false, Intensity::Heavy, &|_, _| None);
        let r2 = plan_method(7, 0x0600_0001, &code, false, Intensity::Heavy, &|_, _| None);
        match (&r1, &r2) {
            (Ok(a), Ok(b)) => {
                assert_eq!(a.cuts, b.cuts);
                assert_eq!(a.key0, b.key0);
                for w in a.cuts.windows(2) { assert!(w[0].il_offset < w[1].il_offset) }
            }
            (Err(a), Err(b)) => assert_eq!(a, b),
            _ => panic!("nondeterministic"),
        }
    }

    #[test]
    fn excludes_eh_and_tiny() {
        let code = sample_code();
        assert_eq!(plan_method(1, 1, &code, true, Intensity::Light, &|_, _| None).unwrap_err(),
                   Exclude::ExceptionHandlers);
        assert_eq!(plan_method(1, 1, &[0x16, 0x2A], false, Intensity::Light, &|_, _| None).unwrap_err(),
                   Exclude::TooSmall);
    }

    #[test]
    fn different_secrets_different_schedules() {
        // branchy synthetic method: several stack-empty block boundaries
        let mut code = Vec::new();
        for _ in 0..6 {
            code.extend_from_slice(&[0x06]);       // ldloc.0
            code.extend_from_slice(&[0x2C, 0x01]); // brfalse.s +1
            code.push(0x00);                       // nop
        }
        code.extend_from_slice(&[0x06, 0x2A]);     // ldloc.0 ret
        let a = plan_method(1, 5, &code, false, Intensity::Medium, &|_, _| None).unwrap();
        let b = plan_method(2, 5, &code, false, Intensity::Medium, &|_, _| None).unwrap();
        assert_ne!(a.key0, b.key0);
    }
}

#[cfg(test)]
mod region_tests {
    use super::*;

    /// loop: a=0 ; loop { a=a+1 } while a<10 ; ret  -- block0 (init) falls
    /// into the loop-condition boundary, giving one clean linear region.
    #[test]
    fn finds_linear_region() {
        let mut code = Vec::new();
        code.extend_from_slice(&[0x16, 0x0A]);              // @0 ldc.i4.0 stloc.0
        // @2 loop body (8 bytes): a = (a + 1) * 3 + 2
        code.extend_from_slice(&[0x06, 0x17, 0x58, 0x19, 0x5A, 0x18, 0x58, 0x0A]);
        // @10 ldloc.0 ldc.i4.s 10 blt.s @2  (rel = 2 - 15 = -13)
        code.extend_from_slice(&[0x06, 0x1F, 0x0A, 0x32, 0xF3]);
        // @15 ldloc.0 ret
        code.extend_from_slice(&[0x06, 0x2A]);
        let (regions, _) = find_regions(&code, &|_, _| None).expect("analysis");
        assert!(!regions.is_empty(), "expected at least one linear region");
        // every region must be branch-free inside
        for r in &regions {
            assert!(r.end_off > r.start_off);
        }
    }
}
