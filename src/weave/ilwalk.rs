//! ECMA-335 IL instruction walker, basic-block builder, evaluation-stack
//! depth analysis and locals/args liveness. Self-contained (no dependency on
//! dotnet.rs internals) so the same code drives the Phase-0 dry-run planner
//! and the Phase-1 rewriter.

/// One decoded instruction.
#[derive(Debug, Clone, PartialEq)]
pub struct IlInsn {
    /// byte offset from the start of the method's code
    pub offset: u32,
    /// opcode: single byte, or 0xFE00 | second byte
    pub op: u16,
    pub operand: Operand,
    /// total encoded length in bytes (opcode + operand)
    pub len: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Operand {
    None,
    I8(i8),
    I32(i32),
    I64(i64),
    R32(u32),
    R64(u64),
    /// metadata token or 4-byte immediate (call/callvirt/ldstr/...)
    Token(u32),
    /// 2-byte variable index (ldarg/ldloc long forms)
    Var(u16),
    /// 1-byte variable index (ldarg.s/ldloc.s/...)
    ShortVar(u8),
    /// switch: absolute target offsets (already resolved)
    Switch(Vec<u32>),
}

/// Decode one method body's code into instructions. Returns None on any
/// malformed encoding (caller excludes the method).
pub fn decode(code: &[u8]) -> Option<Vec<IlInsn>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < code.len() {
        let off = p as u32;
        let b0 = code[p];
        p += 1;
        let (op, operand): (u16, Operand) = if b0 == 0xFE {
            let b1 = *code.get(p)?;
            p += 1;
            let op = 0xFE00 | b1 as u16;
            let operand = match b1 {
                0x06 | 0x07 | 0x15 | 0x16 | 0x1C => { // ldftn/ldvirtftn/initobj/constrained./sizeof
                    let t = u32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    Operand::Token(t)
                }
                0x09..=0x0E => { // ldarg/ldarga/starg/ldloc/ldloca/stloc (long)
                    let v = u16::from_le_bytes(code.get(p..p + 2)?.try_into().ok()?);
                    p += 2;
                    Operand::Var(v)
                }
                0x12 => { // unaligned.
                    let v = *code.get(p)?;
                    p += 1;
                    Operand::I8(v as i8)
                }
                _ => Operand::None, // ceq/cgt/clt/localloc/volatile./tail./cpblk/...
            };
            (op, operand)
        } else {
            let operand = match b0 {
                0x0E..=0x13 => { // ldarg.s..stloc.s
                    let v = *code.get(p)?;
                    p += 1;
                    Operand::ShortVar(v)
                }
                0x1F => { // ldc.i4.s
                    let v = *code.get(p)? as i8;
                    p += 1;
                    Operand::I8(v)
                }
                0x20 => { // ldc.i4
                    let v = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    Operand::I32(v)
                }
                0x21 => { // ldc.i8
                    let v = i64::from_le_bytes(code.get(p..p + 8)?.try_into().ok()?);
                    p += 8;
                    Operand::I64(v)
                }
                0x22 => { // ldc.r4
                    let v = u32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    Operand::R32(v)
                }
                0x23 => { // ldc.r8
                    let v = u64::from_le_bytes(code.get(p..p + 8)?.try_into().ok()?);
                    p += 8;
                    Operand::R64(v)
                }
                0x2B..=0x37 => { // br.s .. blt.un.s (short branch)
                    let rel = *code.get(p)? as i8 as i32;
                    p += 1;
                    let t = (p as i32).wrapping_add(rel);
                    Operand::I32(t) // absolute target offset
                }
                0x38..=0x44 | 0xDD => { // br .. blt.un, leave (long branch)
                    let rel = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    let t = (p as i32).wrapping_add(rel);
                    Operand::I32(t)
                }
                0x45 => { // switch
                    let n = u32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?) as usize;
                    p += 4;
                    // validate against the remaining buffer BEFORE allocating:
                    // a corrupt/garbage body (earlier stage damage) can carry
                    // a bogus case count, and with_capacity(huge) aborts the
                    // whole process before the graceful None path runs
                    if n > code.len().saturating_sub(p) / 4 { return None }
                    let base = p + 4 * n;
                    let mut ts = Vec::with_capacity(n);
                    for i in 0..n {
                        let rel = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                        p += 4;
                        ts.push((base as i32).wrapping_add(rel) as u32);
                    }
                    Operand::Switch(ts)
                }
                0x27 | 0x28 | 0x29 | 0x6F | 0x70..=0x75 | 0x79 | 0x7B..=0x81
                | 0x8C | 0x8D | 0x8F | 0xA3..=0xA5 | 0xC2 | 0xC6 | 0xD0 => {
                    // metadata tokens
                    let t = u32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                    p += 4;
                    Operand::Token(t)
                }
                0xDE => { // leave.s
                    let rel = *code.get(p)? as i8 as i32;
                    p += 1;
                    Operand::I32((p as i32).wrapping_add(rel))
                }
                _ => Operand::None,
            };
            (b0 as u16, operand)
        };
        out.push(IlInsn { offset: off, op, operand, len: p as u32 - off });
    }
    Some(out)
}

pub fn is_cond_branch(op: u16) -> bool {
    matches!(op, 0x2C..=0x37 | 0x39..=0x44) // brfalse/true(.s), beq..blt.un(.s)
}
pub fn is_uncond_branch(op: u16) -> bool {
    matches!(op, 0x2B | 0x38) // br.s / br
}
pub fn is_terminator(op: u16) -> bool {
    matches!(op, 0x2A | 0x7A | 0xFE1A | 0xDD | 0xDE | 0xFE11) // ret throw rethrow leave(.s) endfilter
}

fn branch_target(i: &IlInsn) -> Option<u32> {
    match &i.operand {
        Operand::I32(t) if is_cond_branch(i.op) || is_uncond_branch(i.op) || matches!(i.op, 0xDD | 0xDE) => Some(*t as u32),
        _ => None,
    }
}

/// A basic block: instructions [start_idx, end_idx).
#[derive(Debug, Clone)]
pub struct Block {
    pub start_idx: usize,
    pub end_idx: usize,
    pub start_off: u32,
    pub succ: Vec<usize>, // successor block indices
    pub preds: Vec<usize>,
}

/// Build the CFG. Returns None if any branch target is not an instruction
/// boundary (corrupt or exotic body - caller excludes the method).
pub fn build_cfg(insns: &[IlInsn]) -> Option<Vec<Block>> {
    if insns.is_empty() { return None }
    let mut leaders: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    leaders.insert(0);
    for i in insns {
        if let Some(t) = branch_target(i) { leaders.insert(t); }
        if let Operand::Switch(ts) = &i.operand {
            for t in ts { leaders.insert(*t); }
        }
        if is_cond_branch(i.op) || is_uncond_branch(i.op) || is_terminator(i.op) || i.op == 0x45 {
            leaders.insert(i.offset + i.len);
        }
    }
    let off_to_idx: std::collections::HashMap<u32, usize> =
        insns.iter().enumerate().map(|(k, i)| (i.offset, k)).collect();
    let code_end = insns.last().map(|i| i.offset + i.len).unwrap_or(0);
    let mut lead_idx: Vec<usize> = Vec::new();
    for l in leaders {
        if l == code_end { continue } // trailing phantom leader
        lead_idx.push(*off_to_idx.get(&l)?);
    }
    lead_idx.sort_unstable();
    lead_idx.dedup();
    let mut blocks: Vec<Block> = Vec::with_capacity(lead_idx.len());
    for (k, &s) in lead_idx.iter().enumerate() {
        let e = lead_idx.get(k + 1).copied().unwrap_or(insns.len());
        blocks.push(Block {
            start_idx: s, end_idx: e,
            start_off: insns[s].offset,
            succ: Vec::new(), preds: Vec::new(),
        });
    }
    let off_to_block: std::collections::HashMap<u32, usize> =
        blocks.iter().enumerate().map(|(k, b)| (b.start_off, k)).collect();
    for k in 0..blocks.len() {
        let last = &insns[blocks[k].end_idx - 1];
        let mut succ: Vec<usize> = Vec::new();
        if let Some(t) = branch_target(last) {
            succ.push(*off_to_block.get(&t)?);
        }
        if let Operand::Switch(ts) = &last.operand {
            for t in ts { succ.push(*off_to_block.get(t)?); }
        }
        let falls = is_cond_branch(last.op) || (!is_uncond_branch(last.op) && !is_terminator(last.op) && last.op != 0x45);
        if falls && k + 1 < blocks.len() { succ.push(k + 1) }
        blocks[k].succ = succ;
    }
    let succs: Vec<Vec<usize>> = blocks.iter().map(|b| b.succ.clone()).collect();
    for (k, ss) in succs.iter().enumerate() {
        for &s in ss { blocks[s].preds.push(k); }
    }
    Some(blocks)
}

/// Static evaluation-stack delta for ops whose effect is fixed.
/// None = depends on a signature (calls) or is exotic -> caller resolves or
/// treats the region as unanalysable.
pub fn static_delta(op: u16) -> Option<i32> {
    Some(match op {
        0x00 | 0x01 => 0,                          // nop break
        0x02..=0x09 => 1,                          // ldarg.0-3 ldloc.0-3
        0x0E | 0x0F | 0x11 | 0x12 => 1,            // ldarg.s ldarga.s ldloc.s ldloca.s
        0x10 | 0x13 => -1,                         // starg.s stloc.s
        0x0A..=0x0D => -1,                         // stloc.0-3
        0x14..=0x23 => 1,                          // ldnull ldc.*
        0x25 => 1, 0x26 => -1,                     // dup pop
        0x2A => 0,                                 // ret (value handled by caller context)
        0x2B..=0x44 => 0,                          // branches (cond branches pop a value...)
        0x58..=0x61 => -1,                         // add..xor (binary)
        0x62..=0x64 => -1,                         // shl shr shr.un
        0x65 | 0x66 => 0,                          // neg not
        0x67..=0x6E | 0x76 | 0x82..=0x8B | 0xB3..=0xBA | 0xD1..=0xD5 => 0, // conv.*
        0x71 | 0x74 | 0x75 | 0x79 => 0,              // ldobj castclass isinst unbox
        0x72 => 1,                                 // ldstr pushes
        0x45 => -1,                                // switch pops the selector
        0xDC => 0,                                 // endfinally
        0xFE12 | 0xFE13 | 0xFE14 | 0xFE16 | 0xFE1E => 0, // unaligned./volatile./tail./constrained./readonly. prefixes
        0x7A => 0,                                 // throw (pops 1 but terminates)
        0x7B | 0x7C => 0,                          // ldfld ldflda (pop obj push val)
        0x7D => -2,                                // stfld
        0x7E | 0x7F => 1,                          // ldsfld ldsflda
        0x80 => -1,                                // stsfld
        0x81 => -1,                                // stobj
        0x8C => 0, 0x8D => 0,                      // box newarr
        0x8E => 0,                                 // ldlen
        0x8F => -1,                                // ldelema
        0x90..=0x9A => -1,                         // ldelem.*
        0x9B..=0xA2 => -3,                         // stelem.*
        0xA3 => -1, 0xA4 => -3,                    // ldelem stelem
        0xA5 => 0,                                 // unbox.any
        0xC3 => 0,                                 // ckfinite
        0x8C => 0,                                 // box (value -> ref: net 0)
        0xD0 => 1,                                 // ldtoken
        0xD6..=0xDC => -1,                         // add.ovf..
        0xDF => -1,                                // stind.i
        0xE0 => 0,                                 // conv.u
        0xFE01..=0xFE05 => -1,                     // ceq cgt cgt.un clt clt.un
        0xFE06 | 0xFE07 => 1,                      // ldftn ldvirtftn (ldvirtftn pops obj: net 0; resolved by caller)
        0xFE09 | 0xFE0A | 0xFE0C | 0xFE0D => 1,    // ldarg ldarga ldloc ldloca (long)
        0xFE0B | 0xFE0E => -1,                     // starg stloc (long)
        0xFE15 => -1,                              // initobj
        0xFE17 | 0xFE18 => -3,                     // cpblk initblk
        0xFE1C => 1,                               // sizeof
        0x46..=0x50 => 0,                          // ldind.*
        0x51..=0x57 => -1,                         // stind.*
        _ => return None,
    })
}

/// Per-instruction stack delta with call resolution. `resolve` maps a
/// call-family token to (params, has_this, returns_value); newobj pushes the
/// constructed object. Returns None when any instruction is unresolvable.
pub fn deltas(insns: &[IlInsn], resolve: &dyn Fn(u32, u16) -> Option<(i32, bool, bool)>)
    -> Option<Vec<i32>>
{
    let mut out = Vec::with_capacity(insns.len());
    for i in insns {
        let d = match i.op {
            0x28 | 0x6F => { // call / callvirt
                let Operand::Token(t) = i.operand else { return None };
                let (n, hasthis, ret) = resolve(t, i.op)?;
                let pops = n + if i.op == 0x6F || hasthis { 1 } else { 0 };
                ret as i32 - pops
            }
            0x73 => { // newobj
                let Operand::Token(t) = i.operand else { return None };
                let (n, _, _) = resolve(t, i.op)?;
                1 - n
            }
            0x29 => return None, // calli: stand-alone sig, skip method
            0x2C..=0x37 => -1,   // brfalse.s..blt.un.s pop 1 or 2
            0x39..=0x44 => -1,
            _ => static_delta(i.op)?,
        };
        // two-value conditional branches pop 2
        let d = match i.op {
            0x2E..=0x37 | 0x3B..=0x44 => -2,
            0xFE07 => 0, // ldvirtftn pops obj pushes fn ptr
            _ => d,
        };
        out.push(d);
    }
    Some(out)
}

/// Evaluation-stack depth BEFORE each instruction, entry depth 0. None when a
/// join disagrees or an unreachable/unknown region is found.
pub fn stack_depths(insns: &[IlInsn], blocks: &[Block], deltas: &[i32]) -> Option<Vec<Option<i32>>> {
    let n = blocks.len();
    let mut depth_in: Vec<Option<i32>> = vec![None; n];
    depth_in[0] = Some(0);
    // iterate to fixpoint (bounded)
    for _ in 0..(n * 4 + 8) {
        let mut changed = false;
        for k in 0..n {
            let Some(din) = depth_in[k] else { continue };
            let mut d = din;
            let mut exit_depth = Some(din);
            for idx in blocks[k].start_idx..blocks[k].end_idx {
                d += deltas[idx];
                if d < 0 { exit_depth = None; break }
            }
            let _ = exit_depth;
            for &s in &blocks[k].succ {
                let nd = if d < 0 { None } else { Some(d) };
                match (depth_in[s], nd) {
                    (None, Some(v)) => { depth_in[s] = Some(v); changed = true }
                    (Some(a), Some(v)) if a != v => return None, // inconsistent join
                    _ => {}
                }
            }
        }
        if !changed { break }
    }
    let mut out = vec![None; insns.len()];
    for k in 0..n {
        let Some(mut d) = depth_in[k] else { continue };
        for idx in blocks[k].start_idx..blocks[k].end_idx {
            out[idx] = Some(d);
            d += deltas[idx];
        }
    }
    Some(out)
}

/// Backward liveness of locals and args at every block start.
/// Returns (live_locals, live_args) per block, each a sorted index vec.
pub fn liveness(insns: &[IlInsn], blocks: &[Block])
    -> (Vec<Vec<u16>>, Vec<Vec<u16>>)
{
    use std::collections::BTreeSet;
    let n = blocks.len();
    let mut gen_l: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut kill_l: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut gen_a: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut kill_a: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let var_of = |i: &IlInsn, base: u16, short_base: u16, long_base: u16| -> Option<(u16, bool)> {
        // returns (index, is_store) for local/arg access forms
        match i.op {
            op if (base..base + 4).contains(&op) => Some(((op - base) as u16, false)),
            op if (base + 8..base + 12).contains(&op) => Some(((op - base - 8) as u16, true)),
            op if op == short_base => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None },
            op if op == short_base + 1 => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None }, // ldarga.s = use
            op if op == short_base + 2 => match i.operand { Operand::ShortVar(v) => Some((v as u16, true)), _ => None },
            op if op == long_base => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
            op if op == long_base + 1 => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
            op if op == long_base + 2 => match i.operand { Operand::Var(v) => Some((v, true)), _ => None },
            _ => None,
        }
    };
    for (k, b) in blocks.iter().enumerate() {
        for idx in b.start_idx..b.end_idx {
            let i = &insns[idx];
            // locals: ldloc.0-3 = 0x06.., stloc.0-3 = 0x0A.., ldloc.s 0x11, ldloca.s 0x12, stloc.s 0x13, long FE0C/FE0D/FE0E
            let loc = match i.op {
                0x06..=0x09 => Some(((i.op - 0x06) as u16, false)),
                0x0A..=0x0D => Some(((i.op - 0x0A) as u16, true)),
                0x11 | 0x12 => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None },
                0x13 => match i.operand { Operand::ShortVar(v) => Some((v as u16, true)), _ => None },
                0xFE0C | 0xFE0D => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
                0xFE0E => match i.operand { Operand::Var(v) => Some((v, true)), _ => None },
                _ => None,
            };
            if let Some((v, store)) = loc {
                if store { if !gen_l[k].contains(&v) { kill_l[k].insert(v); } }
                else if !kill_l[k].contains(&v) { gen_l[k].insert(v); } // load after store reads the stored value, not the block input
            }
            let arg = match i.op {
                0x02..=0x05 => Some(((i.op - 0x02) as u16, false)),
                0x0E | 0x0F => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None },
                0x10 => match i.operand { Operand::ShortVar(v) => Some((v as u16, true)), _ => None },
                0xFE09 | 0xFE0A => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
                0xFE0B => match i.operand { Operand::Var(v) => Some((v, true)), _ => None },
                _ => None,
            };
            if let Some((v, store)) = arg {
                if store { if !gen_a[k].contains(&v) { kill_a[k].insert(v); } }
                else if !kill_a[k].contains(&v) { gen_a[k].insert(v); }
            }
        }
        let _ = var_of; // (helper kept for clarity of the form mapping)
    }
    let mut live_in_l: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut live_in_a: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    for _ in 0..(n * 4 + 8) {
        let mut changed = false;
        for k in (0..n).rev() {
            let mut lo = BTreeSet::new();
            let mut ao = BTreeSet::new();
            for &s in &blocks[k].succ {
                lo.extend(live_in_l[s].iter().copied());
                ao.extend(live_in_a[s].iter().copied());
            }
            let li: BTreeSet<u16> = gen_l[k].union(&lo.difference(&kill_l[k]).copied().collect()).copied().collect();
            let ai: BTreeSet<u16> = gen_a[k].union(&ao.difference(&kill_a[k]).copied().collect()).copied().collect();
            if li != live_in_l[k] { live_in_l[k] = li; changed = true }
            if ai != live_in_a[k] { live_in_a[k] = ai; changed = true }
        }
        if !changed { break }
    }
    (
        live_in_l.into_iter().map(|s| s.into_iter().collect()).collect(),
        live_in_a.into_iter().map(|s| s.into_iter().collect()).collect(),
    )
}

/// Per-instruction liveness (locals, args) BEFORE each instruction. Built
/// from block-level live-out sets, walking each block backward.
pub fn liveness_per_insn(insns: &[IlInsn], blocks: &[Block])
    -> (Vec<Vec<u16>>, Vec<Vec<u16>>)
{
    use std::collections::BTreeSet;
    let n = blocks.len();
    let (live_in_l, live_in_a) = liveness(insns, blocks);
    // block live-out = union of successor live-in
    let mut out_l: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    let mut out_a: Vec<BTreeSet<u16>> = vec![BTreeSet::new(); n];
    for k in 0..n {
        for &s in &blocks[k].succ {
            out_l[k].extend(live_in_l[s].iter().copied());
            out_a[k].extend(live_in_a[s].iter().copied());
        }
    }
    let mut res_l = vec![Vec::new(); insns.len()];
    let mut res_a = vec![Vec::new(); insns.len()];
    let acc = |i: &IlInsn| -> (Option<(u16, bool)>, Option<(u16, bool)>) {
        let loc = match i.op {
            0x06..=0x09 => Some(((i.op - 0x06) as u16, false)),
            0x0A..=0x0D => Some(((i.op - 0x0A) as u16, true)),
            0x11 | 0x12 => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None },
            0x13 => match i.operand { Operand::ShortVar(v) => Some((v as u16, true)), _ => None },
            0xFE0C | 0xFE0D => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
            0xFE0E => match i.operand { Operand::Var(v) => Some((v, true)), _ => None },
            _ => None,
        };
        let arg = match i.op {
            0x02..=0x05 => Some(((i.op - 0x02) as u16, false)),
            0x0E | 0x0F => match i.operand { Operand::ShortVar(v) => Some((v as u16, false)), _ => None },
            0x10 => match i.operand { Operand::ShortVar(v) => Some((v as u16, true)), _ => None },
            0xFE09 | 0xFE0A => match i.operand { Operand::Var(v) => Some((v, false)), _ => None },
            0xFE0B => match i.operand { Operand::Var(v) => Some((v, true)), _ => None },
            _ => None,
        };
        (loc, arg)
    };
    for k in 0..n {
        let mut ll = out_l[k].clone();
        let mut la = out_a[k].clone();
        for idx in (blocks[k].start_idx..blocks[k].end_idx).rev() {
            let (loc, arg) = acc(&insns[idx]);
            if let Some((v, store)) = loc {
                if store { ll.remove(&v); } else { ll.insert(v); }
            }
            if let Some((v, store)) = arg {
                if store { la.remove(&v); } else { la.insert(v); }
            }
            // live INCLUDES this instruction's own uses: record after apply
            res_l[idx] = ll.iter().copied().collect();
            res_a[idx] = la.iter().copied().collect();
        }
    }
    (res_l, res_a)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(bytes: &[u8]) -> (Vec<IlInsn>, Vec<Block>) {
        let ins = decode(bytes).expect("decode");
        let cfg = build_cfg(&ins).expect("cfg");
        (ins, cfg)
    }

    #[test]
    fn decode_lengths_and_switch() {
        // ldc.i4.s 5 ; switch(+0,+3) ; nop ; nop ; nop ; ret
        let code = [
            0x1F, 0x05,                   // ldc.i4.s 5       @0
            0x45, 2, 0, 0, 0,             // switch (2)       @2
            0, 0, 0, 0, 3, 0, 0, 0,       // targets rel to @14
            0x00, 0x00, 0x00,             // nops @14,15,16
            0x2A,                         // ret @17
        ];
        let ins = decode(&code).unwrap();
        assert_eq!(ins[0].offset, 0);
        assert_eq!(ins[1].offset, 2);
        match &ins[1].operand {
            // switch base = end of the whole instruction: 2 + 5 + 8 = 15
            Operand::Switch(ts) => assert_eq!(ts, &vec![15u32, 18u32]),
            _ => panic!("switch operand"),
        }
        assert_eq!(*ins.last().unwrap(), IlInsn { offset: 18, op: 0x2A, operand: Operand::None, len: 1 });
    }

    #[test]
    fn cfg_diamond() {
        // ldloc.0 ; brtrue.s +2 ; ldc.i4.1 ; br.s +1 ; ldc.i4.2 ; ret
        let code = [0x06u8, 0x2D, 0x03, 0x17, 0x2B, 0x00, 0x18, 0x2A];
        let (ins, blocks) = body(&code);
        // triangle: entry branches to the join or to the middle arm
        assert_eq!(blocks.len(), 3);
        assert_eq!(blocks[0].succ.len(), 2);
        // both arms reach the ret block
        let ret_block = blocks.iter().position(|b| ins[b.end_idx - 1].op == 0x2A).unwrap();
        assert!(blocks[ret_block].preds.len() >= 2);
    }

    #[test]
    fn depths_and_liveness() {
        // .locals (int32 a, int32 b)
        // ldloc.0 ; ldc.i4.1 ; add ; stloc.1 ; ldloc.1 ; ret
        let code = [0x06u8, 0x17, 0x58, 0x0B, 0x07, 0x2A];
        let (ins, blocks) = body(&code);
        let deltas = deltas(&ins, &|_, _| None).unwrap();
        let d = stack_depths(&ins, &blocks, &deltas).unwrap();
        assert_eq!(d[0], Some(0));
        assert_eq!(d[1], Some(1));
        assert_eq!(d[2], Some(2));
        assert_eq!(d[3], Some(1));
        assert_eq!(d[4], Some(0));
        assert_eq!(d[5], Some(1));
        let (live_l, _) = liveness(&ins, &blocks);
        // at entry, local 0 is read before any store -> live; local 1 is not
        assert!(live_l[0].contains(&0));
        assert!(!live_l[0].contains(&1));
    }

    #[test]
    fn call_delta_resolution() {
        // ldc.i4.0 ; call int32 F(int32) ; stloc.0 ; ldloc.0 ; ret
        let code = [0x16u8, 0x28, 0x01, 0x00, 0x00, 0x06, 0x0A, 0x06, 0x2A];
        let (ins, blocks) = body(&code);
        let deltas = deltas(&ins, &|tok, op| {
            assert_eq!(tok, 0x0600_0001);
            assert_eq!(op, 0x28);
            Some((1, false, true)) // 1 param, static, returns value
        }).unwrap();
        let d = stack_depths(&ins, &blocks, &deltas).unwrap();
        assert_eq!(d[2], Some(1)); // before stloc.0: the call result is on the stack
        assert_eq!(d[3], Some(0)); // after stloc, before ldloc
        assert_eq!(d[4], Some(1)); // before ret: the loaded value
    }
}

/// Value type for the splice machinery: what channel a boundary value uses.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum VT { Int, Ref, Other }

/// Per-instruction evaluation-stack types BEFORE each instruction, for one
/// block's straight-line prefix. Seeds from the block's entry types (empty at
/// statement boundaries). `sig_ret` resolves call-family tokens to their
/// return kind. Returns None when an unsupported instruction is hit.
/// `call_info` maps a call-family token to (nparams, hasthis, return VT)
/// with None = void; `field_kind` maps a field token to its value VT.
pub fn stack_types(
    insns: &[IlInsn],
    local_kind: &dyn Fn(u16) -> VT,
    arg_kind: &dyn Fn(u16) -> VT,
    call_info: &dyn Fn(u32, u16) -> Option<(i32, bool, Option<VT>)>,
    field_kind: &dyn Fn(u32) -> Option<VT>,
    seed: &[VT],
) -> Option<Vec<Vec<VT>>> {
    let mut out: Vec<Vec<VT>> = Vec::with_capacity(insns.len());
    let mut st: Vec<VT> = seed.to_vec();
    for i in insns {
        out.push(st.clone());
        match i.op {
            0x00 => {}                                           // nop
            0x14 => st.push(VT::Ref),                          // ldnull
            0x15..=0x1E | 0x1F | 0x20 => st.push(VT::Int),     // ldc.i4 family
            0x21 => st.push(VT::Int),                          // ldc.i8
            0x02..=0x05 => st.push(arg_kind((i.op - 0x02) as u16)),
            0x0E | 0xFE09 => match i.operand {
                Operand::ShortVar(a) => st.push(arg_kind(a as u16)),
                Operand::Var(a) => st.push(arg_kind(a)),
                _ => return None,
            },
            0x0F | 0xFE0A => match i.operand {                 // ldarga
                Operand::ShortVar(a) => st.push(VT::Ref),
                Operand::Var(a) => st.push(VT::Ref),
                _ => return None,
            },
            0x06..=0x09 => st.push(local_kind((i.op - 0x06) as u16)),
            0x11 | 0xFE0C => match i.operand {
                Operand::ShortVar(l) => st.push(local_kind(l as u16)),
                Operand::Var(l) => st.push(local_kind(l)),
                _ => return None,
            },
            0x0A..=0x0D => {                                    // stloc.0-3
                let want = local_kind((i.op - 0x0A) as u16);
                let got = st.pop()?;
                if want != got && got != VT::Other && want != VT::Other { /* tolerate */ }
            }
            0x13 => match i.operand {                           // stloc.s
                Operand::ShortVar(l) => { st.pop()?; let _ = l; }
                _ => return None,
            },
            0xFE0E => match i.operand {                         // stloc (long)
                Operand::Var(_) => { st.pop()?; }
                _ => return None,
            },
            0x12 | 0xFE0D => st.push(VT::Ref),                 // ldloca
            0x72 => st.push(VT::Ref),                          // ldstr
            0x8C => { st.pop()?; st.push(VT::Ref); }            // box -> ref
            0x73 => {                                           // newobj
                let Operand::Token(t) = i.operand else { return None };
                let _ = call_info(t, i.op)?;
                st.push(VT::Ref);                               // constructed object
            }
            0x28 | 0x6F => {                                    // call / callvirt
                let Operand::Token(t) = i.operand else { return None };
                let (n, hasthis, ret) = call_info(t, i.op)?;
                let pops = n as usize + if i.op == 0x6F || hasthis { 1 } else { 0 };
                if st.len() < pops { return None }
                st.truncate(st.len() - pops);
                if let Some(r) = ret { st.push(r); }
            }
            0x7E | 0x7F => {                                    // ldsfld / ldsflda
                let Operand::Token(t) = i.operand else { return None };
                st.push(field_kind(t)?);
            }
            0x80 => {                                           // stsfld
                let Operand::Token(t) = i.operand else { return None };
                if field_kind(t)? != st.pop()? { /* type mismatch tolerated */ }
            }
            0x58..=0x66 | 0xD6..=0xDC => {                      // arithmetic/logic/unary
                st.pop()?;
                if !matches!(i.op, 0x65 | 0x66) { st.pop()?; }
                st.push(VT::Int);
            }
            0xFE01..=0xFE05 => { st.pop()?; st.pop()?; st.push(VT::Int); }
            0x25 => { let v = *st.last()?; st.push(v); }       // dup
            0x26 => { st.pop()?; }                             // pop
            0x69 | 0xD3 | 0x6A | 0xE0 => {}                    // conv identities
            0x6D => { let _ = st.pop()?; st.push(VT::Int); }   // conv.u4
            op => {
                if std::env::var_os("EXEOBF_WDBG").is_some() {
                    eprintln!("[wst] reject op {:#x}", op);
                }
                return None;
            },
        }
        if st.len() > 64 { return None }
    }
    Some(out)
}

