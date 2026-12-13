// Splice-aware fragment compiler additions. The v1 compile_wide handles
// int-only straight-line regions. This module extends fragments with:
//   * typed eval-stack boundaries (stack_in / stack_out): ints ride the long
//     channel, refs ride the object channel
//   * ref locals/args: allocated in the object channel, accessed via
//     F_LDO/F_STO; the interpreter stack is tagged (int|ref) so refs flow
//     through fragments between splices
//   * channel slot maps the stitch needs to materialize arguments and
//     consume results around native splice instructions (call/newobj/ldstr/
//     ldsfld/stsfld)

use super::ilwalk::{IlInsn, Operand, VT};
use super::fragment::*;

/// Channel layout (long[] a), relative to the channel base C = 1+ncells:
///   a[C]   = K, a[C+1] = K'
///   inputs : [int live-ins (locals+args)][int stack-ins]
///   outputs: written at absolute slots starting after the input area:
///            [int live-out locals][int stack-outs]
/// Object channel o:
///   inputs : [ref stack-ins][ref live-in locals]
///   outputs: [ref live-out locals][ref stack-outs]  (after the input area)
#[derive(Debug, Clone)]
pub struct SpliceFrag {
    pub frag: Fragment,           // cells + int local_slots (as before)
    pub int_in: Vec<(bool, u16)>, // (is_arg, idx) - int live-ins
    pub int_stack_in: usize,      // count of int entry-stack values
    pub int_out_locals: Vec<u16>, // int live-out locals
    pub int_stack_out: usize,     // count of int exit-stack values
    pub ref_in_locals: Vec<u16>,  // ref live-in locals (o-slots, in order)
    pub ref_stack_in: usize,      // ref entry-stack values
    pub ref_out_locals: Vec<u16>, // ref live-out locals
    pub ref_stack_out: usize,     // ref exit-stack values
    pub n_int_in: usize,          // total int inputs (live-ins + stack-ins)
    pub n_ref_in: usize,          // total ref inputs
    pub exit_order: Vec<VT>,      // exit-stack types bottom-to-top (decode order)
}

/// Compile one fragment region with the generalized boundary contract.
/// `entry` / `exit` are the eval-stack types (bottom-to-top) at the region
/// boundaries. `local_vt` / `arg_vt` give value types for every slot.
pub fn compile_spliced(
    insns: &[IlInsn],
    live_in: (&[u16], &[u16]),
    live_out: (&[u16], &[u16]),
    entry: &[VT],
    exit: &[VT],
    local_vt: &dyn Fn(u16) -> VT,
    arg_vt: &dyn Fn(u16) -> VT,
) -> Option<SpliceFrag> {
    if insns.is_empty() { return None }

    // split live sets by channel
    let mut int_in: Vec<(bool, u16)> = Vec::new();
    let mut ref_in_locals: Vec<u16> = Vec::new();
    for &l in live_in.0 {
        match local_vt(l) { VT::Int => int_in.push((false, l)), VT::Ref => ref_in_locals.push(l), _ => return None }
    }
    for &a in live_in.1 {
        match arg_vt(a) { VT::Int => int_in.push((true, a)), VT::Ref => return None, _ => return None }
    }
    let mut int_out_locals: Vec<u16> = Vec::new();
    let mut ref_out_locals: Vec<u16> = Vec::new();
    let mut defs_l: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    let mut defs_a: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for i in insns {
        match i.op {
            0x0A..=0x0D => { defs_l.insert((i.op - 0x0A) as u16); }
            0x13 => match i.operand { Operand::ShortVar(v) => { defs_l.insert(v as u16); } _ => return None },
            0xFE0E => match i.operand { Operand::Var(v) => { defs_l.insert(v); } _ => return None },
            _ => {}
        }
    }
    for &l in live_out.0 {
        if !defs_l.contains(&l) { continue } // untouched slots keep their value
        match local_vt(l) { VT::Int => int_out_locals.push(l), VT::Ref => ref_out_locals.push(l), _ => return None }
    }
    // every ref local DEFINED in the fragment needs an out-area slot so
    // define-then-read works through the channel (live-out first - the
    // stitch write-back stores null for the dead ones, which is harmless);
    // GC safety forbids fragment-local ref storage in the int64 loc array
    let mut defined_refs: Vec<u16> = Vec::new();
    for &l in &defs_l {
        if ref_out_locals.contains(&l) { continue }
        if local_vt(l) == VT::Ref { defined_refs.push(l) }
    }
    ref_out_locals.extend(defined_refs);
    let _ = (defs_a, live_out.1); // arg write-back unsupported (starg not in whitelist)

    // entry/exit stack: split by channel (order within each channel preserved)
    let entry_ints = entry.iter().filter(|&&v| v == VT::Int).count();
    let entry_refs = entry.iter().filter(|&&v| v == VT::Ref).count();
    if entry.iter().any(|&v| v == VT::Other) || exit.iter().any(|&v| v == VT::Other) { return None }
    let exit_ints = exit.iter().filter(|&&v| v == VT::Int).count();
    let exit_refs = exit.iter().filter(|&&v| v == VT::Ref).count();

    let n_int_in = int_in.len() + entry_ints;
    let n_ref_in = ref_in_locals.len() + entry_refs;
    // ref-area base in the SAME chan+2-relative numbering space as LDIN/OUT:
    // refs start right after the int outputs
    let ref_base = (n_int_in + int_out_locals.len() + exit_ints) as u32;

    // --- compile the body on a typed virtual stack ---
    let mut local_slots: Vec<u16> = int_in.iter().map(|&(_, l)| l).collect();
    let loc_slot = |slots: &[u16], l: u16| -> Option<u8> {
        slots.iter().position(|&x| x == l).map(|p| p as u8)
    };
    let ref_slot = |refs: &[u16], l: u16| -> Option<u8> {
        refs.iter().position(|&x| x == l).map(|p| p as u8)
    };
    let mut olocals: Vec<u16> = ref_in_locals.clone();
    let mut cells: Vec<u64> = Vec::new();
    let cell = |cells: &mut Vec<u64>, op: u8, operand: u32| {
        cells.push(op as u64 | ((operand as u64) << 8));
    };
    let ldc = |cells: &mut Vec<u64>, v: i64| {
        let u = v as u64;
        let lo = u as u32;
        let sext = lo as i32 as i64 as u64;
        cell(cells, F_LDC, lo);
        if sext != u { cell(cells, F_LDC_HI, (u >> 32) as u32); }
    };
    // prologue: int live-ins -> loc slots
    for (slot, &(_, l)) in int_in.iter().enumerate() {
        cell(&mut cells, F_LDIN, slot as u32);
        cell(&mut cells, F_STLOC, slot as u32);
    }
    // prologue: entry-stack values pushed in order (ints via the input area,
    // refs via the object channel)
    {
        let int_base = int_in.len();
        let mut ii = 0usize;
        let mut ri = 0usize;
        for &v in entry {
            match v {
                VT::Int => { cell(&mut cells, F_LDIN, (int_base + ii) as u32); ii += 1; }
                VT::Ref => { cell(&mut cells, F_LDO, ref_base + ri as u32); ri += 1; }
                _ => return None,
            }
        }
    }
    // typed virtual stack for validation
    let mut vst: Vec<VT> = entry.to_vec();
    let mut oks = true;
    let mut ref_defined: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for i in insns {
        match i.op {
            0x00 => {}                                         // nop
            0x14 => { cell(&mut cells, F_LDO, 0); /* ldnull: o slot 0 reserved? no */ oks = false; }
            0x15 => { ldc(&mut cells, -1); vst.push(VT::Int); }
            0x16..=0x1E => { ldc(&mut cells, (i.op - 0x16) as i64); vst.push(VT::Int); }
            0x1F => match i.operand { Operand::I8(v) => { ldc(&mut cells, v as i64); vst.push(VT::Int); } _ => return None },
            0x20 => match i.operand { Operand::I32(v) => { ldc(&mut cells, v as i64); vst.push(VT::Int); } _ => return None },
            0x21 => match i.operand { Operand::I64(v) => { ldc(&mut cells, v); vst.push(VT::Int); } _ => return None },
            0x06..=0x09 | 0x11 | 0xFE0C => {
                let l = match i.op {
                    0x06..=0x09 => (i.op - 0x06) as u16,
                    0x11 => match i.operand { Operand::ShortVar(v) => v as u16, _ => return None },
                    _ => match i.operand { Operand::Var(v) => v, _ => return None },
                };
                match local_vt(l) {
                    VT::Int => {
                        if !local_slots.contains(&l) { local_slots.push(l) }
                        let s = loc_slot(&local_slots, l)?;
                        cell(&mut cells, F_LDLOC, s as u32);
                        vst.push(VT::Int);
                    }
                    VT::Ref => {
                        // defined earlier in this fragment -> the store went
                        // to the ref out area; live-in only -> input area
                        // (after the ref stack-ins)
                        if ref_defined.contains(&l) {
                            let k = ref_out_locals.iter().position(|&x| x == l)?;
                            cell(&mut cells, F_LDO, ref_base + n_ref_in as u32 + k as u32);
                        } else {
                            let k = ref_in_locals.iter().position(|&x| x == l)?;
                            cell(&mut cells, F_LDO, ref_base + entry_refs as u32 + k as u32);
                        }
                        vst.push(VT::Ref);
                    }
                    _ => return None,
                }
            }
            0x0A..=0x0D | 0x13 | 0xFE0E => {
                let l = match i.op {
                    0x0A..=0x0D => (i.op - 0x0A) as u16,
                    0x13 => match i.operand { Operand::ShortVar(v) => v as u16, _ => return None },
                    _ => match i.operand { Operand::Var(v) => v, _ => return None },
                };
                let top = vst.pop()?;
                match (local_vt(l), top) {
                    (VT::Int, VT::Int) => {
                        if !local_slots.contains(&l) { local_slots.push(l) }
                        let s = loc_slot(&local_slots, l)?;
                        cell(&mut cells, F_STLOC, s as u32);
                    }
                    (VT::Ref, VT::Ref) => {
                        // every defined ref local owns an out-area slot (see
                        // ref_out_locals construction above)
                        let k = ref_out_locals.iter().position(|&x| x == l)?;
                        ref_defined.insert(l);
                        cell(&mut cells, F_STO, ref_base + n_ref_in as u32 + k as u32);
                    }
                    _ => return None,
                }
            }
            0x02..=0x05 => {
                let a0 = (i.op - 0x02) as u16;
                match arg_vt(a0) {
                    VT::Int => {
                        let pos = int_in.iter().position(|&(is_a, x)| is_a && x == a0)?;
                        cell(&mut cells, F_LDIN, pos as u32);
                        vst.push(VT::Int);
                    }
                    _ => return None,
                }
            }
            0x0E | 0xFE09 => {
                let a0 = match i.operand { Operand::ShortVar(v) => v as u16, Operand::Var(v) => v, _ => return None };
                if arg_vt(a0) != VT::Int { return None }
                let pos = int_in.iter().position(|&(is_a, x)| is_a && x == a0)?;
                cell(&mut cells, F_LDIN, pos as u32);
                vst.push(VT::Int);
            }
            0x58 => { cell(&mut cells, F_ADD, 0); bin2(&mut vst)?; }
            0x59 => { cell(&mut cells, F_SUB, 0); bin2(&mut vst)?; }
            0x5A => { cell(&mut cells, F_MUL, 0); bin2(&mut vst)?; }
            0x5F => { cell(&mut cells, F_AND, 0); bin2(&mut vst)?; }
            0x60 => { cell(&mut cells, F_OR, 0); bin2(&mut vst)?; }
            0x61 => { cell(&mut cells, F_XOR, 0); bin2(&mut vst)?; }
            0x5B => { cell(&mut cells, F_DIV, 0); bin2(&mut vst)?; }
            0x5C => { cell(&mut cells, F_DIV_U, 0); bin2(&mut vst)?; }
            0x5D => { cell(&mut cells, F_REM, 0); bin2(&mut vst)?; }
            0x5E => { cell(&mut cells, F_REM_U, 0); bin2(&mut vst)?; }
            0x65 => { un1(&mut vst)?; cell(&mut cells, F_NEG, 0); }
            0x66 => { un1(&mut vst)?; cell(&mut cells, F_NOT, 0); }
            0x25 => { let v = *vst.last()?; vst.push(v); cell(&mut cells, F_DUP, 0); }
            0x26 => { vst.pop()?; cell(&mut cells, F_POP, 0); }
            0xFE01 => { cell(&mut cells, F_CEQ, 0); bin2(&mut vst)?; }
            0xFE02 => { cell(&mut cells, F_CGT, 0); bin2(&mut vst)?; }
            0xFE03 => { cell(&mut cells, F_CGT_U, 0); bin2(&mut vst)?; }
            0xFE04 => { cell(&mut cells, F_CLT, 0); bin2(&mut vst)?; }
            0xFE05 => { cell(&mut cells, F_CLT_U, 0); bin2(&mut vst)?; }
            0x69 => { cell(&mut cells, F_CONV_I4, 0); un1(&mut vst)?; }
            0x6D => { cell(&mut cells, F_CONV_U4, 0); un1(&mut vst)?; }
            0x6A | 0xD3 => {}
            _ => return None,
        }
    }
    if !oks { return None }
    if vst != exit.to_vec() { return None } // stack contract mismatch

    // epilogue: int live-out locals then exit-stack (any order; absolute slots)
    let out_base = n_int_in;
    let mut out_cursor = 0usize;
    for &l in &int_out_locals {
        let s = loc_slot(&local_slots, l)?;
        cell(&mut cells, F_LDLOC, s as u32);
        cell(&mut cells, F_OUT, (out_base + out_cursor) as u32);
        out_cursor += 1;
    }
    // exit stack: pop top-down; refs -> STO (o output area), ints -> OUT.
    // Ref output slots are chan2-based: the ref area starts at ref_base
    // (after the int in/out areas); inputs occupy [ref_base, +n_ref_in),
    // then ref live-out locals, then the exit-stack refs the stitch reads
    // at chan2 + ref_base + n_ref_in + ref_out_locals.len() + ri.
    let ref_out_base = ref_base + n_ref_in as u32 + ref_out_locals.len() as u32;
    let mut ref_out_cursor = 0usize;
    let mut int_stack_out_cells: Vec<u64> = Vec::new();
    for &v in exit.iter().rev() {
        match v {
            VT::Int => {
                let slot = out_base + out_cursor;
                out_cursor += 1;
                int_stack_out_cells.push((F_OUT as u64) | ((slot as u64) << 8));
            }
            VT::Ref => {
                let slot = ref_out_base + ref_out_cursor as u32;
                ref_out_cursor += 1;
                // pop ref into the o output area (interpreter: tag must be ref)
                cells.push((F_STO as u64) | ((slot as u64) << 8));
            }
            _ => return None,
        }
    }
    cells.extend(int_stack_out_cells.iter().rev());
    cell(&mut cells, F_HALT, 0);

    if cells.len() > 30_000 || local_slots.len() > 250 || olocals.len() > 250 { return None }
    Some(SpliceFrag {
        frag: Fragment { cells, local_slots, inputs: int_in.clone(), outputs: vec![] },
        exit_order: exit.to_vec(),
        int_in,
        int_stack_in: entry_ints,
        int_out_locals,
        int_stack_out: exit_ints,
        ref_in_locals,
        ref_stack_in: entry_refs,
        ref_out_locals,
        ref_stack_out: exit_refs,
        n_int_in,
        n_ref_in,
    })
}

fn bin2(vst: &mut Vec<VT>) -> Option<()> {
    let b = vst.pop()?;
    let a = vst.pop()?;
    if a != VT::Int || b != VT::Int { return None }
    vst.push(VT::Int);
    Some(())
}
fn un1(vst: &mut Vec<VT>) -> Option<()> {
    if vst.pop()? != VT::Int { return None }
    vst.push(VT::Int);
    Some(())
}

/// Simulator for the spliced fragment over the two channels. `objs` tracks
/// ref slots as opaque usize tags so tests can verify movement.
pub fn simulate_spliced(
    f: &SpliceFrag,
    key0: u64,
    callsite: u32,
    chan: &mut Vec<u64>,
    objs: &mut Vec<Option<usize>>,
    int_inputs: &[u64],
    ref_inputs: &[usize],
) -> Option<(Vec<u64>, Vec<usize>)> {
    use super::schedule::{mix64, GOLDEN};
    let k = mix64(key0 ^ (callsite as u64).wrapping_mul(GOLDEN));
    let k_out = mix64(k ^ super::fragment::OUT_KEY_TWEAK);
    // seed channels
    if chan.len() < f.n_int_in + f.int_out_locals.len() + f.int_stack_out {
        chan.resize(f.n_int_in + f.int_out_locals.len() + f.int_stack_out, 0);
    }
    let n_obj_out = f.ref_out_locals.len() + f.ref_stack_out;
    if objs.len() < f.n_ref_in + n_obj_out { objs.resize(f.n_ref_in + n_obj_out, None); }
    for (i, &v) in int_inputs.iter().enumerate() { chan[i] = v ^ k; }
    for (i, &v) in ref_inputs.iter().enumerate() { objs[i] = Some(v); }

    let mut locals = vec![0u64; f.frag.local_slots.len()];
    let mut olocals: Vec<usize> = vec![usize::MAX; 64];
    for (i, _) in f.ref_in_locals.iter().enumerate() {
        olocals[i] = objs[i].unwrap_or(usize::MAX);
    }
    let mut st: Vec<u64> = Vec::new();
    let mut rt: Vec<usize> = Vec::new();
    let mut tg: Vec<u8> = Vec::new();
    let mut pc = 0usize;
    let bc = &f.frag.cells;
    while pc < bc.len() {
        let c = bc[pc]; pc += 1;
        let op = (c & 0xFF) as u8;
        let operand = (c >> 8) as u32 as usize;
        macro_rules! pop { () => {{ let t = tg.pop()?; let v: u64 = if t == 0 { st.pop()? } else { rt.pop()? as u64 }; (t, v) }} }
        match op {
            F_HALT => break,
            F_LDC => { tg.push(0); st.push(operand as i32 as i64 as u64); }
            F_LDC_HI => { let t = st.pop()?; st.push(((operand as u64) << 32) | (t as u32 as u64)); }
            F_CONV_I4 => { let v = st.pop()?; st.push((v as i32) as i64 as u64); }
            F_CONV_U4 => { let v = st.pop()?; st.push(v as u32 as u64); }
            F_LDIN => { tg.push(0); st.push(*chan.get(operand)? ^ k); }
            F_OUT => { let (_, v) = pop!(); chan[operand] = v ^ k_out; }
            F_LDLOC => { let t = 0u8; tg.push(t); st.push(*locals.get(operand)?); let _ = t; }
            F_STLOC => { let (_, v) = pop!(); *locals.get_mut(operand)? = v; }
            F_LDO => {
                tg.push(1);
                let v = if operand < olocals.len() && olocals[operand] != usize::MAX {
                    olocals[operand]
                } else {
                    objs.get(operand)?.unwrap_or(usize::MAX)
                };
                rt.push(v);
            }
            F_STO => { let (t, v) = pop!(); if t != 1 { return None } objs[operand] = Some(v as usize); }
            F_POP => { pop!(); }
            F_DUP => { let t = *tg.last()?; tg.push(t); if t == 0 { let v = *st.last()?; st.push(v) } else { let v = *rt.last()?; rt.push(v) } }
            F_NEG => { let v = st.pop()?; st.push((v as i64).wrapping_neg() as u64); }
            F_NOT => { let v = st.pop()?; st.push(!v); }
            F_ADD | F_SUB | F_MUL | F_AND | F_OR | F_XOR | F_DIV | F_DIV_U | F_REM | F_REM_U
            | F_CEQ | F_CGT | F_CGT_U | F_CLT | F_CLT_U => {
                let b = st.pop()?; let a = st.pop()?;
                let r = match op {
                    F_ADD => a.wrapping_add(b), F_SUB => a.wrapping_sub(b), F_MUL => a.wrapping_mul(b),
                    F_AND => a & b, F_OR => a | b, F_XOR => a ^ b,
                    F_DIV => { if b == 0 { return None } (a as i64).wrapping_div(b as i64) as u64 },
                    F_DIV_U => { if b == 0 { return None } a / b },
                    F_REM => { if b == 0 { return None } (a as i64).wrapping_rem(b as i64) as u64 },
                    F_REM_U => { if b == 0 { return None } a % b },
                    F_CEQ => (a == b) as u64, F_CGT => ((a as i64) > (b as i64)) as u64,
                    F_CGT_U => (a > b) as u64, F_CLT => ((a as i64) < (b as i64)) as u64,
                    _ => (a < b) as u64,
                };
                st.push(r);
            }
            _ => return None,
        }
        if st.len() > 4096 { return None }
    }
    // outputs: int locals first then int stack-outs; refs similarly
    let mut int_outs: Vec<u64> = Vec::new();
    for j in 0..f.int_out_locals.len() + f.int_stack_out {
        int_outs.push(chan[f.n_int_in + j] ^ k_out);
    }
    let mut ref_outs: Vec<usize> = Vec::new();
    for j in 0..n_obj_out {
        ref_outs.push(objs[f.n_ref_in + j].unwrap_or(usize::MAX));
    }
    Some((int_outs, ref_outs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weave::ilwalk;

    fn kinds_int(_: u16) -> VT { VT::Int }

    #[test]
    fn spliced_int_region_with_stack_boundary() {
        // ldloc.0 ; ldc.i4 5 ; add   => exit stack [int]
        let code = [0x06u8, 0x1F, 0x05, 0x58];
        let ins = ilwalk::decode(&code).unwrap();
        let sf = compile_spliced(&ins, (&[0], &[]), (&[], &[]), &[], &[VT::Int],
            &kinds_int, &kinds_int).expect("compile");
        let mut chan = Vec::new();
        let mut objs = Vec::new();
        let (outs, refs) = simulate_spliced(&sf, 42, 1, &mut chan, &mut objs, &[10], &[]).unwrap();
        assert_eq!(outs, vec![15]);
        assert!(refs.is_empty());
    }

    #[test]
    fn spliced_ref_local_roundtrip() {
        // ldloc.0 (ref) ; pop-free: exit stack [ref]
        let code = [0x06u8];
        let ins = ilwalk::decode(&code).unwrap();
        let sf = compile_spliced(&ins, (&[0], &[]), (&[], &[]), &[], &[VT::Ref],
            &|_| VT::Ref, &kinds_int).expect("compile");
        let mut chan = Vec::new();
        let mut objs = Vec::new();
        let (outs, refs) = simulate_spliced(&sf, 7, 0, &mut chan, &mut objs, &[], &[99]).unwrap();
        assert!(outs.is_empty());
        assert_eq!(refs, vec![99]);
    }

    #[test]
    fn spliced_entry_stack_int() {
        // ldc.i4 1 ; add  => entry [int] exit [int]: +1
        let code = [0x17u8, 0x58];
        let ins = ilwalk::decode(&code).unwrap();
        let sf = compile_spliced(&ins, (&[], &[]), (&[], &[]), &[VT::Int], &[VT::Int],
            &kinds_int, &kinds_int).expect("compile");
        let mut chan = Vec::new();
        let mut objs = Vec::new();
        let (outs, _) = simulate_spliced(&sf, 3, 2, &mut chan, &mut objs, &[41], &[]).unwrap();
        assert_eq!(outs, vec![42]);
    }
}
// touch 1796635007

#[cfg(test)]
mod trace_tests {
    use super::*;
    use crate::weave::ilwalk;

    #[test]
    fn pre_call_fragment_with_arg_stack() {
        // ldloc.0 ; ldloc.1 ; ldc.i4.3   => exit [int,int,int] (call args)
        let code = [0x06u8, 0x07, 0x19];
        let ins = ilwalk::decode(&code).unwrap();
        let sf = compile_spliced(&ins, (&[0, 1], &[]), (&[], &[]), &[],
            &[VT::Int, VT::Int, VT::Int], &|_| VT::Int, &|_| VT::Int);
        assert!(sf.is_some(), "pre-call arg fragment must compile");
        let sf = sf.unwrap();
        assert_eq!(sf.int_stack_out, 3);
        let mut chan = Vec::new();
        let mut objs = Vec::new();
        let (outs, _) = simulate_spliced(&sf, 5, 0, &mut chan, &mut objs, &[7, 9], &[]).unwrap();
        assert_eq!(outs, vec![7, 9, 3]);
    }
}
