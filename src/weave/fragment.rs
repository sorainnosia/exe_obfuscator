//! Fragment compiler: turn a linear IL region (the B-partition between two
//! weave points) into weave bytecode, plus a Rust simulator used to prove
//! fragment semantics against direct evaluation before anything is injected.
//!
//! v1 fragment ISA (i4/i8 stack values; variable-length cells: slot ops are
//! [op][slot], constants are [op][4-byte LE]):
//!
//! ```text
//! 0 HALT              end of region; live-outs already stored to channel
//! 1 LDC   lo32        push sign-extended 32-bit constant
//! 2 LDC_HI lo32       REPLACE top: top = (top << 32) | lo   (i8 constants)
//! 3 LDIN  slot        push decoded channel input slot
//! 4 OUT   slot        pop -> channel output slot (encoded by the runtime)
//! 5 LDLOC slot        push local-slot (fragment-local storage)
//! 6 STLOC slot        pop -> local-slot
//! 7 ADD  8 SUB  9 MUL 10 AND 11 OR 12 XOR 13 SHL 14 SHR 15 SHR_U
//! 16 NEG 17 NOT
//! 18 CEQ 19 CGT 20 CGT_U 21 CLT 22 CLT_U
//! 23 POP
//! 24 DUP
//! ```
//!
//! Channel ABI (per crossing, stateless key K = mix64(key0 ^ cs*GOLDEN)):
//!   in:  ch[i]   = live_in[i]  ^ K          (i < n_in)
//!   out: ch[n_in + j] = live_out[j] ^ K'    (K' = mix64(K ^ 0x0UT))
//! The interpreter decodes inputs with K and encodes outputs with K'; the
//! stitch computes both keys inline. v1 keys are per-crossing stateless; the
//! chained rolling key arrives with the key-local in v1.1.

use super::ilwalk::{IlInsn, Operand};
use super::schedule::{mix64, GOLDEN};

pub const F_HALT: u8 = 0;
pub const F_LDC: u8 = 1;
pub const F_LDC_HI: u8 = 2;
pub const F_LDIN: u8 = 3;
pub const F_OUT: u8 = 4;
pub const F_LDLOC: u8 = 5;
pub const F_STLOC: u8 = 6;
pub const F_ADD: u8 = 7;
pub const F_SUB: u8 = 8;
pub const F_MUL: u8 = 9;
pub const F_AND: u8 = 10;
pub const F_OR: u8 = 11;
pub const F_XOR: u8 = 12;
pub const F_SHL: u8 = 13;
pub const F_SHR: u8 = 14;
pub const F_SHR_U: u8 = 15;
pub const F_NEG: u8 = 16;
pub const F_NOT: u8 = 17;
pub const F_CEQ: u8 = 18;
pub const F_CGT: u8 = 19;
pub const F_CGT_U: u8 = 20;
pub const F_CLT: u8 = 21;
pub const F_CLT_U: u8 = 22;
pub const F_POP: u8 = 23;
pub const F_DUP: u8 = 24;
pub const F_DIV: u8 = 25;
pub const F_DIV_U: u8 = 26;
pub const F_REM: u8 = 27;
pub const F_REM_U: u8 = 28;
pub const F_CONV_I4: u8 = 29;
pub const F_CONV_U4: u8 = 30;
pub const F_LDO: u8 = 31;
pub const F_STO: u8 = 32;

pub const OUT_KEY_TWEAK: u64 = 0x0A71_C0DE_0000_0001;

/// A compiled B-partition.
#[derive(Debug, Clone)]
pub struct Fragment {
    /// one u64 cell per instruction: op | (operand << 8); LDC/LDC_HI carry a
    /// 32-bit operand, slot ops an 8-bit slot
    pub cells: Vec<u64>,
    /// method local index -> fragment local slot (order = LDIN order for
    /// live-ins, then internal-only locals)
    pub local_slots: Vec<u16>,
    /// channel input layout: (is_arg, index) per input slot
    pub inputs: Vec<(bool, u16)>,
    /// channel output layout: (is_arg, index) per output slot
    pub outputs: Vec<(bool, u16)>,
}

/// Production fragment compiler: variable-length cells, i4/i8 exact.
pub fn compile_wide(
    insns: &[IlInsn],
    live_in: (&[u16], &[u16]),
    live_out: (&[u16], &[u16]),
) -> Option<Fragment> {
    if insns.is_empty() { return None }
    let mut inputs: Vec<(bool, u16)> = Vec::new();
    for &l in live_in.0 { inputs.push((false, l)) }
    for &a in live_in.1 { inputs.push((true, a)) }
    // channel outputs = values the region WRITES that are needed afterwards.
    // A live-out local/arg the region never stores keeps its value in the
    // real slot (the region's reads went through the channel; its absence of
    // writes leaves the slot untouched) - no write-back needed.
    let mut defs_l: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    let mut defs_a: std::collections::BTreeSet<u16> = std::collections::BTreeSet::new();
    for i in insns {
        match i.op {
            0x0A..=0x0D => { defs_l.insert((i.op - 0x0A) as u16); }
            0x13 => match i.operand { Operand::ShortVar(v) => { defs_l.insert(v as u16); } _ => return None },
            0xFE0E => match i.operand { Operand::Var(v) => { defs_l.insert(v); } _ => return None },
            0x10 => match i.operand { Operand::ShortVar(v) => { defs_a.insert(v as u16); } _ => return None },
            0xFE0B => match i.operand { Operand::Var(v) => { defs_a.insert(v); } _ => return None },
            _ => {}
        }
    }
    let mut outputs: Vec<(bool, u16)> = Vec::new();
    for &l in live_out.0 { if defs_l.contains(&l) { outputs.push((false, l)) } }
    for &a in live_out.1 { if defs_a.contains(&a) { outputs.push((true, a)) } }
    if outputs.iter().any(|&(is_arg, _)| is_arg) { return None } // no starg write-back in v1

    let mut local_slots: Vec<u16> = live_in.0.to_vec();
    let mut bc: Vec<u64> = Vec::new();
    let cell = |bc: &mut Vec<u64>, op: u8, operand: u32| {
        bc.push(op as u64 | ((operand as u64) << 8));
    };
    let ldc = |bc: &mut Vec<u64>, v: i64| {
        // i4 constants (and small i8) as one LDC; full i8 as LDC + LDC_HI
        let u = v as u64;
        let lo = u as u32;
        let sext = lo as i32 as i64 as u64;
        cell(bc, F_LDC, lo);
        if sext != u {
            cell(bc, F_LDC_HI, (u >> 32) as u32);
        }
    };
    // prologue
    for (slot, _) in live_in.0.iter().enumerate() {
        cell(&mut bc, F_LDIN, slot as u32);
        cell(&mut bc, F_STLOC, slot as u32);
    }
    let loc_slot = |slots: &[u16], l: u16| -> Option<u8> {
        slots.iter().position(|&x| x == l).map(|p| p as u8)
    };
    let arg_slot = |a: u16| -> Option<u8> {
        inputs.iter().position(|&(is_arg, i)| is_arg && i == a).map(|p| p as u8)
    };
    for i in insns {
        match i.op {
            0x00 => {}                  // nop: no cell, no semantics
            0x14 => ldc(&mut bc, 0),
            0x15 => ldc(&mut bc, -1),
            0x16..=0x1E => ldc(&mut bc, (i.op - 0x16) as i64),
            0x1F => match i.operand { Operand::I8(v) => ldc(&mut bc, v as i64), _ => return None },
            0x20 => match i.operand { Operand::I32(v) => ldc(&mut bc, v as i64), _ => return None },
            0x21 => match i.operand { Operand::I64(v) => ldc(&mut bc, v), _ => return None },
            0x06..=0x09 | 0x11 | 0xFE0C => {
                let l = match i.op {
                    0x06..=0x09 => (i.op - 0x06) as u16,
                    0x11 => match i.operand { Operand::ShortVar(v) => v as u16, _ => return None },
                    _ => match i.operand { Operand::Var(v) => v, _ => return None },
                };
                if !local_slots.contains(&l) { local_slots.push(l) }
                let s = loc_slot(&local_slots, l)?;
                cell(&mut bc, F_LDLOC, s as u32);
            }
            0x0A..=0x0D | 0x13 | 0xFE0E => {
                let l = match i.op {
                    0x0A..=0x0D => (i.op - 0x0A) as u16,
                    0x13 => match i.operand { Operand::ShortVar(v) => v as u16, _ => return None },
                    _ => match i.operand { Operand::Var(v) => v, _ => return None },
                };
                if !local_slots.contains(&l) { local_slots.push(l) }
                let s = loc_slot(&local_slots, l)?;
                cell(&mut bc, F_STLOC, s as u32);
            }
            0x02..=0x05 => {
                let s = arg_slot((i.op - 0x02) as u16)?;
                cell(&mut bc, F_LDIN, s as u32);
            }
            0x0E => match i.operand { Operand::ShortVar(a) => { let s = arg_slot(a as u16)?; cell(&mut bc, F_LDIN, s as u32); } _ => return None },
            0xFE09 => match i.operand { Operand::Var(a) => { let s = arg_slot(a)?; cell(&mut bc, F_LDIN, s as u32); } _ => return None },
            0x5B => cell(&mut bc, F_DIV, 0),
            0x5C => cell(&mut bc, F_DIV_U, 0),
            0x5D => cell(&mut bc, F_REM, 0),
            0x5E => cell(&mut bc, F_REM_U, 0),
            0x58 => cell(&mut bc, F_ADD, 0),
            0x59 => cell(&mut bc, F_SUB, 0),
            0x5A => cell(&mut bc, F_MUL, 0),
            0x5F => cell(&mut bc, F_AND, 0),
            0x60 => cell(&mut bc, F_OR, 0),
            0x61 => cell(&mut bc, F_XOR, 0),
            0x65 => cell(&mut bc, F_NEG, 0),
            0x66 => cell(&mut bc, F_NOT, 0),
            0x25 => cell(&mut bc, F_DUP, 0),
            0x26 => cell(&mut bc, F_POP, 0),
            0xFE01 => cell(&mut bc, F_CEQ, 0),
            0xFE02 => cell(&mut bc, F_CGT, 0),
            0xFE03 => cell(&mut bc, F_CGT_U, 0),
            0xFE04 => cell(&mut bc, F_CLT, 0),
            0xFE05 => cell(&mut bc, F_CLT_U, 0),
            0x69 => cell(&mut bc, F_CONV_I4, 0), // conv.i4 truncates - real op on 64-bit cells
            0x6D => cell(&mut bc, F_CONV_U4, 0), // conv.u4 zero-extends
            0xD3 => {}                  // conv.i: native int == 64-bit identity
            0x6A => {}                  // conv.i8: values already sign-extended
            op => {
                if std::env::var_os("EXEOBF_WDBG").is_some() {
                    eprintln!("[wdbg] fragment reject at op {:#06x} (offset {:#x})", op, i.offset);
                }
                return None;
            }
        }
    }
    for (j, &(is_arg, idx)) in outputs.iter().enumerate() {
        if is_arg { return None }
        let s = loc_slot(&local_slots, idx)?;
        cell(&mut bc, F_LDLOC, s as u32);
        cell(&mut bc, F_OUT, (inputs.len() + j) as u32);
    }
    cell(&mut bc, F_HALT, 0);
    if inputs.len() + outputs.len() > 250 || local_slots.len() > 250 || bc.len() > 60_000 { return None }
    Some(Fragment { cells: bc, local_slots, inputs, outputs })
}

/// Rust simulator of the weave runtime for one fragment: proves semantics
/// before any IL is emitted. `chan` holds encoded inputs; returns the channel
/// with encoded outputs filled in (inputs preserved).
pub fn simulate(f: &Fragment, key0: u64, callsite: u32, chan: &mut Vec<u64>) -> Option<()> {
    let k = mix64(key0 ^ (callsite as u64).wrapping_mul(GOLDEN));
    let k_out = mix64(k ^ OUT_KEY_TWEAK);
    let n_in = f.inputs.len();
    let mut locals = vec![0u64; f.local_slots.len()];
    let mut st: Vec<u64> = Vec::new();
    let mut pc = 0usize;
    let bc = &f.cells;
    while pc < bc.len() {
        let c = bc[pc];
        pc += 1;
        let op = (c & 0xFF) as u8;
        let operand = (c >> 8) as u32;
        match op {
            F_HALT => return Some(()),
            F_LDC => st.push(operand as i32 as i64 as u64),
            F_LDC_HI => {
                let t = st.pop()?;
                st.push(((operand as u64) << 32) | (t as u32 as u64));
            }
            F_CONV_I4 => { let v = st.pop()?; st.push((v as i32) as i64 as u64) }
            F_CONV_U4 => { let v = st.pop()?; st.push(v as u32 as u64) }
            F_LDIN => st.push(*chan.get(operand as usize)? ^ k),
            F_OUT => {
                let v = st.pop()?;
                let s = operand as usize;
                if s < n_in { return None }
                if chan.len() <= s { chan.resize(s + 1, 0) }
                chan[s] = v ^ k_out;
            }
            F_LDLOC => st.push(*locals.get(operand as usize)?),
            F_STLOC => { let v = st.pop()?; *locals.get_mut(operand as usize)? = v }
            F_POP => { st.pop()?; }
            F_DUP => { let v = *st.last()?; st.push(v) }
            F_NEG => { let a = st.pop()?; st.push((a as i64).wrapping_neg() as u64) }
            F_NOT => { let a = st.pop()?; st.push(!a) }
            F_ADD | F_SUB | F_MUL | F_AND | F_OR | F_XOR | F_SHL | F_SHR | F_SHR_U
            | F_CEQ | F_CGT | F_CGT_U | F_CLT | F_CLT_U
            | F_DIV | F_DIV_U | F_REM | F_REM_U => {
                let b = st.pop()?; let a = st.pop()?;
                let r = match op {
                    F_ADD => a.wrapping_add(b),
                    F_SUB => a.wrapping_sub(b),
                    F_MUL => a.wrapping_mul(b),
                    F_AND => a & b,
                    F_OR => a | b,
                    F_XOR => a ^ b,
                    F_SHL => a << (b & 63),
                    F_SHR => ((a as i64) >> (b & 63)) as u64,
                    F_SHR_U => a >> (b & 63),
                    F_DIV => { if b == 0 { return None } (a as i64).wrapping_div(b as i64) as u64 },
                    F_DIV_U => { if b == 0 { return None } a / b },
                    F_REM => { if b == 0 { return None } (a as i64).wrapping_rem(b as i64) as u64 },
                    F_REM_U => { if b == 0 { return None } a % b },
                    F_CEQ => (a == b) as u64,
                    F_CGT => ((a as i64) > (b as i64)) as u64,
                    F_CGT_U => (a > b) as u64,
                    F_CLT => ((a as i64) < (b as i64)) as u64,
                    _ => (a < b) as u64,
                };
                st.push(r);
            }
            _ => return None,
        }
        if st.len() > 4096 { return None }
    }
    None // ran off the end without HALT
}

/// Encode a value for the channel (stitch side).
pub fn chan_encode(key0: u64, callsite: u32, value: u64) -> u64 {
    value ^ mix64(key0 ^ (callsite as u64).wrapping_mul(GOLDEN))
}
pub fn chan_encode_out(key0: u64, callsite: u32, value: u64) -> u64 {
    let k = mix64(key0 ^ (callsite as u64).wrapping_mul(GOLDEN));
    value ^ mix64(k ^ OUT_KEY_TWEAK)
}
pub fn chan_decode_out(key0: u64, callsite: u32, enc: u64) -> u64 {
    chan_encode_out(key0, callsite, enc) // XOR involution
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weave::ilwalk;

    /// ldloc.0 ; ldc.i4 7 ; mul ; ldc.i4.s 3 ; add ; stloc.1 ; ldloc.1 ; ret-less
    /// region: a = a*7+3 stored to local 1, local 1 live-out
    #[test]
    fn fragment_roundtrip() {
        let code = [
            0x06u8,             // ldloc.0
            0x20, 7, 0, 0, 0,   // ldc.i4 7
            0x5A,               // mul
            0x1F, 0x03,         // ldc.i4.s 3
            0x58,               // add
            0x0B,               // stloc.1
            0x07,               // ldloc.1
            0x26,               // pop (keep stack balanced for the region)
        ];
        let ins = ilwalk::decode(&code).unwrap();
        let f = compile_wide(&ins, (&[0], &[]), (&[1], &[])).expect("compile");
        // channel: input slot0 = local0, output slot1 = local1
        let key0 = 0xABCDEF;
        let mut chan = vec![chan_encode(key0, 3, 11)]; // local0 = 11
        chan.push(0);
        simulate(&f, key0, 3, &mut chan).expect("simulate");
        let out = chan_decode_out(key0, 3, chan[1]);
        assert_eq!(out, 11 * 7 + 3);
    }

    #[test]
    fn i8_constants_exact() {
        let v: i64 = 0x1234_5678_9ABC_DEF0;
        let mut code = vec![0x21u8];
        code.extend_from_slice(&v.to_le_bytes());
        code.extend_from_slice(&[0x0A]); // stloc.0
        let ins = ilwalk::decode(&code).unwrap();
        let f = compile_wide(&ins, (&[], &[]), (&[0], &[])).expect("compile");
        let key0 = 42;
        let mut chan = vec![0u64];
        simulate(&f, key0, 0, &mut chan).unwrap();
        assert_eq!(chan_decode_out(key0, 0, chan[0]) as i64, v);
    }

    #[test]
    fn rejects_calls_and_branches() {
        // call token
        let code = [0x28u8, 1, 0, 0, 6];
        let ins = ilwalk::decode(&code).unwrap();
        assert!(compile_wide(&ins, (&[], &[]), (&[], &[])).is_none());
        // branch
        let code = [0x2Bu8, 0x00];
        let ins = ilwalk::decode(&code).unwrap();
        assert!(compile_wide(&ins, (&[], &[]), (&[], &[])).is_none());
    }

    #[test]
    fn arg_inputs() {
        // ldarg.0 ; ldarg.1 ; add ; stloc.0  (args 0,1 live-in; local 0 live-out)
        let code = [0x02u8, 0x03, 0x58, 0x0A];
        let ins = ilwalk::decode(&code).unwrap();
        let f = compile_wide(&ins, (&[], &[0, 1]), (&[0], &[])).expect("compile");
        let key0 = 7;
        let mut chan = vec![chan_encode(key0, 1, 30), chan_encode(key0, 1, 12), 0];
        simulate(&f, key0, 1, &mut chan).unwrap();
        assert_eq!(chan_decode_out(key0, 1, chan[2]), 42);
    }
}
