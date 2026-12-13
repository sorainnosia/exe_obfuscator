//! The weave interpreter, emitted as real IL: `static void Wv.W(long[] a)`.
//!
//! Channel layout (single array, self-contained per crossing):
//!   a[0]              = fragment cell count N
//!   a[1 .. 1+N)       = fragment cells (op | operand<<8)
//!   a[C]   (C = 1+N)  = K   (input key)
//!   a[C+1]            = K'  (output key)
//!   a[C+2 ..)         = encoded inputs, then outputs (interpreter writes)
//!
//! Locals: 0 pc(i4) 1 sp(i4) 2 st(long[]) 3 loc(long[]) 4 cell(i8) 5 op(i4)
//!         6 operand(i4) 7 t0(i8) 8 bcN(i4) 9 chanBase(i4)

use super::asm::Asm;
use super::fragment::*;

// element-access opcodes (ECMA-335): ldelem.i4 = 0x94, ldelem.i8 = 0x96,
// ldelem.u1 = 0x91, ldelem.ref = 0x9A; stelem.i1 = 0x9C, stelem.i4 = 0x9E,
// stelem.i8 = 0x9F, stelem.ref = 0xA2. NOTE: 0x9E is stelem.i4 - using it
// for 64-bit stores silently truncates (a bug that took a day to find).
pub const LDELEM_I8: u8 = 0x96;
pub const STELEM_I8: u8 = 0x9F;
pub const LDELEM_I4: u8 = 0x94;
pub const STELEM_I4: u8 = 0x9E;

pub fn interp_sig() -> Vec<u8> {
    // static void W(object[] o) - ONE array: cells and int channel values are
    // boxed longs (the stitch can then keep the single array on the stack
    // with no buried-second-array problem); refs sit in the same array raw.
    vec![0x00, 0x01, 0x01, 0x1D, 0x1C] // (object[])
}

pub fn interp_localsig() -> Vec<u8> {
    vec![
        0x07, 12,
        0x08,             // 0 pc i4
        0x08,             // 1 sp i4
        0x1D, 0x0A,       // 2 st long[]
        0x1D, 0x0A,       // 3 loc long[]
        0x0A,             // 4 cell i8
        0x08,             // 5 op i4
        0x08,             // 6 operand i4
        0x1D, 0x1C,       // 7 rst object[]
        0x08,             // 8 bcN i4
        0x08,             // 9 chan i4
        0x1D, 0x05,       // 10 tags U1[]
        0x08,             // 11 spare
    ]
}

/// Fetch helpers emitted inline (boxed-long channel in an object[]):
///   LDCH dst_idx:  cell = (long)o[1 + pc]
fn emit_fetch(a: &mut super::asm::Asm, int64_tok: u32, dst: u16, pc: u16) {
    a.ldarg(0);
    a.ldloc(pc); a.ldc_i4(1); a.op(0x58);
    a.op(0x9A);                 // ldelem.ref
    a.tok(0xA5, int64_tok);     // unbox.any long
    a.stloc(dst);
}

/// channel long read: push (long)o[idx-expr built by caller on stack top]
fn emit_olong(a: &mut super::asm::Asm, int64_tok: u32) {
    a.op(0x9A);                 // ldelem.ref
    a.tok(0xA5, int64_tok);     // unbox.any long
}

pub fn emit_interp(int64_typeref: u32, object_typeref: u32, byte_typeref: u32) -> Vec<u8> {
    let _ = object_typeref;
    let mut a = Asm::new();
    let (pc, sp, st, loc, cell, op, operand, rst, bc_n, chan, tags) =
        (0u16, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);
    let ret_l = a.label();
    let loop_l = a.label();

    // bcN = (int)(long)o[0]; chan = 1 + bcN
    a.ldarg(0); a.ldc_i4(0); a.op(0x9A); a.tok(0xA5, int64_typeref); a.op(0x69); a.stloc(bc_n);
    a.ldloc(bc_n); a.ldc_i4(1); a.op(0x58); a.stloc(chan);
    a.ldc_i4(64); a.tok(0x8D, int64_typeref); a.stloc(st);
    a.ldc_i4(256); a.tok(0x8D, int64_typeref); a.stloc(loc);
    a.ldc_i4(64); a.tok(0x8D, object_typeref); a.stloc(rst);
    a.ldc_i4(64); a.tok(0x8D, byte_typeref); a.stloc(tags);
    a.ldc_i4(0); a.stloc(pc);
    a.ldc_i4(0); a.stloc(sp);

    a.at(loop_l);
    a.ldloc(pc); a.ldloc(bc_n); a.br_op(0x3C, ret_l);
    // cell = (long)o[1+pc]; pc++
    emit_fetch(&mut a, int64_typeref, cell, pc);
    a.ldloc(pc); a.ldc_i4(1); a.op(0x58); a.stloc(pc);
    a.ldloc(cell); a.ldc_i8(0xFF); a.op(0x5F); a.op(0x69); a.stloc(op);
    a.ldloc(cell); a.ldc_i4(8); a.op(0x64); a.op(0x69); a.stloc(operand);

    let cases: Vec<usize> = (0..=32).map(|_| a.label()).collect();
    a.ldloc(op);
    a.switch(&cases);

    // 0 HALT
    a.at(cases[0]);
    a.br(ret_l);

    // 1 LDC
    a.at(cases[1]);
    a.ldloc(tags); a.ldloc(sp); a.ldc_i4(0); a.op(0x9C);
    a.ldloc(st); a.ldloc(sp); a.ldloc(operand); a.op(0x6A); a.op(STELEM_I8);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x58); a.stloc(sp);
    a.br(loop_l);

    // 2 LDC_HI
    a.at(cases[2]);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
    a.ldc_i8(0xFFFF_FFFF); a.op(0x5F);
    a.ldloc(operand); a.op(0x6A); a.ldc_i4(32); a.op(0x62);
    a.op(0x60);
    a.op(STELEM_I8);
    a.br(loop_l);

    // 3 LDIN: st[sp] = (long)o[chan+2+s] ^ (long)o[chan]
    a.at(cases[3]);
    a.ldloc(tags); a.ldloc(sp); a.ldc_i4(0); a.op(0x9C);
    a.ldloc(st); a.ldloc(sp);
    a.ldarg(0); a.ldloc(chan); a.ldc_i4(2); a.op(0x58); a.ldloc(operand); a.op(0x58);
    emit_olong(&mut a, int64_typeref);
    a.ldarg(0); a.ldloc(chan);
    emit_olong(&mut a, int64_typeref);
    a.op(0x61);
    a.op(STELEM_I8);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x58); a.stloc(sp);
    a.br(loop_l);

    // 4 OUT: o[chan+2+s] = box(st[sp] ^ (long)o[chan+1])
    a.at(cases[4]);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.stloc(sp);
    a.ldarg(0); a.ldloc(chan); a.ldc_i4(2); a.op(0x58); a.ldloc(operand); a.op(0x58);
    a.ldloc(st); a.ldloc(sp); a.op(LDELEM_I8);
    a.ldarg(0); a.ldloc(chan); a.ldc_i4(1); a.op(0x58);
    emit_olong(&mut a, int64_typeref);
    a.op(0x61);
    a.tok(0x8C, int64_typeref); // box long
    a.op(0xA2);                 // stelem.ref
    a.br(loop_l);

    // 5 LDLOC
    a.at(cases[5]);
    a.ldloc(tags); a.ldloc(sp); a.ldloc(tags); a.ldloc(operand); a.op(0x91); a.op(0x9C);
    a.ldloc(st); a.ldloc(sp); a.ldloc(loc); a.ldloc(operand); a.op(LDELEM_I8); a.op(STELEM_I8);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x58); a.stloc(sp);
    a.br(loop_l);

    // 6 STLOC
    a.at(cases[6]);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.stloc(sp);
    a.ldloc(tags); a.ldloc(operand); a.ldloc(tags); a.ldloc(sp); a.op(0x91); a.op(0x9C);
    a.ldloc(loc); a.ldloc(operand); a.ldloc(st); a.ldloc(sp); a.op(LDELEM_I8); a.op(STELEM_I8);
    a.br(loop_l);

    let binop = |a: &mut Asm, ilop: u8, two_byte: bool, cmp: bool, shift: bool| {
        a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.stloc(sp);
        a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59);
        a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
        a.ldloc(st); a.ldloc(sp); a.op(LDELEM_I8);
        if shift { a.op(0x69) } // shift counts must be int32
        if two_byte { a.op2(ilop) } else { a.op(ilop) }
        if cmp { a.op(0x6A) }
        a.op(STELEM_I8);
        a.br(loop_l);
    };
    a.at(cases[7]);  binop(&mut a, 0x58, false, false, false);
    a.at(cases[8]);  binop(&mut a, 0x59, false, false, false);
    a.at(cases[9]);  binop(&mut a, 0x5A, false, false, false);
    a.at(cases[10]); binop(&mut a, 0x5F, false, false, false);
    a.at(cases[11]); binop(&mut a, 0x60, false, false, false);
    a.at(cases[12]); binop(&mut a, 0x61, false, false, false);
    a.at(cases[13]); binop(&mut a, 0x62, false, false, true);
    a.at(cases[14]); binop(&mut a, 0x63, false, false, true);
    a.at(cases[15]); binop(&mut a, 0x64, false, false, true);

    for (cid, ilop) in [(16usize, 0x65u8), (17, 0x66)] {
        a.at(cases[cid]);
        a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59);
        a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
        a.op(ilop);
        a.op(STELEM_I8);
        a.br(loop_l);
    }

    a.at(cases[18]); binop(&mut a, 0x01, true, true, false);
    a.at(cases[19]); binop(&mut a, 0x02, true, true, false);
    a.at(cases[20]); binop(&mut a, 0x03, true, true, false);
    a.at(cases[21]); binop(&mut a, 0x04, true, true, false);
    a.at(cases[22]); binop(&mut a, 0x05, true, true, false);

    a.at(cases[23]);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.stloc(sp);
    a.br(loop_l);
    a.at(cases[24]);
    a.ldloc(tags); a.ldloc(sp); a.ldloc(tags); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(0x91); a.op(0x9C);
    a.ldloc(rst); a.ldloc(sp); a.ldloc(rst); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(0x9A);
    a.op(0xA2);
    a.ldloc(st); a.ldloc(sp); a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
    a.op(STELEM_I8);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x58); a.stloc(sp);
    a.br(loop_l);

    a.at(cases[25]); binop(&mut a, 0x5B, false, false, false);
    a.at(cases[26]); binop(&mut a, 0x5C, false, false, false);
    a.at(cases[27]); binop(&mut a, 0x5D, false, false, false);
    a.at(cases[28]); binop(&mut a, 0x5E, false, false, false);

    a.at(cases[29]);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
    a.op(0x69); a.op(0x6A);
    a.op(STELEM_I8);
    a.br(loop_l);
    a.at(cases[30]);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59);
    a.ldloc(st); a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.op(LDELEM_I8);
    a.op(0x6D); a.op(0x6E);
    a.op(STELEM_I8);
    a.br(loop_l);

    // 31 LDO: push (ref)o[chan+2+operand]
    a.at(cases[31]);
    a.ldloc(tags); a.ldloc(sp); a.ldc_i4(1); a.op(0x9C);
    a.ldloc(rst); a.ldloc(sp); a.ldarg(0); a.ldloc(chan); a.ldc_i4(2); a.op(0x58);
    a.ldloc(operand); a.op(0x58);
    a.op(0x9A);
    a.op(0xA2);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x58); a.stloc(sp);
    a.br(loop_l);

    // 32 STO: o[chan+2+operand] = pop (ref)
    a.at(cases[32]);
    a.ldloc(sp); a.ldc_i4(1); a.op(0x59); a.stloc(sp);
    a.ldarg(0); a.ldloc(chan); a.ldc_i4(2); a.op(0x58); a.ldloc(operand); a.op(0x58);
    a.ldloc(rst); a.ldloc(sp); a.op(0x9A);
    a.op(0xA2);
    a.br(loop_l);

    a.at(ret_l);
    a.op(0x2A);
    a.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weave::ilwalk;

    #[test]
    fn interpreter_il_decodes_and_is_balanced() {
        let il = emit_interp(0x0100_0001, 0x0100_0002, 0x0100_0003);
        let ins = ilwalk::decode(&il).expect("interpreter IL must decode");
        assert_eq!(ins.last().unwrap().op, 0x2A);
        let offs: std::collections::HashSet<u32> = ins.iter().map(|i| i.offset).collect();
        let end = il.len() as u32;
        for i in &ins {
            match (&i.operand, i.op) {
                (ilwalk::Operand::I32(t), op) if ilwalk::is_cond_branch(op) || ilwalk::is_uncond_branch(op) => {
                    assert!(offs.contains(&(*t as u32)) || *t as u32 == end,
                        "branch to non-boundary {:#x} from {:#x}", t, i.offset);
                }
                (ilwalk::Operand::Switch(ts), _) => {
                    for t in ts { assert!(offs.contains(t), "switch target {:#x} not a boundary", t) }
                }
                _ => {}
            }
        }
    }

    #[test]
    fn sig_and_localsig_shapes() {
        assert_eq!(interp_sig(), vec![0x00, 0x01, 0x01, 0x1D, 0x1C]);
        let ls = interp_localsig();
        assert_eq!(ls[0], 0x07);
        assert_eq!(ls[1], 12);
    }
}
