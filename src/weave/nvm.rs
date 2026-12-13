//! Native bytecode VM ("dotnet-vm parity" for execution weaving): woven
//! regions whose instructions ALL map to the bytecode subset are compiled to
//! fixed 16-byte entries and executed by an injected interpreter loop - the
//! region's logic never exists as native machine code, at rest OR decrypted
//! in memory. Regions with any unmapped instruction fall back to the
//! machine-code relocation weaving (nstitch's existing path).
//!
//! Entry layout (16 bytes): [op, b1, b2, b3, disp32, imm64]
//!   b1 = dst reg (low 6 bits) | size_log2 << 6        (sizes 1/2/4/8)
//!   b2 = src reg | op2 (contextual)
//!   b3 = src2 / idx reg (low 6) | scale_log2 << 6
//!   base byte 0xFF = no base (disp + idx*scale); idx 4 = none (r12 = 12).
//!
//! Register indices follow the x86-64 encoding (0-15 = rax..r15). The
//! interpreter executes the REAL instruction for each entry on scratch
//! registers, so flag semantics are exact; logical EFLAGS live in a memory
//! slot (restore-before / capture-after around flag-writing ops), which also
//! gives adc/sbb/inc/dec exact carry continuity from the region's input
//! flags. RF[4] (rsp - unusable by regions) doubles as the ALU-with-memory
//! temp.

#![allow(dead_code)]

pub const OP_NOP: u8 = 0;
pub const OP_RET: u8 = 1;
pub const OP_MOV_RI: u8 = 2;   // rf[dst] = imm (width sz: 4 zx, 2/1 mask)
pub const OP_MOV_RR: u8 = 3;   // rf[dst] = rf[src] (width sz: 4 zx, 2/1 merge)
pub const OP_MOV_MI: u8 = 4;   // [mem] = imm (sz in b1 high bits)
pub const OP_MOVZX_R: u8 = 5;  // rf[dst] = zx(rf[src] as sz)
pub const OP_MOVSX_R: u8 = 6;  // rf[dst] = sx(rf[src] as sz); sz 8 = plain mov
pub const OP_LEA: u8 = 7;      // rf[dst] = base + idx*scale + disp
pub const OP_LOAD: u8 = 8;     // rf[dst] = zx([mem]) (sz; 8 = plain qword)
pub const OP_STORE: u8 = 9;    // [mem] = rf[src] truncated to sz
pub const OP_ALU_R: u8 = 10;   // rf[dst] op2= rf[src2], width sz
pub const OP_ALU_I: u8 = 11;   // rf[dst] op2= imm64, width sz

pub const A_ADD: u8 = 0;
pub const A_OR: u8 = 1;
pub const A_ADC: u8 = 2;
pub const A_SBB: u8 = 3;
pub const A_AND: u8 = 4;
pub const A_SUB: u8 = 5;
pub const A_XOR: u8 = 6;
pub const A_CMP: u8 = 7;
pub const A_IMUL: u8 = 8;
pub const A_SHL: u8 = 9;
pub const A_SHR: u8 = 10;
pub const A_SAR: u8 = 11;
pub const A_TEST: u8 = 12;
pub const A_NEG: u8 = 13;
pub const A_NOT: u8 = 14;
pub const A_INC: u8 = 15;
pub const A_DEC: u8 = 16;

pub const ENTRY: usize = 16;
const NOBASE: u8 = 0xFF;
const NOIDX: u8 = 4;
const RFTMP: u8 = 4; // rsp slot doubles as the memory-ALU temp

fn slog(sz: u8) -> u8 { match sz { 1 => 0, 2 => 1, 4 => 2, _ => 3 } }

struct Dec {
    rex: u8,
    op: u8,
    has2: bool,
    op2: u8,
    sz: u8,
    md: u8,          // modrm md (3 = register-direct)
    reg: u8,         // modrm reg, REX.R applied
    rm: u8,          // modrm rm register-direct value, REX.B applied
    base: u8,        // memory base (NOBASE = none), REX.B applied
    index: u8,       // NOIDX = none (r12 = 12), REX.X applied
    scale: u8,
    disp: i32,
    has_mem: bool,
    imm: i64,
}

fn decode_insn(code: &[u8], at: usize) -> Option<(Dec, usize)> {
    let mut p = at;
    let mut rex = 0u8;
    let mut opsize = false;
    loop {
        let b = *code.get(p)?;
        match b {
            0x40..=0x4F => { rex = b; p += 1; }
            0x66 => { opsize = true; p += 1; }
            0xF0 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 | 0x67 => { p += 1; }
            _ => break,
        }
        if p - at > 15 { return None }
    }
    let mut d = Dec {
        rex, op: 0, has2: false, op2: 0,
        sz: if rex & 8 != 0 { 8 } else if opsize { 2 } else { 4 },
        md: 3, reg: 0, rm: 0, base: NOBASE, index: NOIDX, scale: 1,
        disp: 0, has_mem: false, imm: 0,
    };
    let mut op = *code.get(p)?;
    p += 1;
    if op == 0x0F {
        d.op2 = *code.get(p)?;
        d.has2 = true;
        p += 1;
    }
    d.op = op;
    let modrm_form = matches!(d.op, 0x01 | 0x03 | 0x09 | 0x0B | 0x21 | 0x23 | 0x29 | 0x2B
        | 0x31 | 0x33 | 0x39 | 0x3B | 0x69 | 0x6B | 0x80 | 0x81 | 0x83 | 0x84 | 0x85 | 0x88
        | 0x89 | 0x8A | 0x8B | 0x8D | 0xC1 | 0xC6 | 0xC7 | 0xD1 | 0xD3 | 0xF6 | 0xF7 | 0xFF)
        || (d.has2 && matches!(d.op2, 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF));
    if modrm_form {
        let m = *code.get(p)?;
        p += 1;
        d.md = m >> 6;
        d.reg = ((m >> 3) & 7) | ((rex & 4) << 1);
        let rm = m & 7;
        if d.md == 3 {
            d.rm = rm | ((rex & 1) << 3);
        } else if rm == 4 {
            let sib = *code.get(p)?;
            p += 1;
            d.scale = 1u8 << (sib >> 6);
            let ix = ((sib >> 3) & 7) | ((rex & 2) << 2);
            d.index = if ix == NOIDX { NOIDX } else { ix };
            let bs = (sib & 7) | ((rex & 1) << 3);
            if (sib & 7) == 5 && d.md == 0 {
                d.disp = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?);
                p += 4;
                d.base = NOBASE;
            } else {
                d.base = bs;
            }
            if d.md == 1 { d.disp = *code.get(p)? as i8 as i32; p += 1; }
            else if d.md == 2 { d.disp = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?); p += 4; }
            if d.base == NOIDX { return None } // rsp base can never appear; sanity
        } else if rm == 5 && d.md == 0 {
            return None; // rip-relative: planner excludes; belt and braces
        } else {
            d.base = rm | ((rex & 1) << 3);
            if d.md == 1 { d.disp = *code.get(p)? as i8 as i32; p += 1; }
            else if d.md == 2 { d.disp = i32::from_le_bytes(code.get(p..p + 4)?.try_into().ok()?); p += 4; }
        }
        if d.md != 3 { d.has_mem = true; }
    }
    let take = |p: usize, n: usize, signed: bool| -> Option<i64> {
        let b = code.get(p..p + n)?;
        Some(match (n, signed) {
            (1, true) => b[0] as i8 as i64,
            (2, true) => i16::from_le_bytes(b.try_into().ok()?) as i64,
            (4, true) => i32::from_le_bytes(b.try_into().ok()?) as i64,
            (1, false) => b[0] as i64,
            (2, false) => u16::from_le_bytes(b.try_into().ok()?) as i64,
            (4, false) => u32::from_le_bytes(b.try_into().ok()?) as i64,
            (8, _) => i64::from_le_bytes(b.try_into().ok()?),
            _ => return None,
        })
    };
    let alu_imm_n = if d.sz == 2 { 2 } else { 4 };
    match d.op {
        0x68 => { d.imm = take(p, 4, true)?; p += 4; }
        0x69 => { d.imm = take(p, 4, true)?; p += 4; }
        0x6B => { d.imm = take(p, 1, true)?; p += 1; }
        0xA8 => { d.imm = take(p, 1, false)?; p += 1; d.sz = 1; }
        0xA9 => { let n = if d.sz == 2 { 2 } else { 4 }; d.imm = take(p, n, false)?; p += n; }
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => {
            // r64 forms sign-extend imm32; r16 imm16 zero-extends into the op
            d.imm = take(p, alu_imm_n, d.sz == 4 || d.sz == 8)?;
            p += alu_imm_n;
        }
        0xC1 => { d.imm = take(p, 1, false)?; p += 1; }
        0xC6 => { d.imm = take(p, 1, false)?; p += 1; d.sz = 1; }
        0xC7 => { d.imm = take(p, alu_imm_n, d.sz == 4 || d.sz == 8)?; p += alu_imm_n; }
        0x81 => { d.imm = take(p, alu_imm_n, d.sz == 4 || d.sz == 8)?; p += alu_imm_n; }
        0x83 => { d.imm = take(p, 1, true)?; p += 1; }
        0x80 => { d.imm = take(p, 1, false)?; p += 1; d.sz = 1; }
        0xB8..=0xBF => {
            if rex & 8 != 0 { d.imm = take(p, 8, false)?; p += 8; }
            else { d.imm = take(p, alu_imm_n, false)?; p += alu_imm_n; }
        }
        _ => {}
    }
    Some((d, p))
}

fn e(op: u8, b1: u8, b2: u8, b3: u8, disp: i32, imm: i64) -> [u8; ENTRY] {
    let mut e = [0u8; ENTRY];
    e[0] = op; e[1] = b1; e[2] = b2; e[3] = b3;
    e[4..8].copy_from_slice(&disp.to_le_bytes());
    e[8..16].copy_from_slice(&imm.to_le_bytes());
    e
}

fn rb(reg: u8, sz: u8) -> u8 { reg | (slog(sz) << 6) }
fn mb(index: u8, scale: u8) -> u8 { (if index == NOIDX { NOIDX } else { index }) | (slog(scale) << 6) }

/// ALU with a memory operand, expanded through the RF temp:
///   [mem] op= r   ->  tmp=LOAD[mem]; tmp op= r; STORE[mem],tmp
///   r op= [mem]   ->  tmp=LOAD[mem]; r op= tmp
fn emit_alu(out: &mut Vec<u8>, d: &Dec, a: u8) -> Option<()> {
    let sz = d.sz;
    let mem_first = matches!(d.op, 0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39);
    if mem_first {
        // [mem] OP reg  ->  tmp = LOAD; tmp OP reg; STORE tmp
        out.extend_from_slice(&e(OP_LOAD, rb(RFTMP, sz), d.base, mb(d.index, d.scale), d.disp, 0));
        out.extend_from_slice(&e(OP_ALU_R, rb(RFTMP, sz), a, d.reg, 0, 0));
        if a != A_CMP && a != A_TEST {
            out.extend_from_slice(&e(OP_STORE, rb(RFTMP, sz), d.base, mb(d.index, d.scale), d.disp, 0));
        }
    } else {
        // reg OP [mem]  ->  tmp = LOAD; reg OP tmp
        out.extend_from_slice(&e(OP_LOAD, rb(RFTMP, sz), d.base, mb(d.index, d.scale), d.disp, 0));
        out.extend_from_slice(&e(OP_ALU_R, rb(d.reg, sz), a, RFTMP, 0, 0));
    }
    Some(())
}

/// Compile one linear region to bytecode. None = an instruction is outside
/// the VM subset; the caller falls back to machine-code weaving.
pub fn compile_region(code: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(code.len() * 2 + ENTRY);
    let mut p = 0usize;
    while p < code.len() {
        let (d, np) = decode_insn(code, p)?;
        if np <= p || np > code.len() { return None }
        // direction: 01/09/21/29/31/39 are (r/m OP reg) -> dst=rm; the 03-family is (reg OP r/m)
        let mem_first = matches!(d.op, 0x01 | 0x09 | 0x21 | 0x29 | 0x31 | 0x39);
        let alu_rr = |out: &mut Vec<u8>, a: u8| -> Option<()> {
            if d.has_mem { return emit_alu(out, &d, a) }
            let (dst, src) = if mem_first { (d.rm, d.reg) } else { (d.reg, d.rm) };
            out.extend_from_slice(&e(OP_ALU_R, rb(dst, d.sz), a, src, 0, 0));
            Some(())
        };
        match (d.op, if d.has2 { d.op2 } else { 0 }, d.has2) {
            (0x90, _, false) if d.rex == 0 && !d.has2 => out.extend_from_slice(&e(OP_NOP, 0, 0, 0, 0, 0)),
            (0x88, _, false) => {
                if d.has_mem { out.extend_from_slice(&e(OP_STORE, rb(d.reg, 1), d.base, mb(d.index, d.scale), d.disp, 0)) }
                else { out.extend_from_slice(&e(OP_MOV_RR, rb(d.rm, 1), d.reg, 0, 0, 0)) }
            }
            (0x89, _, false) => {
                if d.has_mem { out.extend_from_slice(&e(OP_STORE, rb(d.reg, d.sz), d.base, mb(d.index, d.scale), d.disp, 0)) }
                else { out.extend_from_slice(&e(OP_MOV_RR, rb(d.rm, d.sz), d.reg, 0, 0, 0)) }
            }
            (0x8A, _, false) => {
                if d.has_mem { out.extend_from_slice(&e(OP_LOAD, rb(d.reg, 1), d.base, mb(d.index, d.scale), d.disp, 0)) }
                else { out.extend_from_slice(&e(OP_MOV_RR, rb(d.reg, 1), d.rm, 0, 0, 0)) }
            }
            (0x8B, _, false) => {
                if d.has_mem { out.extend_from_slice(&e(OP_LOAD, rb(d.reg, d.sz), d.base, mb(d.index, d.scale), d.disp, 0)) }
                else { out.extend_from_slice(&e(OP_MOV_RR, rb(d.reg, d.sz), d.rm, 0, 0, 0)) }
            }
            (0xC7, _, false) => {
                if !d.has_mem { return None }
                out.extend_from_slice(&e(OP_MOV_MI, slog(d.sz) << 6, d.base, mb(d.index, d.scale), d.disp, d.imm));
            }
            (0xC6, _, false) => {
                if !d.has_mem { return None }
                out.extend_from_slice(&e(OP_MOV_MI, 0, d.base, mb(d.index, d.scale), d.disp, d.imm));
            }
            (0xB8..=0xBF, _, false) => {
                let dst = (d.op - 0xB8) | ((d.rex & 1) << 3);
                let sz = if d.rex & 8 != 0 { 8 } else { d.sz };
                out.extend_from_slice(&e(OP_MOV_RI, rb(dst, sz), 0, 0, 0, d.imm));
            }
            (0x8D, _, false) => {
                if !d.has_mem || (d.base == NOBASE && d.index == NOIDX) { return None }
                out.extend_from_slice(&e(OP_LEA, rb(d.reg, 8), d.base, mb(d.index, d.scale), d.disp, 0));
            }
            (0x0F, 0xB6, true) | (0x0F, 0xB7, true) => {
                let sz = if d.op2 == 0xB6 { 1 } else { 2 };
                if d.has_mem {
                    out.extend_from_slice(&e(OP_LOAD, rb(d.reg, sz), d.base, mb(d.index, d.scale), d.disp, 0));
                } else {
                    out.extend_from_slice(&e(OP_MOVZX_R, rb(d.reg, 8), d.rm, slog(sz), 0, 0));
                }
            }
            (0x0F, 0xBE, true) | (0x0F, 0xBF, true) => {
                let sz = if d.op2 == 0xBE { 1 } else { 2 };
                if d.has_mem {
                    out.extend_from_slice(&e(OP_LOAD, rb(RFTMP, sz), d.base, mb(d.index, d.scale), d.disp, 0));
                    out.extend_from_slice(&e(OP_MOVSX_R, rb(d.reg, 8), RFTMP, slog(sz), 0, 0));
                } else {
                    out.extend_from_slice(&e(OP_MOVSX_R, rb(d.reg, 8), d.rm, slog(sz), 0, 0));
                }
            }
            (0x01, _, false) => alu_rr(&mut out, A_ADD)?,
            (0x03, _, false) => alu_rr(&mut out, A_ADD)?,
            (0x09, _, false) => alu_rr(&mut out, A_OR)?,
            (0x0B, _, false) => alu_rr(&mut out, A_OR)?,
            (0x21, _, false) => alu_rr(&mut out, A_AND)?,
            (0x23, _, false) => alu_rr(&mut out, A_AND)?,
            (0x29, _, false) => alu_rr(&mut out, A_SUB)?,
            (0x2B, _, false) => alu_rr(&mut out, A_SUB)?,
            (0x31, _, false) => alu_rr(&mut out, A_XOR)?,
            (0x33, _, false) => alu_rr(&mut out, A_XOR)?,
            (0x39, _, false) => alu_rr(&mut out, A_CMP)?,
            (0x3B, _, false) => alu_rr(&mut out, A_CMP)?,
            (0x05, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_ADD, 0, 0, d.imm)),
            (0x0D, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_OR, 0, 0, d.imm)),
            (0x15, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_ADC, 0, 0, d.imm)),
            (0x1D, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_SBB, 0, 0, d.imm)),
            (0x25, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_AND, 0, 0, d.imm)),
            (0x2D, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_SUB, 0, 0, d.imm)),
            (0x35, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_XOR, 0, 0, d.imm)),
            (0x3D, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_CMP, 0, 0, d.imm)),
            (0xA8, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, 1), A_TEST, 0, 0, d.imm)),
            (0xA9, _, false) => out.extend_from_slice(&e(OP_ALU_I, rb(0, d.sz), A_TEST, 0, 0, d.imm)),
            (0x80, _, false) => {
                let a = match d.reg { 0 => A_ADD, 1 => A_OR, 2 => A_ADC, 3 => A_SBB, 4 => A_AND, 5 => A_SUB, 6 => A_XOR, 7 => A_CMP, _ => return None };
                if d.has_mem { return None }
                out.extend_from_slice(&e(OP_ALU_I, rb(d.rm, 1), a, 0, 0, d.imm));
            }
            (0x81, _, false) | (0x83, _, false) => {
                let a = match d.reg { 0 => A_ADD, 1 => A_OR, 2 => A_ADC, 3 => A_SBB, 4 => A_AND, 5 => A_SUB, 6 => A_XOR, 7 => A_CMP, _ => return None };
                if d.has_mem { return None } // mem,imm: rare in regions; fallback keeps it simple
                out.extend_from_slice(&e(OP_ALU_I, rb(d.rm, d.sz), a, 0, 0, d.imm));
            }
            (0x84, _, false) => {
                if d.has_mem { return None }
                out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, 1), A_TEST, d.reg, 0, 0));
            }
            (0x85, _, false) => {
                if d.has_mem { return None }
                out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, d.sz), A_TEST, d.reg, 0, 0));
            }
            (0xF6, _, false) => match d.reg {
                2 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, 1), A_NOT, 0, 0, 0)),
                3 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, 1), A_NEG, 0, 0, 0)),
                _ => return None,
            },
            (0xF7, _, false) => match d.reg {
                2 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, d.sz), A_NOT, 0, 0, 0)),
                3 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, d.sz), A_NEG, 0, 0, 0)),
                _ => return None,
            },
            (0x0F, 0xAF, true) => {
                if d.has_mem { return None }
                out.extend_from_slice(&e(OP_ALU_R, rb(d.reg, d.sz), A_IMUL, d.rm, 0, 0));
            }
            (0x69, _, false) | (0x6B, _, false) => {
                // imul r, r/m, imm - the SOURCE register rides in b3 (the
                // generic ALU_I has no operand slot for it)
                if d.has_mem { return None }
                out.extend_from_slice(&e(OP_ALU_I, rb(d.reg, d.sz), A_IMUL, d.rm, 0, d.imm));
            }
            (0xC1, _, false) | (0xD1, _, false) | (0xD3, _, false) => {
                let a = match d.reg { 4 => A_SHL, 5 => A_SHR, 7 => A_SAR, _ => return None };
                if d.has_mem { return None }
                let entry = if d.op == 0xC1 {
                    e(OP_ALU_I, rb(d.rm, d.sz), a, 0, 0, d.imm)
                } else if d.op == 0xD1 {
                    e(OP_ALU_I, rb(d.rm, d.sz), a, 0, 0, 1) // count 1
                } else {
                    e(OP_ALU_R, rb(d.rm, d.sz), a, 1, 0, 0) // count in cl
                };
                out.extend_from_slice(&entry);
            }
            (0xFF, _, false) => match d.reg {
                0 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, d.sz), A_INC, 0, 0, 0)),
                1 if !d.has_mem => out.extend_from_slice(&e(OP_ALU_R, rb(d.rm, d.sz), A_DEC, 0, 0, 0)),
                _ => return None,
            },
            _ => return None,
        }
        p = np;
    }
    out.extend_from_slice(&e(OP_RET, 0, 0, 0, 0, 0));
    Some(out)
}


#[cfg(test)]
mod tests {
    use super::*;

    fn entries(bc: &[u8]) -> Vec<[u8; ENTRY]> {
        assert!(bc.len() % ENTRY == 0, "bytecode length {} not a multiple of {}", bc.len(), ENTRY);
        bc.chunks(ENTRY).map(|c| { let mut e = [0u8; ENTRY]; e.copy_from_slice(c); e }).collect()
    }

    #[test]
    fn compiles_real_rust_region() {
        // nwexe plan#3 region (func 0x16b0): mov [rbp-8],-2; mov rax,[rcx];
        // movzx ecx,byte[rax]; mov byte[rax],0; cmp cl,1
        let region: &[u8] = &[
            0x48, 0xC7, 0x45, 0xF8, 0xFE, 0xFF, 0xFF, 0xFF, // mov qword [rbp-8], -2
            0x48, 0x8B, 0x01,                               // mov rax, [rcx]
            0x0F, 0xB6, 0x08,                               // movzx ecx, byte [rax]
            0xC6, 0x00, 0x00,                               // mov byte [rax], 0
            0x80, 0xF9, 0x01,                               // cmp cl, 1
        ];
        let bc = compile_region(region).expect("region must compile");
        let es = entries(&bc);
        assert_eq!(es.len(), 6, "5 insns + RET");
        assert_eq!(es[0][0], OP_MOV_MI);
        assert_eq!(es[0][2], 5, "base rbp");
        assert_eq!(es[0][4..8], (-8i32).to_le_bytes());
        assert_eq!(es[0][8..16], (-2i64).to_le_bytes());
        assert_eq!(es[1][0], OP_LOAD);
        assert_eq!(es[1][1] & 0x3F, 0, "dst rax");
        assert_eq!(es[1][1] >> 6, 3, "qword");
        assert_eq!(es[1][2], 1, "base rcx");
        assert_eq!(es[2][0], OP_LOAD);
        assert_eq!(es[2][1] & 0x3F, 1, "dst rcx");
        assert_eq!(es[2][1] >> 6, 0, "byte");
        assert_eq!(es[3][0], OP_MOV_MI);
        assert_eq!(es[3][1] >> 6, 0, "byte store");
        assert_eq!(es[4][0], OP_ALU_I);
        assert_eq!(es[4][1] & 0x3F, 1, "dst rcx");
        assert_eq!(es[4][1] >> 6, 0, "byte width");
        assert_eq!(es[4][2], A_CMP);
        assert_eq!(es[4][8], 1, "imm 1");
        assert_eq!(es[5][0], OP_RET);
    }

    #[test]
    fn compiles_arithmetic_region() {
        // add rax, rcx; sub rdx, 5; imul rax, rax, 1664525; shl rax, 3; xor eax, 0xFF
        let region: &[u8] = &[
            0x48, 0x01, 0xC8,                   // add rax, rcx
            0x48, 0x83, 0xEA, 0x05,             // sub rdx, 5
            0x48, 0x69, 0xC0, 0x0D, 0x66, 0x19, 0x00, // imul rax, rax, 1664525
            0x48, 0xC1, 0xE0, 0x03,             // shl rax, 3
            0x83, 0xF0, 0xFF,                   // xor eax, 0xFF
        ];
        let bc = compile_region(region).expect("must compile");
        let es = entries(&bc);
        assert_eq!(es.len(), 6);
        assert_eq!(es[0][0], OP_ALU_R);
        assert_eq!(es[0][1] & 0x3F, 0);
        assert_eq!(es[0][1] >> 6, 3);
        assert_eq!(es[0][2], A_ADD);
        assert_eq!(es[0][3], 1, "src rcx");
        assert_eq!(es[1][2], A_SUB);
        assert_eq!(es[1][8], 5);
        assert_eq!(es[2][2], A_IMUL);
        assert_eq!(es[2][8..12], 1664525i64.to_le_bytes()[..4]);
        assert_eq!(es[3][2], A_SHL);
        assert_eq!(es[3][8], 3);
        assert_eq!(es[4][1] >> 6, 2, "32-bit width");
        assert_eq!(es[4][2], A_XOR);
    }

    #[test]
    fn rejects_unsupported_instructions() {
        // div rcx (48 F7 F1) is outside the subset -> None
        let region: &[u8] = &[0x48, 0xF7, 0xF1];
        assert!(compile_region(region).is_none());
        // xchg (87 C8) -> None
        let region2: &[u8] = &[0x87, 0xC8];
        assert!(compile_region(region2).is_none());
        // rip-relative lea -> None
        let region3: &[u8] = &[0x48, 0x8D, 0x05, 0x00, 0x00, 0x00, 0x00];
        assert!(compile_region(region3).is_none());
    }

    #[test]
    fn compiles_memory_alu_expansion() {
        // add [rbx+8], rax  ->  LOAD tmp; ALU tmp,rax; STORE [..],tmp (3 entries)
        let region: &[u8] = &[0x48, 0x01, 0x43, 0x08];
        let bc = compile_region(region).expect("must compile");
        let es = entries(&bc);
        assert_eq!(es.len(), 4, "3 entries + RET");
        assert_eq!(es[0][0], OP_LOAD);
        assert_eq!(es[0][1] & 0x3F, super::RFTMP, "temp load");
        assert_eq!(es[1][0], OP_ALU_R);
        assert_eq!(es[1][1] & 0x3F, super::RFTMP);
        assert_eq!(es[1][3], 0, "src rax");
        assert_eq!(es[2][0], OP_STORE);
    }

    #[test]
    fn compiles_movsx_from_memory() {
        // movsx rax, byte [rbx] -> LOAD tmp(byte) + MOVSX_R rax,tmp,1
        let region: &[u8] = &[0x48, 0x0F, 0xBE, 0x03];
        let bc = compile_region(region).expect("must compile");
        let es = entries(&bc);
        assert_eq!(es.len(), 3, "2 entries + RET");
        assert_eq!(es[0][0], OP_LOAD);
        assert_eq!(es[1][0], OP_MOVSX_R);
        assert_eq!(es[1][3], 0, "byte size");
    }
}
