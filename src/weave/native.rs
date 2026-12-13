//! Native execution weaving - Phase 2 (x64 engine foundation).
//!
//! The native analogue of the Phase-0/1 IL pipeline: an x64 length-decoder,
//! branch-target/CFG analysis, and a linear-region planner that finds the
//! branch-free runs a future native stitch can relocate into the encoded
//! channel. Phase 3 will add the register-channel stitch and the injected
//! native interpreter; this module is the analysis layer both need.
//!
//! Decoder scope: the user-mode integer subset compilers actually emit
//! (legacy/REX prefixes, one- and two-byte opcodes, ModRM/SIB with disp,
//! immediates, rip-relative marking, jcc/jmp/call/ret control flow).
//! Anything outside the subset (SSE/AVX, rare groups) rejects the function
//! outright - the safe direction.

use crate::advanced_obfuscator::PEFile;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct NInsn {
    pub off: u32,
    pub len: u8,
    pub rex: u8,
    /// first opcode byte (0x0F second byte in `op2` when `has_op2`)
    pub op: u8,
    pub has_op2: bool,
    pub op2: u8,
    pub is_branch: bool,   // jmp/jcc - target in `target`
    pub is_cond: bool,     // jcc
    pub is_call: bool,     // call rel32 (falls through; not a CFG end)
    pub is_ret: bool,      // ret / ret imm16 / int3 (int3 = terminator: padding)
    pub is_rip_rel: bool,  // disp32 relative to RIP - excluded from weaving
    /// memory operand addressed off rsp/r12 (SIB base 4): rejected for
    /// weaving because the runtime executes the region on a switched stack
    pub uses_rsp_mem: bool,
    /// instruction carries a gs: prefix (TEB/TLS access). Functions that
    /// touch the TEB run in teardown/callback/APC-adjacent contexts whose
    /// register state carrier weaving cannot survive - the planner excludes
    /// them outright.
    pub has_gs: bool,
    pub has_fs: bool,
    pub target: Option<u32>,
}

/// Operand-form classes for the opcodes we decode.
#[derive(Clone, Copy, PartialEq)]
enum Form {
    /// opcode only
    Bare,
    /// + rd (push/pop/mov r,imm etc.): imm sized by `imm`
    RegOp { imm: Imm },
    /// ModRM, no immediate
    ModRM,
    /// ModRM + immediate
    ModRMImm { imm: Imm },
    /// accumulator AL/eAX, imm
    AccImm { imm: Imm },
    /// mov r64, imm64 (B8+r with REX.W)
    MovRI,
    /// int 3 / int imm8
    Int { imm: Imm },
    /// enter imm16, imm8
    Enter,
}

#[derive(Clone, Copy, PartialEq)]
enum Imm { None, I8, I16, I32, I64 }

fn form_1byte(op: u8) -> Option<Form> {
    use Form::*;
    use Imm::*;
    Some(match op {
        0x00..=0x03 | 0x08..=0x0B | 0x10..=0x13 | 0x18..=0x1B | 0x20..=0x23
        | 0x28..=0x2B | 0x30..=0x33 | 0x38..=0x3B => ModRM,
        0x04 | 0x0C | 0x14 | 0x1C | 0x24 | 0x2C | 0x34 | 0x3C => AccImm { imm: I8 },
        0x05 | 0x0D | 0x15 | 0x1D | 0x25 | 0x2D | 0x35 | 0x3D => AccImm { imm: I32 },
        0x06 | 0x07 | 0x0E | 0x16 | 0x17 | 0x1E | 0x1F => return Option::None, // invalid in x64
        0x50..=0x5F => RegOp { imm: None },        // push/pop r
        0x63 => ModRM,                              // movsxd
        0x68 => RegOp { imm: I32 },                 // push imm32 (operand-size 66 -> imm16; rare: accept imm32 only when no 66)
        0x69 => ModRMImm { imm: I32 },              // imul r,rm,imm32
        0x6A => RegOp { imm: I8 },                  // push imm8
        0x6B => ModRMImm { imm: I8 },
        0x70..=0x7F => RegOp { imm: I8 },            // jcc rel8
        0x80 => ModRMImm { imm: I8 },
        0x81 => ModRMImm { imm: I32 },
        0x83 => ModRMImm { imm: I8 },
        0x84 | 0x85 => ModRM,                       // test
        0x86 | 0x87 => ModRM,                       // xchg (87 also = xchg r/m32,r32, used by lock-spin)
        0x88..=0x8D => ModRM,                       // mov/xchg/lea
        0x8F => ModRM,                              // pop rm
        0x90 => Bare,                               // nop (0xF3 0x90 = pause handled by prefix loop)
        0x91..=0x97 => Bare,                        // xchg eAX
        0x98 | 0x99 => Bare,                        // cwde/cdq
        0x9C | 0x9D => Bare,                        // pushf/popf
        0xA0..=0xA3 => return Option::None,                 // moffs - rejected
        0xA4 | 0xA5 | 0xAA | 0xAB => Bare,          // movs/stos
        0xA6 | 0xA7 | 0xAE | 0xAF => Bare,          // cmps/scas
        0xA8 => AccImm { imm: I8 },
        0xA9 => AccImm { imm: I32 },
        0xB0..=0xB7 => RegOp { imm: I8 },
        0xB8..=0xBF => MovRI,                       // mov r, imm (imm64 when REX.W)
        0xC0 | 0xC1 => ModRMImm { imm: I8 },        // shift group
        0xC2 => RegOp { imm: I16 },                 // ret imm16
        0xC3 => Bare,                               // ret
        0xC6 => ModRMImm { imm: I8 },               // mov r/m8, imm8 (I32 here hid the
                                                     // next instruction - 3-byte drift that
                                                     // conceals calls/branches in regions)
        0xC7 => ModRMImm { imm: I32 },              // mov rm, imm (rare imm16 with 66: rejected below)
        0xC8 => Enter,                              // enter imm16, imm8
        0xC9 => Bare,                               // leave
        0xCA | 0xCB => return Option::None,                 // retf - user mode no
        0xCC => Bare,                               // int3 (terminator)
        0xCD => Int { imm: I8 },
        0xD0..=0xD3 => ModRM,
        0xE0..=0xE2 => RegOp { imm: I8 },           // loopne/loope/loop
        0xE3 => RegOp { imm: I8 },                  // jrcxz
        0xE8 => RegOp { imm: I32 },                 // call rel32
        0xE9 => RegOp { imm: I32 },                 // jmp rel32
        0xEB => RegOp { imm: I8 },                  // jmp rel8
        0xF1 => Bare,                               // int1
        0xF4 => Bare,                               // hlt (treat as terminator)
        0xF5 | 0xF8..=0xFD => Bare,                 // cmc/clc..std
        0xF6 => ModRM,                              // group3 - imm8 only for /0 /1 (test); accept and let immediate pass? group3 imm depends on reg field
        0xF7 => ModRM,
        0xFE => ModRM,
        0xFF => ModRM,                              // group5
        _ => return Option::None,
    })
}

fn form_2byte(op2: u8) -> Option<Form> {
    use Form::*;
    use Imm::*;
    Some(match op2 {
        0x05 => Bare,                               // syscall
        0x0B => Bare,                               // ud2 (terminator)
        0x1F => ModRM,                              // multi-byte nop
        0x31 => Bare,                               // rdtsc
        0x40..=0x4F => ModRM,                       // cmovcc
        // SSE integer/subset: compilers use xmm for 64-bit math, spills and
        // alignment nops even in integer code. All ModRM except the
        // shift/shuffle imm8 groups.
        0x10 | 0x11 | 0x28 | 0x29 => ModRM,         // movups/movaps load+store
        0x60..=0x6F => ModRM,
        0x70 => ModRMImm { imm: I8 },               // pshufd
        0x71..=0x73 => ModRMImm { imm: I8 },        // psllq/psrlq groups
        0x74..=0x76 => ModRM,                       // pcmpeqb/d
        0x7E => ModRM,                              // movd/movq r/m, xmm
        0x7F => ModRM,                              // movdqa store
        0xD4 => ModRM,                              // paddq
        0xEF => ModRM,                              // pxor
        0xFB => ModRM,                              // psubq
        0x80..=0x8F => RegOp { imm: I32 },          // jcc rel32
        0x90..=0x9F => ModRM,                       // setcc
        0xA2 => Bare,                               // cpuid
        0xA3 | 0xAB | 0xB3 | 0xBB => ModRM,         // bt/bts/btr/btc
        0xA4 | 0xAC => ModRMImm { imm: I8 },        // shld/shrd imm8
        0xA5 | 0xAD => ModRM,
        0xAF => ModRM,                              // imul r, rm
        0xB0 | 0xB1 => ModRMImm { imm: I8 },        // cmpxchg
        0xB6 | 0xB7 | 0xBE | 0xBF => ModRM,        // movzx/movsx
        0xBA => ModRMImm { imm: I8 },               // grp8
        0xC0 | 0xC1 => ModRMImm { imm: I8 },        // xadd
        _ => return Option::None,
    })
}

/// For these opcodes the ModRM reg field names a general-purpose register
/// even when the instruction has a MEMORY modrm (e.g. `mov [ebp-0x1c], esp`,
/// the MSVC __try prologue stashing esp for a later stack chop). Group
/// opcodes (0x80/81/83, shifts, F6/F7, FE, FF, 8F, C6/C7) use reg as an
/// opcode extension and SSE forms name an xmm register - neither is esp.
/// A woven region runs on the runtime's switched stack, so any instruction
/// that reads or writes esp/rsp this way leaks the wrong stack pointer into
/// host-observable state (observed: nwexe32 2-plan weave crashing at exit).
fn modrm_reg_is_gpr(op: u8, has_op2: bool, op2: u8) -> bool {
    if has_op2 {
        matches!(op2, 0x40..=0x4F            // cmovcc
            | 0xA3 | 0xAB | 0xB3 | 0xBB      // bt/bts/btr/btc r/m, r
            | 0xA5 | 0xAD                    // shld/shrd r/m, r
            | 0xAF                           // imul r, r/m
            | 0xB0 | 0xB1                    // cmpxchg r/m, r
            | 0xB6 | 0xB7 | 0xBE | 0xBF)     // movzx/movsx
    } else {
        matches!(op, 0x00..=0x3B             // ALU incl test/cmp
            | 0x63                           // movsxd
            | 0x69 | 0x6B                    // imul r, r/m, imm
            | 0x84..=0x8D)                   // test/xchg/mov/lea
    }
}

struct Prefixes { rex: u8, opsize: bool }

fn decode_one(code: &[u8], mut p: usize) -> Option<(NInsn, usize)> {
    decode_one_pub(code, p)
}

/// test/debug wrapper exposing the single-instruction decoder
pub fn decode_one_pub(code: &[u8], mut p: usize) -> Option<(NInsn, usize)> {
    let start = p;
    let mut rex = 0u8;
    let mut opsize = false;
    // prefix loop
    let mut has_gs = false;
    let mut has_fs = false;
    loop {
        let b = *code.get(p)?;
        match b {
            0x40..=0x4F => { rex = b; p += 1; }
            0x66 => { opsize = true; p += 1; }
            // segment overrides / branch hints (long-nop padding uses them)
            0x2E | 0x3E | 0x26 | 0x36
            | 0x67 | 0xF0 | 0xF2 | 0xF3 => { p += 1; }
            0x64 => { has_fs = true; p += 1; }
            0x65 => { has_gs = true; p += 1; }
            _ => break,
        }
        if p - start > 15 { return None }
    }
    let op = *code.get(p)?;
    p += 1;
    if std::env::var_os("EXEOBF_NTRACE").is_some() {
        eprintln!("[ntrace] decode at {:#x}: op={:#04x} next={:02x?}", start, op, &code[p..(p+4).min(code.len())]);
    }
    let (form, has_op2, op2) = if op == 0x0F {
        let o2 = *code.get(p)?;
        p += 1;
        (form_2byte(o2)?, true, o2)
    } else {
        (form_1byte(op)?, false, 0)
    };
    // group3 (F6/F7) real immediate size depends on the reg field of ModRM:
    // resolved after ModRM parse below via `grp3_imm`.
    let grp3_imm = match op {
        0xF6 => Some(Imm::I8),
        0xF7 => Some(if opsize { Imm::I16 } else { Imm::I32 }),
        _ => None,
    };
    if opsize && matches!(form, Form::RegOp { imm: Imm::I32 }) && matches!(op, 0x68 | 0xA9 | 0xC7) {
        return None // 66h variants with imm16 - out of subset
    }

    let mut is_rip_rel = false;
    let mut uses_rsp_mem = false;
    let modrm_needed = matches!(form, Form::ModRM | Form::ModRMImm { .. });
    let mut modrm_reg: Option<u8> = None;
    if modrm_needed {
        let m = *code.get(p)?;
        p += 1;
        modrm_reg = Some((m >> 3) & 7);
        let md = m >> 6;
        let rm = m & 7;
        if md == 3 {
            // register direct - no memory bytes; rm==4 or reg==4 is rsp
            // itself (either operand): any stack-pointer-reading or
            // -modifying instruction (add/sub rsp, push/pop, mov r,rsp)
            // makes the region unsafe under the runtime's stack shift
            if rm == 4 || modrm_reg == Some(4) { uses_rsp_mem = true }
        } else if rm == 4 {
            // SIB
            let sib = *code.get(p)?;
            p += 1;
            let base = sib & 7;
            if base == 4 { uses_rsp_mem = true } // rsp (or r12 with REX.B): switched-stack unsafe
            if md == 0 && base == 5 {
                is_rip_rel = true; // [disp32] == [RIP+disp32] in 64-bit mode
                p += 4;
            }
            if md == 1 { p += 1 } else if md == 2 { p += 4 }
        } else if md == 0 && rm == 5 {
            is_rip_rel = true;
            p += 4;
        } else if md == 1 {
            p += 1;
        } else if md == 2 {
            p += 4;
        }
        // md == 0 with rm != 4/5: plain [base] - NO displacement bytes
        // memory-form modrm whose reg field names esp/rsp itself
        // (`mov [ebp-0x1c], esp`): leaks the switched stack pointer into the
        // host frame - treat like rsp-relative memory. REX.R makes reg 4 =
        // r12, not rsp.
        if modrm_reg == Some(4) && rex & 0x02 == 0 && modrm_reg_is_gpr(op, has_op2, op2) {
            uses_rsp_mem = true;
        }
    }
    // immediates
    let imm_size = match form {
        // group3 (F6/F7) with a bare ModRM form: the immediate exists only
        // for test (reg 0/1) - without this arm the imm bytes were never
        // consumed, desyncing the whole decode and HIDING real branches
        // inside "branch-free" regions (relocated verbatim -> wild jumps)
        Form::ModRM => {
            if let Some(g) = grp3_imm {
                if modrm_reg.unwrap_or(0) <= 1 {
                    match g { Imm::I8 => 1, Imm::I16 => 2, _ => 4 }
                } else { 0 }
            } else { 0 }
        }
        Form::RegOp { imm } | Form::ModRMImm { imm } | Form::AccImm { imm } | Form::Int { imm } => {
            // group3 (F6/F7): immediate only for reg 0/1 (test); the byte was
            // consumed above, so consult the captured reg field
            if let Some(g) = grp3_imm {
                if modrm_reg.unwrap_or(0) <= 1 {
                    match g { Imm::I8 => 1, Imm::I16 => 2, _ => 4 }
                } else { 0 }
            } else {
                match imm { Imm::None => 0, Imm::I8 => 1, Imm::I16 => 2, Imm::I32 => 4, Imm::I64 => 8 }
            }
        }
        Form::MovRI => if rex & 0x08 != 0 { 8 } else if opsize { return None } else { 4 },
        Form::Enter => 3,
        _ => 0,
    };
    p += imm_size;
    if p > code.len() || p - start > 15 { return None }

    // group5 (FF): /2 = call r/m64, /4 = jmp r/m64 - both are control flow
    let ff_indirect = if op == 0xFF { modrm_reg } else { None };
    // push/pop/pushf/popf/xchg-with-rax/mov esp,imm/enter/leave touch rsp -
    // excluded from regions
    if matches!(op, 0x50..=0x5F | 0x68 | 0x6A | 0x8F | 0x91..=0x97 | 0x9C | 0x9D | 0xBC | 0xC8 | 0xC9)
        || (op == 0x0F && matches!(op2, 0xA8 | 0xA9)) {
        uses_rsp_mem = true;
    }
    // FF /6 = push r/m32: stack-touching, missed by the opcode list above
    if ff_indirect == Some(6) { uses_rsp_mem = true; }
    let (is_branch, is_cond, is_call, is_ret) = match (op, has_op2, op2) {
        (0xE9, _, _) | (0xEB, _, _) => (true, false, false, false),
        (0x70..=0x7F, _, _) => (true, true, false, false),
        (0x0F, true, 0x80..=0x8F) => (true, true, false, false),
        (0xE8, _, _) => (false, false, true, false),
        (0xC3, _, _) | (0xC2, _, _) => (false, false, false, true),
        (0x0F, true, 0x0B) => (false, false, false, true), // ud2 terminator
        (0xCC, _, _) | (0xF4, _, _) | (0xF1, _, _) => (false, false, false, true),
        (0xE0..=0xE3, _, _) => (true, true, false, false), // loop*/jrcxz are conditional backward branches
        _ => (false, false, false, false),
    };
    let (is_branch, is_call) = match ff_indirect {
        Some(2) => (false, true),
        Some(4) => (true, false),
        _ => (is_branch, is_call),
    };
    let target = if (is_branch || is_call) && imm_size > 0 {
        // rel offset is the LAST imm of the instruction
        let rel_off = p - imm_size;
        let rel = match imm_size {
            1 => *code.get(rel_off)? as i8 as i32,
            4 => i32::from_le_bytes(code.get(rel_off..rel_off + 4)?.try_into().ok()?),
            _ => return Option::None,
        };
        Some((p as i32 + rel) as u32)
    } else { None };

    Some((NInsn {
        off: start as u32, len: (p - start) as u8, rex, op, has_op2, op2,
        is_branch, is_cond, is_call, is_ret, is_rip_rel, uses_rsp_mem, has_gs, has_fs, target,
    }, p))
}


/// Decode a full function body. Returns None if ANY instruction is outside
/// the subset (conservative: the caller skips the function).
pub fn decode_x64(code: &[u8]) -> Option<Vec<NInsn>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < code.len() {
        match decode_one(code, p) {
            Some((ins, np)) => { out.push(ins); p = np; }
            None => {
                if std::env::var_os("EXEOBF_NDBG").is_some() {
                    eprintln!("[ndbg] decode fail at +{:#x}: {:02x?}", p, &code[p..(p + 12).min(code.len())]);
                }
                return None;
            }
        }
    }
    Some(out)
}

/// Find the end of a function's hot body: the first `ret`/`ret imm16`
/// immediately followed by int3 padding (the classic body/cold-block
/// boundary). Lets callers bound a function BEFORE compiler cold blocks,
/// which routinely contain VEX/AVX outside our subset. Returns the prefix
/// LENGTH (one past the ret). Falls back to the whole buffer when no
/// terminator+padding pattern appears within 16 KiB.
pub fn body_prefix(code: &[u8]) -> usize {
    let cap = code.len().min(16 * 1024);
    let mut p = 0usize;
    while p < cap {
        match decode_one(code, p) {
            Some((ins, np)) => {
                if ins.is_ret && np < code.len() && code[np] == 0xCC {
                    return np;
                }
                p = np;
            }
            None => return p.max(1), // undecodable: hand back the prefix so far
        }
    }
    cap
}

/// A linear native region: branch-free, no interior branch targets, no
/// rip-relative references, no calls (calls are left to Phase 3's stub
/// design), minimum length so the future stitch jump pays for itself.
#[derive(Debug, Clone)]
pub struct NRegion {
    pub start_off: u32,
    pub end_off: u32,
    pub n_insns: usize,
}

pub const NATIVE_MIN_REGION: u32 = 16;

pub fn find_regions(insns: &[NInsn]) -> Vec<NRegion> {
    let mut targets: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for i in insns {
        if let Some(t) = i.target { targets.insert(t); }
    }
    let bad = |i: &NInsn| i.is_branch || i.is_ret || i.is_call || i.is_rip_rel || i.uses_rsp_mem;
    let mut regions = Vec::new();
    let mut s = 0usize;
    while s < insns.len() {
        if bad(&insns[s]) { s += 1; continue }
        let mut e = s + 1;
        while e < insns.len() && !bad(&insns[e]) && !targets.contains(&insns[e].off) {
            e += 1;
        }
        let start = insns[s].off;
        let end = if e < insns.len() { insns[e].off } else { last_end(insns) };
        if end - start >= NATIVE_MIN_REGION {
            regions.push(NRegion { start_off: start, end_off: end, n_insns: e - s });
            s = e;
        } else {
            s += 1;
        }
    }
    regions
}

fn last_end(insns: &[NInsn]) -> u32 {
    insns.last().map(|i| i.off + i.len as u32).unwrap_or(0)
}

/// Exported function discovered via the Export Directory.
#[derive(Debug, Clone)]
pub struct ExportFn {
    pub name: String,
    pub rva: u32,
    /// exact end rva when known (.pdata SEH table), else 0 (bound by the
    /// next discovered function / section end)
    pub end: u32,
}

/// Enumerate named exports whose RVA falls inside an executable section.
pub fn export_functions(pe: &PEFile) -> Vec<ExportFn> {
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    let exp_rva = u32::from_le_bytes(pe.data[dd..dd + 4].try_into().unwrap_or([0; 4]));
    if exp_rva == 0 { return Vec::new() }
    let Some(exp_off) = rva_to_off(pe, exp_rva) else { return Vec::new() };
    let rd32 = |o: usize| -> u32 { u32::from_le_bytes(pe.data[o..o + 4].try_into().unwrap_or([0; 4])) };
    if exp_off + 40 > pe.data.len() { return Vec::new() }
    let n_names = rd32(exp_off + 24) as usize;
    let names_rva = rd32(exp_off + 32);
    let ord_rva = rd32(exp_off + 36);
    let funcs_rva = rd32(exp_off + 28);
    let Some(names_off) = rva_to_off(pe, names_rva) else { return Vec::new() };
    let Some(ord_off) = rva_to_off(pe, ord_rva) else { return Vec::new() };
    let Some(funcs_off) = rva_to_off(pe, funcs_rva) else { return Vec::new() };
    let mut out = Vec::new();
    for i in 0..n_names {
        let no = names_off + i * 4;
        let oo = ord_off + i * 2;
        if no + 4 > pe.data.len() || oo + 2 > pe.data.len() { break }
        let name_rva = rd32(no);
        let ord = u16::from_le_bytes([pe.data[oo], pe.data[oo + 1]]) as usize;
        let fo = funcs_off + ord * 4;
        if fo + 4 > pe.data.len() { continue }
        let rva = rd32(fo);
        if rva == 0 { continue }
        let Some(nm_off) = rva_to_off(pe, name_rva) else { continue };
        let end = pe.data[nm_off..].iter().position(|&b| b == 0).map(|p| nm_off + p).unwrap_or(pe.data.len());
        let name = String::from_utf8_lossy(&pe.data[nm_off..end]).to_string();
        // code section?
        let in_code = pe.sections.iter().any(|s| {
            s.characteristics & 0x20 != 0
                && rva >= s.virtual_address
                && (rva as u64) < s.virtual_address as u64 + s.raw_size as u64
        });
        if in_code { out.push(ExportFn { name, rva, end: 0 }) }
    }
    out
}

fn rva_to_off(pe: &PEFile, rva: u32) -> Option<usize> {
    crate::dotnet::rva_to_file_offset(pe, rva)
}

/// Why a native function was not reported as weaveable.
#[derive(Debug, Clone, PartialEq)]
pub enum NExclude {
    NoExports,
    Undecodable,
    NoRegions,
}

/// Dry-run report over the exported native functions.
pub fn native_report(pe: &PEFile) -> Result<String, NExclude> {
    let x86 = arch_of(pe) == Arch::X86;
    let decode: fn(&[u8]) -> Option<Vec<NInsn>> = if x86 { decode_x86 } else { decode_x64 };
    let prefix: fn(&[u8]) -> usize = if x86 { body_prefix_x86 } else { body_prefix };
    let mut exports = export_functions(pe);
    let n_exp = exports.len();
    let pdata = pdata_functions(pe, 4096);
    for f in &pdata {
        if !exports.iter().any(|e| e.rva == f.rva) { exports.push(f.clone()); }
    }
    for f in discover_call_graph(pe, 256) {
        if !exports.iter().any(|e| e.rva == f.rva) { exports.push(f); }
    }
    if pdata.is_empty() {
        for rva in scan_prologues(pe, 512) {
            if !exports.iter().any(|e| e.rva == rva) { exports.push(ExportFn { name: String::new(), rva, end: 0 }); }
        }
    }
    if exports.is_empty() { return Err(NExclude::NoExports) }
    // order by rva, bound each function by the next export's start
    let mut sorted = exports.clone();
    sorted.sort_by_key(|e| e.rva);
    let code_secs: Vec<(u32, u32)> = pe.sections.iter()
        .filter(|s| s.characteristics & 0x20 != 0)
        .map(|s| (s.virtual_address, s.raw_size)).collect();
    let sec_end = |rva: u32| -> u32 {
        code_secs.iter()
            .find(|(va, sz)| rva >= *va && (rva as u64) < *va as u64 + *sz as u64)
            .map(|(va, sz)| va + sz).unwrap_or(rva)
    };

    let mut lines = Vec::new();
    lines.push("🧵 Execution Weaving — native engine (Phase 2 analysis, x64)".to_string());
    let mut total_regions = 0usize;
    let mut total_bytes = 0u64;
    let mut woven_fns = 0usize;
    let mut undec = 0usize;
    for (i, e) in sorted.iter().enumerate() {
        let bound = if e.end != 0 { e.end } else {
            sorted.iter().skip(i + 1).map(|n| n.rva).find(|&r| r > e.rva).unwrap_or_else(|| sec_end(e.rva))
        };
        if bound <= e.rva { continue }
        let len = (bound - e.rva) as usize;
        let Some(foff) = rva_to_off(pe, e.rva) else { continue };
        let Some(bytes) = pe.data.get(foff..foff + len) else { continue };
        let plen = prefix(bytes);
        if plen < NATIVE_MIN_REGION as usize { undec += 1; continue }
        let bytes = &bytes[..plen];
        let Some(insns) = decode(bytes) else { undec += 1; continue };
        let regions = find_regions(&insns);
        if regions.is_empty() { continue }
        woven_fns += 1;
        total_regions += regions.len();
        total_bytes += regions.iter().map(|r| (r.end_off - r.start_off) as u64).sum::<u64>();
        let nm = if e.name.is_empty() { format!("sub_{:08x}", e.rva) } else { e.name.clone() };
        lines.push(format!("    0x{:08x} {:<28} {:>3} insns, {} region(s), {} weaveable bytes",
            e.rva, nm, insns.len(), regions.len(),
            regions.iter().map(|r| r.end_off - r.start_off).sum::<u32>()));
    }
    lines.push(format!("  discovered code functions: {} ({} exported, {} via entry call-graph)  ({} undecodable, skipped)",
        sorted.len(), n_exp, sorted.len().saturating_sub(n_exp), undec));
    lines.push(format!("  functions with weaveable regions: {}", woven_fns));
    lines.push(format!("  planned regions: {}  ({} bytes eligible for the native channel)",
        total_regions, total_bytes));
    lines.push("  regions reported above are woven at apply time (same --weave flag; arch auto-detected).".to_string());
    Ok(lines.join("\n") + "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_qtsvg_3530_offsets() {
        let code: &[u8] = &[
            0x40, 0x57, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b,
            0x02, 0x48, 0x8b, 0xf9, 0x48, 0x39, 0x01, 0x0f,
            0x84, 0x96, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x4c,
            0x24, 0x30, 0xe8, 0x81, 0xde, 0xff, 0xff,
        ];
        let plen = body_prefix(code);
        let ins = decode_x64(&code[..plen]).expect("decodable");
        let offs: Vec<(u32, u8)> = ins.iter().map(|i| (i.off, i.len)).collect();
        assert_eq!(offs, vec![(0, 2), (2, 4), (6, 3), (9, 3), (12, 3), (15, 6), (21, 5), (26, 5)]);
    }

    #[test]
    fn decodes_prologue_and_arithmetic() {
        // push rbx ; mov rbx, rcx ; mov eax, 1 ; add eax, 2 ; pop rbx ; ret
        let code = [
            0x53,                                     // push rbx
            0x48, 0x8B, 0xD9,                         // mov rbx, rcx
            0xB8, 1, 0, 0, 0,                         // mov eax, 1
            0x83, 0xC0, 0x02,                         // add eax, 2
            0x5B,                                     // pop rbx
            0xC3,                                     // ret
        ];
        let ins = decode_x64(&code).expect("decode");
        assert_eq!(ins.len(), 6);
        assert!(ins[5].is_ret);
        assert!(!ins.iter().any(|i| i.is_rip_rel));
    }

    #[test]
    fn rejects_sse_and_moffs() {
        // SSE load/store now decodes (compilers spill xmm in integer code)...
        assert!(decode_x64(&[0x0F, 0x29, 0x50, 0x10]).is_some()); // movaps [rax+10], xmm2
        // ...but moffs and true VEX remain outside the subset
        assert!(decode_x64(&[0xA0, 1, 2, 3, 4]).is_none());        // mov al, moffs
        assert!(decode_x64(&[0xC4, 0xE8, 0x6D, 0x59, 0xC0]).is_none()); // vmulpd (VEX)
    }

    #[test]
    fn flags_rip_relative() {
        // mov eax, [rip+0] : 8B 05 00000000
        let code = [0x8B, 0x05, 0, 0, 0, 0, 0xC3];
        let ins = decode_x64(&code).expect("decode");
        assert!(ins[0].is_rip_rel);
        // region finder must exclude it
        let rs = find_regions(&ins);
        assert!(rs.is_empty());
    }

    #[test]
    fn x86_flags_e8_and_ff_calls() {
        // push [esi] ; call rel32 ; add esp,4 ; mov [esi],0 ; mov byte [esi+4],0
        let code = [0xFF, 0x36, 0xE8, 0x5C, 0x46, 0x00, 0x00, 0x83, 0xC4, 0x04,
                    0xC7, 0x06, 0, 0, 0, 0, 0xC6, 0x46, 0x04, 0];
        let ins = decode_x86(&code).expect("decode x86");
        for i in &ins { eprintln!("off={:#x} op={:#04x} ff2={:#x} call={} branch={} ret={}", i.off, i.op, i.op2, i.is_call, i.is_branch, i.is_ret); }
        let calls: Vec<bool> = ins.iter().map(|i| i.is_call).collect();
        assert!(calls[1], "E8 rel32 must be a call: {:?}", calls);
        // FF 15 / FF 55 indirect calls and FF 25 indirect jmp
        let code2 = [0xFF, 0x15, 0x3C, 0x71, 0x41, 0x00, 0xFF, 0x55, 0xF0,
                     0xFF, 0x25, 0x40, 0x71, 0x41, 0x00, 0xC3];
        let ins2 = decode_x86(&code2).expect("decode x86 ff");
        assert!(ins2[0].is_call, "FF /2 must be a call");
        assert!(ins2[1].is_call, "FF /2 must be a call");
        assert!(ins2[2].is_branch, "FF /4 must be a branch");
        let rs = find_regions(&ins2);
        assert!(rs.is_empty(), "no weaveable region may contain calls: {:?}", rs);
    }

    #[test]
    fn computes_branch_targets() {
        // EB 00 (jmp +0 -> next), 90, C3
        let code = [0xEB, 0x00, 0x90, 0xC3];
        let ins = decode_x64(&code).expect("decode");
        assert!(ins[0].is_branch);
        assert_eq!(ins[0].target, Some(2));
    }

    #[test]
    fn finds_linear_region_between_branches() {
        // mov eax,1 ; add eax,2 ; add eax,3 ; add eax,4 ; add eax,5 ;
        // cmp eax,15 ; je +1 ; nop ; ret   (first 5 insns = 20 weaveable bytes)
        let mut c = vec![0xB8, 1, 0, 0, 0];
        c.extend_from_slice(&[0x83, 0xC0, 0x02, 0x83, 0xC0, 0x03]);
        c.extend_from_slice(&[0x83, 0xC0, 0x04, 0x83, 0xC0, 0x05]);
        c.extend_from_slice(&[0x83, 0xF8, 0x0F]);       // cmp eax, 15
        c.extend_from_slice(&[0x74, 0x01]);             // je +1
        c.push(0x90);
        c.push(0xC3);
        let ins = decode_x64(&c).expect("decode");
        let rs = find_regions(&ins);
        assert!(!rs.is_empty(), "expected a region before the cmp/je tail");
        assert!(rs.iter().all(|r| r.end_off - r.start_off >= NATIVE_MIN_REGION));
    }
}

/// Discover weaveable functions beyond exports: start at the entry point and
/// follow every direct `call rel32` recursively (BFS). Each target is bounded
/// by `body_prefix` (ret + int3 padding), giving accurate extents without
/// symbols. Exes rarely export anything - this is how real native exes get
/// woven. `cap` bounds the walk; already-known RVAs (exports) are skipped.
pub fn discover_call_graph(pe: &PEFile, cap: usize) -> Vec<ExportFn> {
    let x86 = arch_of(pe) == Arch::X86;
    let decode: fn(&[u8]) -> Option<Vec<NInsn>> = if x86 { decode_x86 } else { decode_x64 };
    let prefix: fn(&[u8]) -> usize = if x86 { body_prefix_x86 } else { body_prefix };
    let opt = pe.pe_header_offset + 24;
    let ep = u32::from_le_bytes(pe.data[opt + 16..opt + 20].try_into().unwrap_or([0; 4]));
    if ep == 0 { return Vec::new() }
    let code_secs: Vec<(u32, u32)> = pe.sections.iter()
        .filter(|s| s.characteristics & 0x20 != 0)
        .map(|s| (s.virtual_address, s.raw_size)).collect();
    let in_code = |rva: u32| code_secs.iter()
        .any(|(va, sz)| rva >= *va && (rva as u64) < *va as u64 + *sz as u64);
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    let mut out: Vec<ExportFn> = Vec::new();
    let mut queue: Vec<u32> = vec![ep];
    while let Some(rva) = queue.pop() {
        if !in_code(rva) || !seen.insert(rva) || out.len() >= cap { continue }
        let Some(foff) = rva_to_off(pe, rva) else { continue };
        let Some(bytes) = pe.data.get(foff..foff + 4096) else { continue };
        let plen = prefix(bytes).min(bytes.len());
        if plen < 8 { continue }
        out.push(ExportFn { name: String::new(), rva, end: 0 });
        // enqueue direct call targets found in the body
        if let Some(insns) = decode(&bytes[..plen]) {
            for i in insns {
                if i.is_call {
                    if let Some(t) = i.target {
                        if in_code(t) && !seen.contains(&t) { queue.push(t); }
                    }
                }
            }
        }
    }
    out
}

/// Prologue signatures for 16-aligned function-start scanning (x64).
const PROLOGUES: &[&[u8]] = &[
    &[0x40, 0x55],                       // rex push rbp (x64 rustc lead-in)
    &[0x55, 0x48, 0x8B, 0xEC],           // push rbp; mov rbp, rsp (x64 MSVC)
    &[0x48, 0x89, 0x5C, 0x24],           // mov [rsp+..], rbx (x64 LLVM frame)
    &[0x48, 0x83, 0xEC],                 // sub rsp, imm8
    &[0x48, 0x81, 0xEC],                 // sub rsp, imm32
    &[0x53, 0x48, 0x83, 0xEC],           // push rbx; sub rsp, imm8
    &[0x48, 0x8D, 0x6C, 0x24],           // lea rbp, [rsp+..]
    // x86 (IA-32)
    &[0x55, 0x8B, 0xEC],                 // push ebp; mov ebp, esp (MSVC/std)
    &[0x55],                             // push ebp (bare frame lead-in)
    &[0x83, 0xEC],                       // sub esp, imm8
    &[0x81, 0xEC],                       // sub esp, imm32
    &[0x53, 0x56],                       // push ebx; push esi
    &[0x56],                             // push esi
    &[0x57],                             // push edi
];

/// Scan code sections at 16-byte-aligned offsets for prologue signatures;
/// a candidate must fully decode (with >= 1 weaveable region) to be kept, so
/// false positives in data cost only decode time.
pub fn scan_prologues(pe: &PEFile, cap: usize) -> Vec<u32> {
    let x86 = arch_of(pe) == Arch::X86;
    let decode: fn(&[u8]) -> Option<Vec<NInsn>> = if x86 { decode_x86 } else { decode_x64 };
    let prefix: fn(&[u8]) -> usize = if x86 { body_prefix_x86 } else { body_prefix };
    let mut out: Vec<u32> = Vec::new();
    let mut seen: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for s in pe.sections.iter().filter(|s| s.characteristics & 0x20 != 0) {
        let start = s.virtual_address;
        let end = s.virtual_address + s.raw_size;
        let mut rva = (start + 15) & !15;
        while rva + 16 <= end && out.len() < cap {
            let Some(foff) = rva_to_off(pe, rva) else { rva += 16; continue };
            let Some(bytes) = pe.data.get(foff..foff + 16) else { break };
            if PROLOGUES.iter().any(|sig| bytes.starts_with(sig)) {
                if seen.insert(rva) {
                    // validate: decodable body with at least one region
                    let Some(body) = pe.data.get(foff..foff + 4096) else { rva += 16; continue };
                    let plen = prefix(body);
                    if plen >= 32 {
                        if let Some(ins) = decode(&body[..plen]) {
                            if !find_regions(&ins).is_empty() {
                                out.push(rva);
                            }
                        }
                    }
                }
            }
            rva += 16;
        }
        if out.len() >= cap { break }
    }
    out
}

/// Parse the .pdata SEH table (x64): an array of 12-byte RUNTIME_FUNCTION
/// records (BeginAddress, EndAddress, UnwindData). This is the authoritative
/// function map for modern x64 images - exact extents, no false positives.
pub fn pdata_functions(pe: &PEFile, cap: usize) -> Vec<ExportFn> {
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    // data directory 3 = EXCEPTION
    let exc_rva = u32::from_le_bytes(pe.data[dd + 3 * 8..dd + 3 * 8 + 4].try_into().unwrap_or([0; 4]));
    if exc_rva == 0 { return Vec::new() }
    let Some(off0) = rva_to_off(pe, exc_rva) else { return Vec::new() };
    let mut off = off0;
    // bound by the raw end of the section containing the directory
    let end: usize = pe.sections.iter()
        .find(|s| exc_rva >= s.virtual_address && (exc_rva as u64) < s.virtual_address as u64 + s.raw_size as u64)
        .map(|s| (s.raw_address + s.raw_size) as usize)
        .unwrap_or(off0);
    let mut out = Vec::new();
    while off + 12 <= end && out.len() < cap {
        let b = u32::from_le_bytes(pe.data[off..off + 4].try_into().unwrap());
        let e = u32::from_le_bytes(pe.data[off + 4..off + 8].try_into().unwrap());
        if b != 0 && e > b && e - b < 0x100000 {
            out.push(ExportFn { name: String::new(), rva: b, end: e });
        }
        off += 12;
    }
    out.sort_by_key(|f| f.rva);
    out
}

// ---------------------------------------------------------------------------
// x86 (IA-32) decoder - the 32-bit engine counterpart. Operand semantics match
// the x64 subset where encodings coincide; differences handled inline:
//   * no REX prefixes; 0x66 = operand-size (rejected when it changes an
//     immediate or stack operation), 0x67 = address-size (rejected outright)
//   * mod==0 rm==5/6 = absolute disp32 - VALID after relocation (the target
//     data does not move); SIB base==5 mod==0 = [index*scale + disp32]
//   * SIB base==4 (esp) marks uses_rsp_mem for the stack-switch rule
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Arch { X64, X86 }

pub fn arch_of(pe: &PEFile) -> Arch {
    let m = u16::from_le_bytes([pe.data[pe.pe_header_offset + 4], pe.data[pe.pe_header_offset + 5]]);
    if m == 0x014C { Arch::X86 } else { Arch::X64 }
}

fn decode_one_x86(code: &[u8], mut p: usize) -> Option<(NInsn, usize)> {
    let start = p;
    let mut opsize = false;
    let mut addrsize = false;
    let mut has_gs = false;
    let mut has_fs = false;
    loop {
        let b = *code.get(p)?;
        match b {
            0x66 => { opsize = true; p += 1; }
            0x67 => { addrsize = true; p += 1; }
            0x64 => { has_fs = true; p += 1; }
            0x65 => { has_gs = true; p += 1; }
            0x2E | 0x3E | 0x26 | 0x36 | 0xF0 | 0xF2 | 0xF3 => { p += 1; }
            _ => break,
        }
        if p - start > 15 { return None }
    }
    // 16-bit addressing is outside the subset
    if addrsize { return None }
    let op = *code.get(p)?;
    p += 1;
    let (form, has_op2, op2) = if op == 0x0F {
        let o2 = *code.get(p)?;
        p += 1;
        (form_2byte(o2)?, true, o2)
    } else {
        (form_1byte(op)?, false, 0)
    };
    // operand-size prefix on anything with an immediate or a stack effect
    // changes operand widths - out of the subset (plain 0x66 on SSE forms is
    // fine and is how movdqa etc. encode)
    if opsize {
        match form {
            Form::ModRMImm { .. } | Form::AccImm { .. } | Form::MovRI
            | Form::Int { .. } | Form::Enter => return None,
            Form::RegOp { imm } => {
                if imm != Imm::None || matches!(op, 0x50..=0x5F) { return None }
            }
            _ => {}
        }
        if op == 0xFF { return None } // push r/m16 changes stack width
    }
    let mut uses_rsp_mem = false;
    let mut modrm_reg = None;
    if matches!(form, Form::ModRM | Form::ModRMImm { .. }) {
        let m = *code.get(p)?;
        p += 1;
        modrm_reg = Some((m >> 3) & 7);
        let md = m >> 6;
        let rm = m & 7;
        if md == 3 {
            // esp in either operand (rm or reg field) - see the x64 note
            if rm == 4 || ((m >> 3) & 7) == 4 { uses_rsp_mem = true }
        } else if md != 3 {
            if rm == 4 {
                let sib = *code.get(p)?;
                p += 1;
                if sib & 7 == 4 { uses_rsp_mem = true } // esp (SIB base 4)
                if md == 0 && (sib & 7) == 5 { p += 4; } // [index*scale+disp32]
                if md == 1 { p += 1 } else if md == 2 { p += 4 }
            } else if md == 0 && rm == 5 {
                // 32-bit: mod=00 rm=101 = [disp32]. rm=110 here is [esi]
                // (the disp16 form is 16-bit addressing, already excluded) -
                // treating it as disp32 swallows the next instruction(s)
                // into this one's displacement, misaligning the whole decode
                // and hiding calls/branches from the region filter (observed:
                // call-containing "regions" woven on t32deep -> wild jumps)
                p += 4; // absolute disp32 - valid: data does not move
            } else if md == 1 {
                p += 1;
            } else if md == 2 {
                p += 4;
            }
            // memory-form modrm whose reg field names esp itself
            // (`mov [ebp-0x1c], esp` - MSVC __try prologues): leaks the
            // switched stack pointer into the host frame
            if modrm_reg == Some(4) && modrm_reg_is_gpr(op, has_op2, op2) {
                uses_rsp_mem = true;
            }
        }
    }
    let imm_size = match form {
        Form::RegOp { imm } | Form::ModRMImm { imm } | Form::AccImm { imm } | Form::Int { imm } => {
            if let Some(g) = match op { 0xF6 => Some(Imm::I8), 0xF7 => Some(Imm::I32), _ => None } {
                // group3 immediate only for modrm reg 0/1: re-read the modrm
                if matches!(form, Form::ModRM) {
                    let mb = *code.get(start + (if has_op2 { 2 } else { 1 }) + prefix_len_x86(code, start) as usize)?;
                    if ((mb >> 3) & 7) <= 1 { match g { Imm::I8 => 1, _ => 4 } } else { 0 }
                } else { 0 }
            } else {
                match imm { Imm::None => 0, Imm::I8 => 1, Imm::I16 => 2, Imm::I32 => 4, Imm::I64 => 4 }
            }
        }
        Form::MovRI => 4,
        Form::Enter => 3,
        _ => 0,
    };
    p += imm_size;
    if p > code.len() || p - start > 15 { return None }
    // push/pop/pushf/popf/xchg-with-rax/mov esp,imm/enter/leave touch rsp -
    // excluded from regions
    if matches!(op, 0x50..=0x5F | 0x68 | 0x6A | 0x8F | 0x91..=0x97 | 0x9C | 0x9D | 0xBC | 0xC8 | 0xC9)
        || (op == 0x0F && matches!(op2, 0xA8 | 0xA9)) {
        uses_rsp_mem = true;
    }
    let (is_branch, is_cond, is_call, is_ret) = match (op, has_op2, op2) {
        (0xE9, _, _) | (0xEB, _, _) => (true, false, false, false),
        (0x70..=0x7F, _, _) => (true, true, false, false),
        (0x0F, true, 0x80..=0x8F) => (true, true, false, false),
        (0xE8, _, _) => (false, false, true, false),
        (0xC3, _, _) | (0xC2, _, _) => (false, false, false, true),
        (0x0F, true, 0x0B) => (false, false, false, true),
        (0xCC, _, _) | (0xF4, _, _) | (0xF1, _, _) => (false, false, false, true),
        (0xE0..=0xE3, _, _) => (true, true, false, false),
        _ => (false, false, false, false),
    };
    // group5 indirect control flow: FF /2 = call r/m32, FF /4 = jmp r/m32
    // (and the /3 /5 far forms) - without this the region picker admits
    // call/jmp-through-memory into a "straight-line" region, and the woven
    // buffer's branch/call escapes into int3-padded host code (t32deep
    // deterministic crash with >=6 plans; the x64 decoder flags these via
    // the same ff_indirect path)
    let (is_branch, is_call) = match modrm_reg {
        Some(2) | Some(3) if op == 0xFF => (false, true),
        Some(4) | Some(5) if op == 0xFF => (true, false),
        _ => (is_branch, is_call),
    };
    // FF /6 = push r/m32: stack-touching like the 0x50-0x6A forms above, but
    // the opcode list misses it - a buffer that pushes unbalances the
    // runtime's calibrated stack frames and its final ret lands wild
    if op == 0xFF && modrm_reg == Some(6) { uses_rsp_mem = true; }
    let target = if (is_branch || is_call) && imm_size > 0 {
        let rel_off = p - imm_size;
        let rel = match imm_size {
            1 => *code.get(rel_off)? as i8 as i32,
            4 => i32::from_le_bytes(code.get(rel_off..rel_off + 4)?.try_into().ok()?),
            _ => return None,
        };
        Some((p as i32 + rel) as u32)
    } else { None };
    Some((NInsn {
        off: start as u32, len: (p - start) as u8, rex: 0, op, has_op2, op2,
        is_branch, is_cond, is_call, is_ret, is_rip_rel: false, uses_rsp_mem, has_gs, has_fs, target,
    }, p))
}

fn prefix_len_x86(code: &[u8], start: usize) -> u8 {
    let mut n = 0u8;
    while let Some(&b) = code.get(start + n as usize) {
        match b {
            0x66 | 0x67 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 | 0xF0 | 0xF2 | 0xF3 => n += 1,
            _ => break,
        }
    }
    n
}

/// Decode a full x86 function body (None if any instruction is unsupported).
pub fn decode_x86(code: &[u8]) -> Option<Vec<NInsn>> {
    let mut out = Vec::new();
    let mut p = 0usize;
    while p < code.len() {
        let (ins, np) = decode_one_x86(code, p)?;
        out.push(ins);
        p = np;
    }
    Some(out)
}

/// x86 body bound: first ret followed by int3 (same heuristic as x64).
pub fn body_prefix_x86(code: &[u8]) -> usize {
    let cap = code.len().min(16 * 1024);
    let mut p = 0usize;
    while p < cap {
        match decode_one_x86(code, p) {
            Some((ins, np)) => {
                if ins.is_ret && np < code.len() && code[np] == 0xCC { return np; }
                p = np;
            }
            None => return p.max(1),
        }
    }
    cap
}

