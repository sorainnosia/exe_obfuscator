//! Spliced-span planner and stitch emitter (Phase 1c).
//!
//! A SPAN is a run of segments starting at an empty-stack boundary:
//!   [Frag][Splice][Frag][Splice]...[Frag]   (ends empty-stack)
//! Fragments weave through the interpreter as before but with a generalized
//! boundary contract: typed eval-stack values cross via the channels (ints in
//! the long channel, refs in the object channel). Splices execute NATIVELY in
//! the stitch:
//!   * call/callvirt/newobj - original token verbatim (args decoded from the
//!     previous fragment's exit stack; result feeds the next fragment)
//!   * ldstr                - materialized from XOR-split char constants
//!   * ldsfld/stsfld        - original token verbatim, value via channels

use super::ilwalk::{self, IlInsn, VT};
use super::splice::{compile_spliced, SpliceFrag};
use super::schedule::{mix64, GOLDEN};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SK {
    Call { opcode: u8, token: u32 },
    NewObj { token: u32 },
    LdStr { token: u32 },
    LdSf { token: u32 },
    StSf { token: u32 },
}

#[derive(Debug, Clone)]
pub enum Seg {
    Frag { f: SpliceFrag, callsite: u32 },
    Splice { kind: SK, ret: Option<VT>, arg_types: Vec<VT>,
        /// per exit-stack-slot castclass token (string args etc.)
        cast: Vec<Option<u32>>,
        /// per int-exit-slot param width (0x08 = push int32, 0x0A = int64)
        iwidth: Vec<u8>,
        /// exit-stack values UNDER the popped args that survive the splice
        /// (per channel): routed to the next fragment's channel stack-in
        /// area instead of the physical eval stack
        surv_int: usize,
        surv_ref: usize },
}

#[derive(Debug, Clone)]
pub struct Span {
    pub start_off: u32,
    pub end_off: u32,
    pub segs: Vec<Seg>,
}

pub fn is_splice_op(op: u16) -> bool {
    // Spliced spans (call/newobj/ldsfld/stsfld executed natively in the
    // stitch, with under-arg survivors routed through the channel) are
    // enabled by default; set EXEOBF_WSPLICE=0 to fall back to weaving only
    // the int-only runs between them. ldstr materialization
    // (new string(char[]) from XOR-split constants) stays opt-in behind
    // EXEOBF_WLDSTR until broader validation.
    let on = std::env::var_os("EXEOBF_WSPLICE").map(|v| v != "0").unwrap_or(true);
    let ldstr_on = std::env::var_os("EXEOBF_WLDSTR").is_some();
    on && (matches!(op, 0x28 | 0x6F | 0x73 | 0x7E | 0x80) || (ldstr_on && op == 0x72))
}

/// Plan spans for one method body. `live_l`/`live_a` are per-instruction
/// (live BEFORE the instruction). Returns spans with >= 1 fragment each.
#[allow(clippy::too_many_arguments)]
fn plan_spans_inner(
    code: &[u8],
    resolve: &dyn Fn(u32, u16) -> Option<(i32, bool, bool)>,
    call_info: &dyn Fn(u32, u16) -> Option<(i32, bool, Option<VT>, Vec<(u8, Option<u32>)>)>,
    field_kind: &dyn Fn(u32) -> Option<VT>,
    local_vt: &dyn Fn(u16) -> VT,
    arg_vt: &dyn Fn(u16) -> VT,
    live_l: &[Vec<u16>],
    live_a: &[Vec<u16>],
) -> Option<Vec<Span>> {
    macro_rules! dbg { ($m:expr) => { if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] None at {}", $m); } } }
    let Some(insns) = ilwalk::decode(code) else { dbg!("decode"); return None };
    let Some(blocks) = ilwalk::build_cfg(&insns) else { dbg!("cfg"); return None };
    let Some(deltas) = ilwalk::deltas(&insns, resolve) else { dbg!("deltas"); return None };
    let Some(depths) = ilwalk::stack_depths(&insns, &blocks, &deltas) else { dbg!("depths"); return None };

    // every branch target in the method: a span whose INTERIOR (anything
    // after its first instruction, before its end) contains a branch target
    // is corrupting - e.g. a for-loop's entry branch jumps straight into the
    // condition at the span's interior, landing in the nop filler and never
    // running the stitch. Reject such spans.
    let mut targets: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for ins in &insns {
        match ins.operand {
            Operand::I32(t) if ilwalk::is_cond_branch(ins.op) || ilwalk::is_uncond_branch(ins.op) => {
                targets.insert(t as u32);
            }
            Operand::Switch(ref ts) => { for &t in ts { targets.insert(t); } }
            _ => {}
        }
    }

    let mut spans = Vec::new();
    let mut i = 0usize;
    while i < insns.len() {
        // span starts only at empty-stack instruction boundaries
        if depths[i] != Some(0) { i += 1; continue }
        let start_off = insns[i].offset;
        let mut segs: Vec<Seg> = Vec::new();
        let mut j = i;
        let mut entry: Vec<VT> = Vec::new();
        let mut dead = false;
        while j < insns.len() {
            // collect fragment instructions up to the next splice/branch/end
            let fstart = j;
            while j < insns.len()
                && !is_splice_op(insns[j].op)
                && !ilwalk::is_cond_branch(insns[j].op)
                && !ilwalk::is_uncond_branch(insns[j].op)
                && !ilwalk::is_terminator(insns[j].op)
                && insns[j].op != 0x45
            {
                j += 1;
            }
            // trim to the last empty-stack boundary (a plain branch ends the
            // span at the nearest depth-0 point, not at the branch itself)
            let mut split = j;
            if !(j < insns.len() && is_splice_op(insns[j].op)) {
                let mut t = j;
                while t > fstart && t < insns.len() && depths[t] != Some(0) { t -= 1; }
                split = t;
                if split == fstart && entry.is_empty() {
                    // nothing weaveable before this branch
                    dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); }
                    break;
                }
            }
            let jx = split;
            let Some(lin) = live_l.get(fstart).zip(live_a.get(fstart)) else { dbg!("live_in"); return None };
            let live_in = (lin.0.clone(), lin.1.clone());
            let at_splice = jx < insns.len() && is_splice_op(insns[jx].op);
            let exit: Vec<VT> = if at_splice {
                // include the splice instruction, seeded with the entry
                // stack: its pre-stack IS the fragment exit stack.
                // Unsupported ops inside (newarr, stelem, ...) make typing
                // fail - kill THIS span only, not the whole method.
                let frag_ins = &insns[fstart..=jx];
                let ci3b = |t: u32, o: u16| call_info(t, o).map(|(n, h, r, _)| (n, h, r));
                match ilwalk::stack_types(frag_ins, local_vt, arg_vt, &ci3b, field_kind, &entry) {
                    Some(sts) => match sts.last() {
                        Some(last) => last.clone(),
                        None => { dead = true; break }
                    },
                    None => { if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead L{} stack_types fstart={} jx={}", line!(), fstart, jx); } dead = true; break }
                }
            } else {
                Vec::new()
            };
            let frag_ins: Vec<IlInsn> = insns[fstart..jx].to_vec();
            if frag_ins.is_empty() && at_splice && entry.is_empty() {
                // splice with no preceding fragment (e.g. argless call at a
                // statement boundary): emit the splice alone
            } else {
                match compile_spliced(&frag_ins, (&live_in.0, &live_in.1),
                    (&live_l.get(jx).filter(|_| true).map(|v| v.clone()).unwrap_or_default(), &live_a.get(jx).map(|v| v.clone()).unwrap_or_default()),
                    &entry, &exit, local_vt, arg_vt) {
                    Some(f) => segs.push(Seg::Frag { f, callsite: segs.len() as u32 }),
                    None => { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead L{} fstart={} jx={} fragops={:?} entry={:?} exit={:?}", line!(), fstart, jx, frag_ins.iter().map(|i| i.op).collect::<Vec<_>>(), entry, exit); } break }
                }
            }
            j = jx;
            if j >= insns.len() { break }
            let insn = &insns[j];
            if is_splice_op(insn.op) {
                let (kind, ret, params) = match insn.op {
                    0x28 | 0x6F => {
                        let Operand::Token(t) = insn.operand else { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break };
                        let (_n, _h, r, ps) = match call_info(t, insn.op) { Some(v) => v, None => { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break } };
                        (SK::Call { opcode: insn.op as u8, token: t }, r, ps)
                    }
                    0x73 => {
                        let Operand::Token(t) = insn.operand else { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break };
                        (SK::NewObj { token: t }, Some(VT::Ref), Vec::new())
                    }
                    0x72 => {
                        let Operand::Token(t) = insn.operand else { dead = true; break };
                        (SK::LdStr { token: t }, Some(VT::Ref), Vec::new())
                    }
                    0x7E => {
                        let Operand::Token(t) = insn.operand else { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break };
                        match field_kind(t) { Some(k) => (SK::LdSf { token: t }, Some(k), Vec::new()), None => { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break } }
                    }
                    0x80 => {
                        let Operand::Token(t) = insn.operand else { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break };
                        match field_kind(t) { Some(k) => (SK::StSf { token: t }, None, Vec::new()), None => { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break } }
                    }
                    _ => { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break }
                };
                let arg_types = exit.clone();
                // values UNDER the popped args survive the call and precede
                // the result in the next fragment's entry stack
                let pops: usize = match kind {
                    SK::Call { opcode, token } => {
                        let Some((n, hasthis, _, _)) = call_info(token, opcode as u16) else { dbg!("pops call_info"); return None };
                        n as usize + if opcode == 0x6F || hasthis { 1 } else { 0 }
                    }
                    SK::NewObj { token } => match call_info(token, 0x73) { Some(v) => v.0 as usize, None => { dbg!("newobj call_info"); return None } },
                    SK::LdStr { .. } | SK::LdSf { .. } => 0,
                    SK::StSf { .. } => 1,
                };
                if pops > exit.len() { dead = true; break }
                let mut cast: Vec<Option<u32>> = vec![None; exit.len()];
                let mut iwidth: Vec<u8> = vec![0x0A; exit.len()];
                if let SK::Call { opcode, .. } = kind {
                    let recv = if opcode == 0x6F { 1 } else { 0 };
                    let base = exit.len() - pops + recv;
                    for (k, &(elem, tok)) in params.iter().enumerate() {
                        if base + k >= exit.len() { break }
                        cast[base + k] = match elem {
                            0x0E => Some(u32::MAX),
                            0x11 | 0x12 => tok,
                            _ => None,
                        };
                        iwidth[base + k] = match elem {
                            0x0A | 0x0B => 0x0A,
                            0x02..=0x09 | 0x18 | 0x19 => 0x08,
                            _ => 0x0A,
                        };
                    }
                }
                let mut next: Vec<VT> = exit[..exit.len() - pops].to_vec();
                if let Some(r) = ret { next.push(r); }
                // survivors (exit values under the popped args) per channel
                let (mut surv_int, mut surv_ref) = (0usize, 0usize);
                for &v in &exit[..exit.len() - pops] {
                    match v { VT::Int => surv_int += 1, VT::Ref => surv_ref += 1, _ => {} }
                }
                segs.push(Seg::Splice { kind, ret, arg_types, cast, iwidth, surv_int, surv_ref });
                entry = next;
                j += 1;
                if j < insns.len() && depths.get(j).copied().flatten() != Some(0) && entry.is_empty() {
                    // after a void splice the stack must be empty
                    dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break;
                }
                if j >= insns.len() { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break }
            } else {
                break; // branch/terminator: span ends
            }
            if segs.len() > 16 { dead = true; if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wsp] dead at line L{} j={} fstart={}", line!(), j, fstart); } break }
        }
        let end_off = if j < insns.len() {
            insns[j].offset // exclusive: the instruction AT j is not woven
        } else {
            insns.last().map(|i| i.offset + i.len).unwrap_or(0)
        };
        let n_frags = segs.iter().filter(|s| matches!(s, Seg::Frag { .. })).count();
        let interior_targeted = (i + 1..j.min(insns.len())).any(|k| targets.contains(&insns[k].offset));
        if interior_targeted {
            if std::env::var_os("EXEOBF_WDBG").is_some() {
                eprintln!("[wsp] span {}..{} rejected: interior branch target", start_off, end_off);
            }
            i += 1;
            continue;
        }
        if !dead && n_frags > 0 && end_off - start_off >= 8 && !entry.is_empty() == false {
            spans.push(Span { start_off, end_off, segs });
            i = j.max(i + 1);
        } else {
            i += 1;
        }
    }
    Some(spans)
}

use ilwalk::Operand;

/// Total channel slots across the span (persistent single array).

#[allow(clippy::too_many_arguments)]
pub fn plan_spans(
    code: &[u8],
    resolve: &dyn Fn(u32, u16) -> Option<(i32, bool, bool)>,
    call_info: &dyn Fn(u32, u16) -> Option<(i32, bool, Option<VT>, Vec<(u8, Option<u32>)>)>,
    field_kind: &dyn Fn(u32) -> Option<VT>,
    local_vt: &dyn Fn(u16) -> VT,
    arg_vt: &dyn Fn(u16) -> VT,
    live_l: &[Vec<u16>],
    live_a: &[Vec<u16>],
) -> Option<Vec<Span>> {
    let r = plan_spans_inner(code, resolve, call_info, field_kind, local_vt, arg_vt, live_l, live_a);
    if r.is_none() && std::env::var_os("EXEOBF_WDBG").is_some() {
        eprintln!("[wsp] plan_spans_inner None; decode/cfg/deps failed");
    }
    r
}

fn none_emit(line: u32) -> Option<Vec<u8>> {
    if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wem] None at line {}", line); }
    None
}

fn o_slots(segs: &[Seg]) -> usize {
    let mut m = 4usize;
    for s in segs {
        if let Seg::Frag { f, .. } = s {
            let int_area = f.n_int_in + f.int_out_locals.len() + f.int_stack_out;
            let ref_area = f.n_ref_in + f.ref_out_locals.len() + f.ref_stack_out;
            // header (ncells + cells + 2 keys) + int area + ref area
            m = m.max(1 + f.frag.cells.len() + 2 + int_area + ref_area + 1);
        }
    }
    m
}

#[derive(Clone, Copy)]
pub struct StitchTokens {
    pub int64_tok: u32,
    pub object_tok: u32,
    pub char_tok: u32,
    pub string_ctor_mr: u32,
    pub string_tok: u32,
    pub w_tok: u32,
    /// two extra locals appended to the woven method's localsig
    pub ch_local: u16,
    pub scratch_local: u16,
}

/// Channel layout inside the single object[] `ch` (absolute indices):
///   ch[0]          = ncells (boxed int)
///   ch[1..1+nc]    = cells (boxed longs)
///   ch[C]   = K, ch[C+1] = K'          where C = 1+nc
///   int area (relative base chan2 = C+2):
///     [0 .. n_int_in)                    int live-ins + int stack-ins
///     [n_int_in .. +int_out)             int live-out locals then int stack-outs
///   ref area (relative base rbase = n_int_in + int_out):
///     [rbase .. +n_ref_in)               ref stack-ins then ref live-in locals
/// Emit a span stitch using TWO extra locals in the woven method:
///   CH      (object[]) - the channel, held in a local: fills/decodes reload
///                        it, so the eval stack never buries it
///   SCRATCH (object)   - splices stash call results / materialized strings
///                        here, then store as (ch, idx, value) - the only
///                        operand order stelem accepts. This removes every
///                        stack-ordering problem (pre-index tricks etc.).
/// The caller appends the final `br` back to the span end (5-byte placeholder).
pub fn emit_stitch_span(
    segs: &[Seg],
    key0: u64,
    tk: StitchTokens,
    conv_i4: &dyn Fn(u16) -> bool,
    us_heap: &dyn Fn(u32) -> Option<Vec<u8>>,
) -> Option<Vec<u8>> {
    use super::asm::Asm;
    let (ch, scr) = (tk.ch_local, tk.scratch_local);
    let mut a = Asm::new();
    a.ldc_i4(o_slots(segs) as i32);
    a.tok(0x8D, tk.object_tok); // newarr object
    a.stloc(ch);

    for (si, seg) in segs.iter().enumerate() {
        match seg {
            Seg::Frag { f, callsite } => {
                let k = mix64(key0 ^ (*callsite as u64).wrapping_mul(GOLDEN));
                let k_out = mix64(k ^ super::fragment::OUT_KEY_TWEAK);
                let nc = f.frag.cells.len() as i32;
                let cbase = 1 + nc;
                let chan2 = cbase + 2;
                let int_out = (f.int_out_locals.len() + f.int_stack_out) as i32;
                let rbase = (f.n_int_in as i32) + int_out;
                // header + cells + keys
                a.ldloc(ch);
                a.ldc_i4(0); a.ldc_i4(nc); a.op(0x6A); a.tok(0x8C, tk.int64_tok); a.op(0xA2);
                for (i, &c) in f.frag.cells.iter().enumerate() {
                    a.ldloc(ch);
                    a.ldc_i4(1 + i as i32);
                    a.ldc_i8(c as i64); a.tok(0x8C, tk.int64_tok); a.op(0xA2);
                }
                a.ldloc(ch);
                a.ldc_i4(cbase);
                a.ldc_i8(k as i64); a.tok(0x8C, tk.int64_tok); a.op(0xA2);
                a.ldloc(ch);
                a.ldc_i4(cbase + 1);
                a.ldc_i8(k_out as i64); a.tok(0x8C, tk.int64_tok); a.op(0xA2);
                // int live-ins
                for (slot, &(is_arg, idx)) in f.int_in.iter().enumerate() {
                    a.ldloc(ch);
                    a.ldc_i4(chan2 + slot as i32);
                    if is_arg { a.ldarg(idx) } else { a.ldloc(idx) }
                    a.op(0x6A); a.ldc_i8(k as i64); a.op(0x61);
                    a.tok(0x8C, tk.int64_tok); a.op(0xA2);
                }
                // ref live-ins
                for (slot, &idx) in f.ref_in_locals.iter().enumerate() {
                    a.ldloc(ch);
                    a.ldc_i4(chan2 + rbase + f.ref_stack_in as i32 + slot as i32);
                    a.ldloc(idx);
                    a.op(0xA2);
                }
                // call W
                a.ldloc(ch);
                a.tok(0x28, tk.w_tok);
                // int live-out write-backs
                for (j, &idx) in f.int_out_locals.iter().enumerate() {
                    a.ldloc(ch);
                    a.ldc_i4(chan2 + f.n_int_in as i32 + j as i32);
                    a.op(0x9A); a.tok(0xA5, tk.int64_tok);
                    a.ldc_i8(k_out as i64); a.op(0x61);
                    if conv_i4(idx) { a.op(0x69) }
                    a.stloc(idx);
                }
                // ref live-out write-backs
                for (j, &idx) in f.ref_out_locals.iter().enumerate() {
                    a.ldloc(ch);
                    a.ldc_i4(chan2 + rbase + f.n_ref_in as i32 + j as i32);
                    a.op(0x9A);
                    a.stloc(idx);
                }
                // decode exit stack in TRUE bottom-to-top order; the next
                // splice's cast map (string args) and iwidth map apply.
                // Values UNDER the splice's popped args (survivors) are NOT
                // pushed physically - they are copied channel-to-channel into
                // the NEXT fragment's stack-in area, re-encoded with that
                // fragment's input key, so the physical eval stack holds only
                // the splice's arguments and is empty after every splice.
                let (cast, iwidth): (&[Option<u32>], &[u8]) = match segs.get(si + 1) {
                    Some(Seg::Splice { cast, iwidth, .. }) => (cast, iwidth),
                    _ => (&[], &[]),
                };
                let (sv_int, sv_ref) = match segs.get(si + 1) {
                    Some(Seg::Splice { surv_int, surv_ref, .. }) => (*surv_int, *surv_ref),
                    _ => (0, 0),
                };
                let s_total = sv_int + sv_ref;
                // survivor destination: the fragment after the splice
                let (nf2, cs2) = match segs.get(si + 2) {
                    Some(Seg::Frag { f, callsite }) => (f, *callsite),
                    _ => {
                        if s_total > 0 { return none_emit(line!()); }
                        // no survivors: dummy target values (unused)
                        (f, *callsite)
                    }
                };
                if s_total > 0 {
                    // the next fragment's stack-in area = routed survivors +
                    // this splice's result (stored by the Splice arm below)
                    let (r_int, r_ref) = match segs.get(si + 1) {
                        Some(Seg::Splice { ret: Some(VT::Int), .. }) => (1usize, 0usize),
                        Some(Seg::Splice { ret: Some(VT::Ref), .. }) => (0usize, 1usize),
                        _ => (0, 0),
                    };
                    if sv_int + r_int != nf2.int_stack_in { return none_emit(line!()); }
                    if sv_ref + r_ref != nf2.ref_stack_in { return none_emit(line!()); }
                }
                let chan2_n = 1 + nf2.frag.cells.len() as i32 + 2;
                let rbase_n = (nf2.n_int_in + nf2.int_out_locals.len() + nf2.int_stack_out) as i32;
                let k_next = if s_total > 0 {
                    mix64(key0 ^ (cs2 as u64).wrapping_mul(GOLDEN))
                } else { 0 };
                {
                    let mut ii = 0usize;
                    let mut ri = 0usize;
                    for (mi, &v) in f.exit_order.iter().enumerate() {
                        if mi < s_total {
                            // survivor: channel-to-channel copy with re-key
                            match v {
                                VT::Int => {
                                    a.ldloc(ch);
                                    a.ldc_i4(chan2 + f.n_int_in as i32
                                        + f.int_out_locals.len() as i32 + ii as i32);
                                    a.op(0x9A); a.tok(0xA5, tk.int64_tok);
                                    a.ldc_i8(k_out as i64); a.op(0x61);
                                    a.ldc_i8(k_next as i64); a.op(0x61);
                                    a.tok(0x8C, tk.int64_tok);
                                    a.stloc(scr);
                                    a.ldloc(ch);
                                    a.ldc_i4(chan2_n + nf2.int_in.len() as i32 + ii as i32);
                                    a.ldloc(scr);
                                    a.op(0xA2);
                                    ii += 1;
                                }
                                VT::Ref => {
                                    a.ldloc(ch);
                                    a.ldc_i4(chan2 + rbase + f.n_ref_in as i32
                                        + f.ref_out_locals.len() as i32 + ri as i32);
                                    a.op(0x9A);
                                    a.stloc(scr);
                                    a.ldloc(ch);
                                    a.ldc_i4(chan2_n + rbase_n + ri as i32);
                                    a.ldloc(scr);
                                    a.op(0xA2);
                                    ri += 1;
                                }
                                _ => return none_emit(line!()),
                            }
                            continue;
                        }
                        match v {
                            VT::Int => {
                                a.ldloc(ch);
                                a.ldc_i4(chan2 + f.n_int_in as i32 + f.int_out_locals.len() as i32 + ii as i32);
                                a.op(0x9A); a.tok(0xA5, tk.int64_tok);
                                a.ldc_i8(k_out as i64); a.op(0x61);
                                if iwidth.get(mi) == Some(&0x08) { a.op(0x69) } else { a.op(0x6A) }
                                ii += 1;
                            }
                            VT::Ref => {
                                a.ldloc(ch);
                                a.ldc_i4(chan2 + rbase + f.n_ref_in as i32 + f.ref_out_locals.len() as i32 + ri as i32);
                                a.op(0x9A);
                                if let Some(Some(tok)) = cast.get(mi) {
                                    let tok = if *tok == u32::MAX { tk.string_tok } else { *tok };
                                    if tok != 0 { a.tok(0x74, tok); }
                                }
                                ri += 1;
                            }
                            _ => return none_emit(line!()),
                        }
                    }
                }
            }
            Seg::Splice { kind, ret, surv_int, surv_ref, .. } => {
                // the next fragment's layout (for the result slot); the result
                // lands AFTER the survivor stack-ins routed by the previous
                // fragment's exit decode. Int results must be encoded with the
                // NEXT fragment's input key - its LDIN decodes with K - while
                // ref results ride the object channel raw.
                let nf = match segs.get(si + 1) {
                    Some(Seg::Frag { f, .. }) => Some(f),
                    _ => None,
                };
                let k_nf = match segs.get(si + 1) {
                    Some(Seg::Frag { callsite, .. }) =>
                        mix64(key0 ^ (*callsite as u64).wrapping_mul(GOLDEN)),
                    _ => 0,
                };
                let encode_int_result = |a: &mut super::asm::Asm| {
                    a.op(0x6A);                    // conv.i8
                    a.ldc_i8(k_nf as i64); a.op(0x61); // xor K(next)
                    a.tok(0x8C, tk.int64_tok);     // box
                };
                match kind {
                    SK::Call { opcode, token } => {
                        a.tok(*opcode, *token);
                        if let (Some(r), Some(nf)) = (ret, nf) {
                            let idx = result_slot(nf, *r, *surv_int, *surv_ref);
                            if *r == VT::Int { encode_int_result(&mut a); }
                            a.stloc(scr);
                            a.ldloc(ch);
                            a.ldc_i4(idx);
                            a.ldloc(scr);
                            a.op(0xA2);
                        }
                    }
                    SK::NewObj { token } => {
                        let nf = nf?;
                        a.tok(0x73, *token);
                        let idx = result_slot(nf, VT::Ref, *surv_int, *surv_ref);
                        a.stloc(scr);
                        a.ldloc(ch);
                        a.ldc_i4(idx);
                        a.ldloc(scr);
                        a.op(0xA2);
                    }
                    SK::LdStr { token } => {
                        let nf = nf?;
                        let bytes = us_heap(*token)?;
                        if bytes.len() % 2 != 0 { return none_emit(line!()) }
                        let nch = (bytes.len() / 2) as i32;
                        a.ldc_i4(nch);
                        a.tok(0x8D, tk.char_tok); // newarr char
                        for c in 0..nch {
                            a.op(0x25); a.ldc_i4(c); a.ldc_i4(u16::from_le_bytes(
                                [bytes[c as usize * 2], bytes[c as usize * 2 + 1]]) as i32);
                            a.op(0x9D); // stelem.i2
                        }
                        a.tok(0x73, tk.string_ctor_mr); // new string(char[])
                        let idx = result_slot(nf, VT::Ref, *surv_int, *surv_ref);
                        a.stloc(scr);
                        a.ldloc(ch);
                        a.ldc_i4(idx);
                        a.ldloc(scr);
                        a.op(0xA2);
                    }
                    SK::LdSf { token } => {
                        let nf = nf?;
                        let vt = *ret.as_ref()?;
                        a.tok(0x7E, *token);
                        let idx = result_slot(nf, vt, *surv_int, *surv_ref);
                        if vt == VT::Int { encode_int_result(&mut a); }
                        a.stloc(scr);
                        a.ldloc(ch);
                        a.ldc_i4(idx);
                        a.ldloc(scr);
                        a.op(0xA2);
                    }
                    SK::StSf { token } => {
                        a.tok(0x80, *token);
                    }
                }
            }
        }
    }
    let mut code = a.finish();
    code.push(0x38); // br <span end> - patched by the caller
    code.extend_from_slice(&[0; 4]);
    Some(code)
}

/// channel slot that receives a splice result: int results land in the next


#[cfg(test)]
mod tests {
    use super::*;
    use crate::weave::ilwalk::{self, VT};

    fn kinds_int(_: u16) -> VT { VT::Int }
    fn call_none(_: u32, _: u16) -> Option<(i32, bool, Option<VT>, Vec<(u8, Option<u32>)>)> { None }
    fn field_none(_: u32) -> Option<VT> { None }

    #[test]
    fn plans_loop_body_spans() {
        // a=0 ; loop { a = a+1 } while a<10 ; ret
        let mut code = Vec::new();
        code.extend_from_slice(&[0x16, 0x0A]);                    // ldc.i4.0 stloc.0
        code.extend_from_slice(&[0x06, 0x17, 0x58, 0x19, 0x5A, 0x18, 0x58, 0x0A]);
        code.extend_from_slice(&[0x06, 0x1F, 0x0A, 0x32, 0xF3]);  // cond
        code.extend_from_slice(&[0x06, 0x2A]);                    // ldloc.0 ret
        let resolve = |_: u32, _| None;
        let ins = ilwalk::decode(&code).unwrap();
        let bl = ilwalk::build_cfg(&ins).unwrap();
        let live = ilwalk::liveness_per_insn(&ins, &bl);
        let spans = plan_spans(&code, &resolve, &call_none, &field_none,
            &kinds_int, &kinds_int, &live.0, &live.1).expect("plan");
        assert!(!spans.is_empty(), "expected spans, got none");
    }
}

/// channel slot that receives a splice result: int results land in the next
/// fragment's int stack-in area AFTER the routed survivors, refs in its ref
/// stack-in area after the ref survivors
fn result_slot(nf: &SpliceFrag, vt: VT, surv_int: usize, surv_ref: usize) -> i32 {
    let nc = nf.frag.cells.len() as i32;
    let chan2 = 1 + nc + 2;
    match vt {
        VT::Int => chan2 + nf.int_in.len() as i32 + surv_int as i32,
        _ => {
            let int_out = (nf.int_out_locals.len() + nf.int_stack_out) as i32;
            let rbase = (nf.n_int_in as i32) + int_out;
            chan2 + rbase + surv_ref as i32
        }
    }
}
