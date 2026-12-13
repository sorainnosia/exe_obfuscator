//! The Phase-1b weave pass: rewrite eligible methods so their linear regions
//! execute through the injected interpreter, live values crossing the
//! partition boundary through the keyed channel.
//!
//! Offset-preserving stitch: a region's bytes are overwritten IN PLACE with
//! `br <stitch>` + nops; the stitch (channel build -> call W -> decode
//! write-back -> `br <region end>`) is APPENDED after the original code, so
//! no original branch offset moves. The grown body is relocated into the .obf
//! carrier and the MethodDef RVA repointed. Run LAST in the pipeline.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::dotnet::{cli_header_file_offset, locate_streams_pub, method_body_code_range,
                    obf_carrier, rd32, rva_to_file_offset, Tables};
use super::asm::Asm;
use super::fragment::{compile_wide, Fragment, OUT_KEY_TWEAK};
use super::inject::{inject_weave_type, WeaveMethod};
use super::interp::{emit_interp, interp_localsig, interp_sig, LDELEM_I8, STELEM_I8};
use super::planner::Region;
use super::{ilwalk, span};
use super::schedule::{mix64, GOLDEN};

#[derive(Default, Debug)]
pub struct WeaveStats {
    pub methods_woven: usize,
    pub regions_woven: usize,
    pub cells: usize,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { I4, I8, Ref, Other }

pub fn read_c(b: &[u8], p: usize) -> Option<(u32, usize)> {
    let b0 = *b.get(p)?;
    if b0 & 0x80 == 0 { Some((b0 as u32, p + 1)) }
    else if b0 & 0xC0 == 0x80 {
        Some((((b0 & 0x3F) as u32) << 8 | *b.get(p + 1)? as u32, p + 2))
    } else {
        Some((((b0 & 0x1F) as u32) << 24 | (*b.get(p + 1)? as u32) << 16
            | (*b.get(p + 2)? as u32) << 8 | *b.get(p + 3)? as u32, p + 4))
    }
}

/// Advance past one type starting AT its element byte; returns the position
/// after the whole type.
fn skip_type(b: &[u8], p: usize) -> Option<usize> {
    let k = *b.get(p)?;
    let p = p + 1;
    match k {
        // read_c returns (value, ABSOLUTE new position) - use it directly
        0x11 | 0x12 | 0x13 | 0x14 | 0x1E => { let (_, q) = read_c(b, p)?; Some(q) }
        0x0F | 0x10 | 0x1D => skip_type(b, p),
        0x15 => {
            // genericinst: kind byte + token + argc + args
            let _et = *b.get(p)?;
            let (_, n) = read_c(b, p + 1)?;
            let mut q = n;
            let (ac, an) = read_c(b, q)?;
            q = an;
            for _ in 0..ac { q = skip_type(b, q)?; }
            Some(q)
        }
        0x1F | 0x20 => { let (_, q) = read_c(b, p)?; skip_type(b, q) }
        _ => Some(p),
    }
}

fn kind_of_elem(k: u8) -> Kind {
    match k {
        0x02..=0x09 => Kind::I4,
        0x0A | 0x0B | 0x18 | 0x19 => Kind::I8,
        0x0E | 0x1C | 0x12 | 0x1D => Kind::Ref, // string/object/class/array
        _ => Kind::Other,
    }
}

/// Parse a standalone locals blob ([0x07][count][types...]).
fn local_kinds(blob: &[u8]) -> Option<Vec<Kind>> {
    if blob[0] != 0x07 { return None }
    let (count, mut p) = read_c(blob, 1)?;
    let mut out = Vec::new();
    for _ in 0..count {
        out.push(kind_of_elem(*blob.get(p)?));
        p = skip_type(blob, p)?;
    }
    Some(out)
}

/// Param kinds raw-arg-indexed (arg0 = `this` for instance methods).
fn param_kinds(pe: &PEFile, tables: &Tables, blob_base: usize, rid: u32) -> Option<Vec<Kind>> {
    let sig_idx = tables.int_at(&pe.data, 0x06, rid - 1, 4)? as usize;
    let abs = blob_base + sig_idx;
    let (_l, n0) = crate::dotnet::read_compressed(&pe.data, abs)?;
    let mut p = abs + n0;
    let cc = *pe.data.get(p)?;
    p += 1;
    if cc & 0x10 != 0 { let (_g, n) = crate::dotnet::read_compressed(&pe.data, p)?; p += n; }
    let (np, n1) = crate::dotnet::read_compressed(&pe.data, p)?;
    p += n1;
    p = skip_type(&pe.data, p)?; // return type
    let mut kinds = Vec::new();
    if cc & 0x20 != 0 { kinds.push(Kind::Other) } // this
    for _ in 0..np {
        kinds.push(kind_of_elem(*pe.data.get(p)?));
        p = skip_type(&pe.data, p)?;
    }
    Some(kinds)
}

fn ldc_i8_split(a: &mut Asm, v: u64, seed: u64) {
    let s = mix64(seed);
    a.ldc_i8(s as i64);
    a.ldc_i8((s ^ v) as i64);
    a.op(0x61); // xor
}

/// Emit one stitch WITHOUT its final branch-back (appended raw by the
/// caller so it can point at the absolute region end).
fn emit_stitch(
    f: &Fragment,
    key0: u64,
    callsite: u32,
    int64_coded: u32,
    w_tok: u32,
    local_kind: &dyn Fn(u16) -> Kind,
    arg_kind: &dyn Fn(u16) -> Kind,
) -> Option<Vec<u8>> {
    let k = mix64(key0 ^ (callsite as u64).wrapping_mul(GOLDEN));
    let k_out = mix64(k ^ OUT_KEY_TWEAK);
    let n_cells = f.cells.len();
    let c_base = 1 + n_cells;
    let n_in = f.inputs.len();
    let n_out = f.outputs.len();
    let total = c_base + 2 + n_in + n_out;

    for &(is_arg, idx) in &f.inputs {
        let kind = if is_arg { arg_kind(idx) } else { local_kind(idx) };
        if kind == Kind::Other { return None }
    }
    for &(is_arg, idx) in &f.outputs {
        if is_arg { return None }
        if local_kind(idx) == Kind::Other { return None }
    }

    let mut a = Asm::new();
    let seed = key0 ^ ((callsite as u64) << 32);
    a.ldc_i4(total as i32);
    a.tok(0x8D, int64_coded); // newarr System.Int64
    a.op(0x25); a.ldc_i4(0); ldc_i8_split(&mut a, n_cells as u64, seed ^ 1); a.op(STELEM_I8);
    for (i, &c) in f.cells.iter().enumerate() {
        a.op(0x25); a.ldc_i4(1 + i as i32); ldc_i8_split(&mut a, c, seed ^ (2 + i as u64)); a.op(STELEM_I8);
    }
    a.op(0x25); a.ldc_i4(c_base as i32); ldc_i8_split(&mut a, k, seed ^ 0x10001); a.op(STELEM_I8);
    a.op(0x25); a.ldc_i4(c_base as i32 + 1); ldc_i8_split(&mut a, k_out, seed ^ 0x10002); a.op(STELEM_I8);
    for (i, &(is_arg, idx)) in f.inputs.iter().enumerate() {
        a.op(0x25);
        a.ldc_i4((c_base + 2 + i) as i32);
        if is_arg { a.ldarg(idx) } else { a.ldloc(idx) }
        a.op(0x6A); // conv.i8: no-op for i8, sign-extends i4
        ldc_i8_split(&mut a, k, seed ^ (0x20000 + i as u64));
        a.op(0x61);
        a.op(STELEM_I8);
    }
    a.op(0x25);
    a.op(0x14); // ldnull: object channel unused on the int-only path (spliced
                // fragments pass a real array)
    a.tok(0x28, w_tok); // call W(long[], object[])
    for (j, &(_, idx)) in f.outputs.iter().enumerate() {
        a.op(0x25);
        a.ldc_i4((c_base + 2 + n_in + j) as i32);
        a.op(LDELEM_I8);
        ldc_i8_split(&mut a, k_out, seed ^ (0x30000 + j as u64));
        a.op(0x61);
        if local_kind(idx) == Kind::I4 { a.op(0x69) } // conv.i4
        a.stloc(idx);
    }
    a.op(0x26); // pop arr
    let mut code = a.finish();
    code.push(0x38); // br <region end> - patched by the caller
    code.extend_from_slice(&[0; 4]);
    Some(code)
}

fn kind_vt(k: Kind) -> ilwalk::VT {
    match k { Kind::I4 | Kind::I8 => ilwalk::VT::Int, Kind::Ref => ilwalk::VT::Ref, _ => ilwalk::VT::Other }
}

/// call_info resolver: (nparams, hasthis, Option<ret VT>, per-param element
/// bytes). The element bytes let the planner carry ref-arg type tokens into
/// the stitch (castclass at spliced call sites).
fn make_call_info2<'a>(pe: &'a PEFile, tables: &'a Tables, blob_base: usize)
    -> impl Fn(u32, u16) -> Option<(i32, bool, Option<ilwalk::VT>, Vec<(u8, Option<u32>)>)> + 'a
{
    let data = &pe.data[..];
    move |tok: u32, _op: u16| {
        let table = (tok >> 24) as u8;
        let rid = tok & 0x00FF_FFFF;
        if rid == 0 { return None }
        let sig_col = match table { 0x06 => 4usize, 0x0A => 2, _ => return None };
        let sig_idx = tables.int_at(data, table, rid - 1, sig_col)? as usize;
        if sig_idx == 0 { return None }
        let abs = blob_base + sig_idx;
        let (_l, n0) = crate::dotnet::read_compressed(data, abs)?;
        let mut p = abs + n0;
        let cc = *data.get(p)?;
        p += 1;
        if cc & 0x10 != 0 { let (_g, n) = crate::dotnet::read_compressed(data, p)?; p += n; }
        let (np, n1) = crate::dotnet::read_compressed(data, p)?;
        p += n1;
        // return type
        let rk = *data.get(p)?;
        let ret = match rk {
            0x01 => None,                                   // void
            0x02..=0x0B | 0x18 | 0x19 => Some(ilwalk::VT::Int),
            0x0E | 0x1C | 0x12 | 0x1D => Some(ilwalk::VT::Ref),
            _ => return None,                               // float/struct/byref: unsupported
        };
        let mut params: Vec<(u8, Option<u32>)> = Vec::with_capacity(np as usize);
        let mut q = skip_type(data, p)?; // past the RETURN type before params
        for _ in 0..np {
            let t = *data.get(q)?;
            q += 1;
            let tok = match t {
                0x11 | 0x12 => { // valuetype/class: TypeDefOrRefEncoded follows
                    let (v, _n) = crate::dotnet::read_compressed(data, q)?;
                    q += _n;
                    Some(v)
                }
                _ => None,
            };
            params.push((t, tok));
            if t != 0x11 && t != 0x12 { q = skip_type(data, q - 1)?; }
        }
        Some((np as i32, cc & 0x20 != 0, ret, params))
    }
}

#[allow(clippy::too_many_arguments)]
fn make_call_info<'a>(pe: &'a PEFile, tables: &'a Tables, blob_base: usize)
    -> impl Fn(u32, u16) -> Option<(i32, bool, Option<ilwalk::VT>)> + 'a
{
    let inner = make_call_info2(pe, tables, blob_base);
    move |t, o| inner(t, o).map(|(n, h, r, _)| (n, h, r))
}

/// field_kind resolver (static + instance fields; instance receivers ride the
/// object channel)
fn make_field_kind<'a>(pe: &'a PEFile, tables: &'a Tables, blob_base: usize)
    -> impl Fn(u32) -> Option<ilwalk::VT> + 'a
{
    let data = &pe.data[..];
    move |tok: u32| {
        let table = (tok >> 24) as u8;
        let rid = tok & 0x00FF_FFFF;
        if rid == 0 { return None }
        // Field sig: [0x06][type]
        let sig_idx = match table {
            0x04 => tables.int_at(data, 0x04, rid - 1, 2)?,   // FieldDef sig col
            0x0A => tables.int_at(data, 0x0A, rid - 1, 2)?,   // MemberRef sig col
            _ => return None,
        } as usize;
        if sig_idx == 0 { return None }
        let abs = blob_base + sig_idx;
        let (_l, n0) = crate::dotnet::read_compressed(data, abs)?;
        let t = *data.get(abs + n0)?;
        Some(match t {
            0x02..=0x0B | 0x18 | 0x19 => ilwalk::VT::Int,
            0x0E | 0x1C | 0x12 | 0x1D => ilwalk::VT::Ref,
            _ => return None,
        })
    }
}

struct Plan {
    rid: u32,
    rva: u32,
    lsig_tok: u32,
    spans: Vec<span::Span>,
}

pub fn weave_assembly(pe: &mut PEFile, build_secret: u64) -> Result<WeaveStats> {
    let mut stats = WeaveStats::default();
    let cli = cli_header_file_offset(pe).ok_or_else(|| anyhow::anyhow!("no CLI header"))?;
    if rd32(&pe.data, cli + 64) != 0 { anyhow::bail!("ReadyToRun image") }
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let Some((blob_base, _)) = streams.blob else { anyhow::bail!("no #Blob heap") };

    // already woven? (the earlier hook ran - the type name may have been
    // renamed, so match on the interpreter's signature blob instead)
    {
        let is_interp = |rid: u32| -> bool {
            let Some(sig_idx) = tables.int_at(&pe.data, 0x06, rid - 1, 4) else { return false };
            let abs = blob_base + sig_idx as usize;
            let Some((len, n0)) = crate::dotnet::read_compressed(&pe.data, abs) else { return false };
            if len as usize != super::interp::interp_sig().len() { return false }
            let Some(blob) = pe.data.get(abs + n0..abs + n0 + len as usize) else { return false };
            blob == super::interp::interp_sig()
        };
        for rid in 1..=tables.rows[0x06] {
            if tables.int_at(&pe.data, 0x06, rid - 1, 0).unwrap_or(0) != 0 && is_interp(rid) {
                return Ok(stats); // nothing new to do
            }
        }
    }

    // ---- pass 1: plan spans (read-only) ----
    let mut plans: Vec<Plan> = Vec::new();
    {
    let resolve = super::dotnet_report::make_resolver_pub(pe, &tables, blob_base);
    for rid in 1..=tables.rows[0x06] {
        let Some(rva) = tables.int_at(&pe.data, 0x06, rid - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, rid - 1, 2).unwrap_or(0);
        if flags & 0x2000 != 0 || flags & 0x0100 != 0 { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let b0 = pe.data[fo];
        let fat = b0 & 0x3 == 0x3;
        if fat && (u16::from_le_bytes(pe.data[fo..fo + 2].try_into().unwrap()) & 0x8 != 0) { continue }
        let Some((_code_off, code_size)) = method_body_code_range(&pe.data, fo) else { continue };
        if code_size == 0 { continue }
        let Some(code) = pe.data.get(fo + 12..fo + 12 + code_size).map(|s| s.to_vec()) else { continue };
        let lkinds: Vec<Kind> = if fat {
            // LocalVarSigTok indexes the StandAloneSig TABLE; its row holds
            // the actual #Blob index
            let lsig = rd32(&pe.data, fo + 8);
            let srid = lsig & 0x00FF_FFFF;
            tables.int_at(&pe.data, 0x11, srid - 1, 0)
                .and_then(|bi| {
                    let abs = blob_base + bi as usize;
                    crate::dotnet::read_compressed(&pe.data, abs)
                        .and_then(|(len, n0)| pe.data.get(abs + n0..abs + n0 + len as usize)
                            .and_then(|b| local_kinds(b)))
                })
                .or_else(|| {
                    if std::env::var_os("EXEOBF_WDBG").is_some() {
                        let bi = tables.int_at(&pe.data, 0x11, srid - 1, 0);
                        let abs = bi.map(|b| blob_base + b as usize);
                        let rc = abs.and_then(|a| crate::dotnet::read_compressed(&pe.data, a));
                        let lk = match (abs, rc) {
                            (Some(a), Some((len, n0))) => {
                                let sl = pe.data.get(a + n0..a + n0 + len as usize);
                                format!("slice={:?} lk={:?}", sl.map(|s| s.len()),
                                    sl.and_then(|s| local_kinds(s)).map(|v| v.len()))
                            }
                            other => format!("abs={:?}", other.0),
                        };
                        eprintln!("[wdbg] rid {} lsig={:#x} srid={} bi={:?} abs={:?} rc={:?} {}",
                            rid, lsig, srid, bi, abs, rc.map(|(l, _)| l), lk);
                    }
                    None
                })
                .unwrap_or_default()
        } else { Vec::new() };
        let Some(pkinds) = param_kinds(pe, &tables, blob_base, rid) else { continue };
        let lv = |i: u16| lkinds.get(i as usize).copied().unwrap_or(Kind::Other);
        let av = |i: u16| pkinds.get(i as usize).copied().unwrap_or(Kind::Other);
        let call_info = make_call_info2(pe, &tables, blob_base);
        let field_kind = make_field_kind(pe, &tables, blob_base);
        let live = {
            let Some(ins0) = ilwalk::decode(&code) else { continue };
            let Some(bl0) = ilwalk::build_cfg(&ins0) else { continue };
            ilwalk::liveness_per_insn(&ins0, &bl0)
        };
        if std::env::var_os("EXEOBF_WDBG").is_some() && rid <= 2 {
            eprintln!("[wdbg] rid {} code {:02x?}", rid, &code[..code.len().min(80)]);
        }
        let spans0 = span::plan_spans(&code, &resolve, &call_info, &field_kind,
            &|i| kind_vt(lv(i)), &|i| kind_vt(av(i)),
            &live.0, &live.1);
        if std::env::var_os("EXEOBF_WDBG").is_some() && spans0.is_none() {
            eprintln!("[wdbg] rid {} plan_spans returned None", rid);
        }
        let spans = spans0.unwrap_or_default();
        let spans: Vec<span::Span> = spans.into_iter().take(6).collect();
        if spans.is_empty() {
            if std::env::var_os("EXEOBF_WDBG").is_some() {
                eprintln!("[wdbg] rid {} spans EMPTY (lkinds={} pkinds={:?} code={}B)", rid, lkinds.len(), pkinds, code.len());
            }
            continue
        }
        if std::env::var_os("EXEOBF_WDBG").is_some() {
            eprintln!("[wdbg] rid {} spans={}", rid, spans.len());
        }
        plans.push(Plan { rid, rva, lsig_tok: if fat { rd32(&pe.data, fo + 8) } else { 0 }, spans });
    }
    }
    if plans.is_empty() { return Ok(stats) }
    // ---- pass 2: inject the interpreter ----
    let inj = inject_weave_type(pe, "Wv",
        &[("System", "Int64"), ("System", "Object"), ("System", "Byte"), ("System", "Char")],
        &[crate::weave::inject::WeaveMemberRef {
            ns: "System", type_name: "String", member_name: ".ctor",
            sig: vec![0x20, 0x01, 0x01, 0x1D, 0x03], // instance void (char[])
        }],
        |extra| {
        let tok = |i: usize| 0x0100_0000 | (extra[i] >> 2);
        vec![WeaveMethod {
            name: "W".into(),
            sig: interp_sig(),
            localsig: interp_localsig(),
            code: emit_interp(tok(0), tok(1), tok(2)),
        }]
    })?;
    let w_tok = inj.tokens[0];
    let int64_coded = 0x0100_0000 | (inj.extra_typerefs[0] >> 2);
    let object_coded = 0x0100_0000 | (inj.extra_typerefs[1] >> 2);
    let char_coded = 0x0100_0000 | (inj.extra_typerefs[3] >> 2);
    let string_ctor = inj.memberrefs[0];
    // protect the interpreter body from any later IL rewriter
    {
        let streams = locate_streams_pub(pe)?;
        let tables = Tables::compute(&pe.data, streams.tables)?;
        let rid = w_tok & 0x00FF_FFFF;
        if let Some(rva) = tables.int_at(&pe.data, 0x06, rid - 1, 0) {
            if let Ok(mut v) = crate::dotnet::VM_INTERP_RVAS.lock() { v.push(rva); }
        }
    }

    // ---- pass 3: rewrite each planned method ----
    for plan in &plans {
        let streams = locate_streams_pub(pe)?;
        let tables = Tables::compute(&pe.data, streams.tables)?;
        // fresh #Blob base: the outer blob_base predates the interpreter
        // injection, which MOVED the heaps into the carrier
        let Some((blob_base, _blob_size)) = streams.blob else { continue };
        let Some(fo) = rva_to_file_offset(pe, plan.rva) else { continue };
        let Some((_co, code_size)) = method_body_code_range(&pe.data, fo) else { continue };
        let Some(code) = pe.data.get(fo + 12..fo + 12 + code_size).map(|s| s.to_vec()) else { continue };
        let key0 = mix64(build_secret ^ (plan.rid as u64).wrapping_mul(GOLDEN));

        // extend the method's localsig with two object slots (channel +
        // scratch) so the stitch can hold them in locals
        let (new_lsig, n_locs) = {
            let old_blob: Vec<u8> = if plan.lsig_tok != 0 {
                let srid = plan.lsig_tok & 0x00FF_FFFF;
                let bi = tables.int_at(&pe.data, 0x11, srid - 1, 0).map(|v| v as usize).unwrap_or(0);
                let abs = blob_base + bi;
                crate::dotnet::read_compressed(&pe.data, abs)
                    .and_then(|(len, n0)| pe.data.get(abs + n0..abs + n0 + len as usize).map(|b| b.to_vec()))
                    .unwrap_or_default()
            } else {
                vec![0x07, 0x00]
            };
            // parse the count, then append two SZARRAY OBJECT entries
            let (count, _) = read_c(&old_blob, 1).unwrap_or((0, 2));
            let mut nb = Vec::with_capacity(old_blob.len() + 6);
            nb.push(0x07);
            crate::dotnet::read_compressed(&old_blob, 1); // touch for side-effect-free clarity
            // rebuild: [07][count+2][old types...][1D 0C][1D 0C]
            // write count as compressed (count+2 < 0x80 for any sane method)
            let ncount = count + 2;
            if ncount < 0x80 { nb.push(ncount as u8) } else { nb.push(0x80 | (ncount >> 8) as u8); nb.push(ncount as u8) }
            // copy the original type bytes (everything after [07][count...])
            let (_, n0) = read_c(&old_blob, 1).unwrap_or((0, 2));
            nb.extend_from_slice(&old_blob[n0..]);
            nb.extend_from_slice(&[0x1D, 0x1C, 0x1C]); // CH = object[], SCRATCH = object (0x0C would be R4!)
            if std::env::var_os("EXEOBF_WDBG").is_some() {
                eprintln!("[wlsig] rid {} old_tok={:#x} old_blob={:02x?} new_blob={:02x?}", plan.rid, plan.lsig_tok, &old_blob[..old_blob.len().min(24)], &nb[..nb.len().min(24)]);
            }
            (nb, count as u16)
        };
        let new_lsig_tok = if new_lsig.len() > 2 {
            crate::weave::inject::append_sas_row(pe, &new_lsig).unwrap_or(plan.lsig_tok)
        } else {
            plan.lsig_tok
        };
        let string_tok = {
            let mut tok = 0u32;
            for tr in 1..=tables.rows[0x01] {
                let n = crate::dotnet::heap_string(&pe.data, streams.strings.0 + tables.int_at(&pe.data, 0x01, tr - 1, 1).unwrap_or(0) as usize);
                let ns = crate::dotnet::heap_string(&pe.data, streams.strings.0 + tables.int_at(&pe.data, 0x01, tr - 1, 2).unwrap_or(0) as usize);
                if n == "String" && ns == "System" { tok = 0x0100_0000 | tr; break }
            }
            tok
        };
        let tk = span::StitchTokens {
            int64_tok: int64_coded,
            object_tok: object_coded,
            char_tok: char_coded,
            string_ctor_mr: string_ctor,
            string_tok,
            w_tok,
            ch_local: n_locs,
            scratch_local: n_locs + 1,
        };
        let _ = new_lsig_tok;
        let us_heap = |tok: u32| -> Option<Vec<u8>> {
            let (us_base, _us_size) = streams.us?;
            let off = (tok & 0x00FF_FFFF) as usize;
            let abs = us_base + off;
            let (len, n0) = crate::dotnet::read_compressed(&pe.data, abs)?;
            let bytes = pe.data.get(abs + n0..abs + n0 + len as usize)?;
            // strip the trailing terminal flag byte
            let end = if len >= 1 { (len - 1) as usize } else { 0 };
            Some(bytes[..end].to_vec())
        };
        let mut new_code = code.clone();
        // (start, end, stitch_off, il)
        let mut stitches: Vec<(u32, u32, u32, Vec<u8>)> = Vec::new();
        let mut cursor = code_size as u32;
        let mut ok = true;
        for sp in &plan.spans {
            let conv_i4 = |i: u16| -> bool {
            let streams = locate_streams_pub(pe).ok();
            let _ = streams;
            // kind lookup via the current tables
            lkinds_for(pe, plan.rid).map(|k| k.get(i as usize).copied() == Some(Kind::I4)).unwrap_or(true)
        };
        let Some(il) = span::emit_stitch_span(&sp.segs, key0, tk, &conv_i4, &us_heap) else {
                if std::env::var_os("EXEOBF_WDBG").is_some() { eprintln!("[wdbg] rid {} span emit failed", plan.rid); }
                ok = false; break;
            };
            cursor += il.len() as u32;
            stitches.push((sp.start_off, sp.end_off, cursor - il.len() as u32, il));
        }
        if !ok { continue }
        for &(s, e, off, _) in &stitches {
            let rel = off as i64 - (s as i64 + 5);
            new_code[s as usize] = 0x38;
            new_code[s as usize + 1..s as usize + 5].copy_from_slice(&(rel as i32).to_le_bytes());
            for b in &mut new_code[s as usize + 5..e as usize] { *b = 0x00 }
        }
        let mut code_out = new_code;
        {
            let mut base = code_size as usize;
            for &(_, e, _, ref il) in &stitches {
                debug_assert_eq!(code_out.len(), base);
                let br_at = code_out.len() + il.len() - 5;
                code_out.extend_from_slice(il);
                let rel = e as i64 - (br_at as i64 + 5);
                code_out[br_at] = 0x38;
                code_out[br_at + 1..br_at + 5].copy_from_slice(&(rel as i32).to_le_bytes());
                base += il.len();
            }
        }

        let mut body: Vec<u8> = Vec::with_capacity(code_out.len() + 16);
        body.extend_from_slice(&0x3013u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&(code_out.len() as u32).to_le_bytes());
        body.extend_from_slice(&new_lsig_tok.to_le_bytes());
        body.extend_from_slice(&code_out);
        while body.len() % 4 != 0 { body.push(0) }

        let Some((_ci, crva, coff)) = obf_carrier(pe, 0) else { continue };
        if pe.data.len() < coff + body.len() { pe.data.resize(coff + body.len(), 0) }
        pe.data[coff..coff + body.len()].copy_from_slice(&body);
        {
            let opt = pe.pe_header_offset + 24;
            let fa = rd32(&pe.data, opt + 36).max(0x200) as u64;
            let sa = rd32(&pe.data, opt + 32).max(0x1000) as u64;
            let ci = pe.sections.iter().position(|s| s.name.trim_end_matches('\0') == ".obf").unwrap();
            let s = &mut pe.sections[ci];
            let vend = crva as u64 + body.len() as u64;
            s.virtual_size = (vend - s.virtual_address as u64) as u32;
            s.raw_size = ((s.virtual_size as u64 + fa - 1) / fa * fa) as u32;
            if pe.data.len() < s.raw_address as usize + s.raw_size as usize {
                pe.data.resize(s.raw_address as usize + s.raw_size as usize, 0);
            }
            // on-disk header too (pe.write() clones pe.data verbatim):
            // without this the woven method's stitch body RVA can map past
            // the declared raw size and post-write validation fails
            let h = s.header_offset;
            let vs = s.virtual_size;
            let rs = s.raw_size;
            pe.data[h + 8..h + 12].copy_from_slice(&vs.to_le_bytes());
            pe.data[h + 16..h + 20].copy_from_slice(&rs.to_le_bytes());
            let img_end = pe.sections.iter()
                .map(|x| x.virtual_address as u64
                    + ((x.virtual_size.max(x.raw_size) as u64 + sa - 1) / sa * sa))
                .max().unwrap_or(0);
            pe.data[opt + 56..opt + 60].copy_from_slice(&(img_end as u32).to_le_bytes());
        }
        patch_method_rva(pe, plan.rid, crva)?;
        if std::env::var_os("EXEOBF_WEAVE_NOREG").is_none() {
            if let Ok(mut v) = crate::dotnet::VM_INTERP_RVAS.lock() { v.push(crva); }
        }
        stats.methods_woven += 1;
        stats.regions_woven += plan.spans.iter()
            .map(|s| s.segs.iter().filter(|g| matches!(g, span::Seg::Frag { .. })).count()).sum::<usize>();
        stats.cells += plan.spans.iter().map(|s| s.segs.iter().map(|g| match g {
            span::Seg::Frag { f, .. } => f.frag.cells.len(),
            _ => 0,
        }).sum::<usize>()).sum::<usize>();
    }
    Ok(stats)
}

/// local kinds for a method via the CURRENT metadata (post-injection).
fn lkinds_for(pe: &PEFile, rid: u32) -> Option<Vec<Kind>> {
    let streams = locate_streams_pub(pe).ok()?;
    let tables = Tables::compute(&pe.data, streams.tables).ok()?;
    let (blob_base, _) = streams.blob?;
    let rva = tables.int_at(&pe.data, 0x06, rid - 1, 0)?;
    let fo = rva_to_file_offset(pe, rva)?;
    if pe.data[fo] & 0x3 != 0x3 { return Some(Vec::new()) }
    let lsig = rd32(&pe.data, fo + 8);
    let srid = lsig & 0x00FF_FFFF;
    let bi = tables.int_at(&pe.data, 0x11, srid - 1, 0)? as usize;
    let abs = blob_base + bi;
    let (len, n0) = crate::dotnet::read_compressed(&pe.data, abs)?;
    let blob = pe.data.get(abs + n0..abs + n0 + len as usize)?;
    local_kinds(blob)
}

fn patch_method_rva(pe: &mut PEFile, rid: u32, new_rva: u32) -> Result<()> {
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let off = tables.base[0x06] + (rid as usize - 1) * tables.row_size[0x06];
    pe.data[off..off + 4].copy_from_slice(&new_rva.to_le_bytes());
    Ok(())
}
