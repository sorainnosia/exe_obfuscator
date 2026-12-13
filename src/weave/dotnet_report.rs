//! Phase-0 .NET dry-run: walk every MethodDef of a managed PE, run the weave
//! planner, and print what Execution Weaving WOULD do. No bytes are modified -
//! Phase 1 consumes the same plans to emit the rewrite.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::dotnet::{cli_header_file_offset, heap_string, locate_streams_pub,
                    method_body_code_range, rva_to_file_offset, Tables};
use super::fragment::{chan_decode_out, chan_encode, compile_wide, simulate};
use super::planner::{find_regions, plan_method, Exclude, Intensity};

/// Signature-based call-delta resolver: (params, has_this, returns_value)
/// for MethodDef (0x06) and MemberRef (0x0A) tokens.
pub fn make_resolver_pub<'a>(pe: &'a PEFile, tables: &'a Tables, blob_base: usize)
    -> impl Fn(u32, u16) -> Option<(i32, bool, bool)> + 'a
{
    let blob_size = pe.data.len(); // upper bound is fine: read_compressed bounds-checks
    make_resolver(pe, tables, blob_base, blob_size)
}

fn make_resolver<'a>(pe: &'a PEFile, tables: &'a Tables, blob_base: usize, blob_size: usize)
    -> impl Fn(u32, u16) -> Option<(i32, bool, bool)> + 'a
{
    let data = &pe.data[..];
    move |tok: u32, _op: u16| {
        let table = (tok >> 24) as u8;
        let rid = tok & 0x00FF_FFFF;
        if rid == 0 { return None }
        let sig_col = match table { 0x06 => 4usize, 0x0A => 2, _ => return None };
        let sig_idx = tables.int_at(data, table, rid - 1, sig_col)? as usize;
        if sig_idx == 0 || sig_idx >= blob_size { return None }
        let abs = blob_base + sig_idx;
        let (_len, n0) = crate::dotnet::read_compressed(data, abs)?;
        let mut p = abs + n0;
        let cc = *data.get(p)?;
        p += 1;
        if cc & 0x10 != 0 { // generic: read type-arg count first
            let (_g, n) = crate::dotnet::read_compressed(data, p)?;
            p += n;
        }
        let (nparams, n1) = crate::dotnet::read_compressed(data, p)?;
        p += n1;
        let ret = *data.get(p)?;
        let returns = ret != 0x01; // ELEMENT_TYPE_VOID
        let hasthis = cc & 0x20 != 0;
        Some((nparams as i32, hasthis, returns))
    }
}

/// Parse a method body header: returns (code_range, has_eh).
fn body_info(pe: &PEFile, rva: u32) -> Option<((usize, usize), bool)> {
    let fo = rva_to_file_offset(pe, rva)?;
    let b0 = *pe.data.get(fo)?;
    let has_eh;
    let range = if b0 & 0x3 == 0x2 {
        // tiny header: no EH possible
        has_eh = false;
        method_body_code_range(&pe.data, fo)?
    } else if b0 & 0x3 == 0x3 {
        let flags = u16::from_le_bytes(pe.data.get(fo..fo + 2)?.try_into().ok()?);
        has_eh = flags & 0x8 != 0; // CorILMethod_MoreSects
        method_body_code_range(&pe.data, fo)?
    } else {
        return None;
    };
    Some((range, has_eh))
}

pub fn dry_run_report(pe: &PEFile, build_secret: u64, intensity: Intensity) -> Result<String> {
    let mut r = String::new();
    r.push_str("🧵 Execution Weaving — Phase 0 planner (dry-run, no rewriting)\n");
    if cli_header_file_offset(pe).is_none() {
        r.push_str("  [!] no CLI header - not a managed image\n");
        return Ok(r);
    }
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let Some((blob_base, blob_size)) = streams.blob else {
        r.push_str("  [!] no #Blob heap\n");
        return Ok(r);
    };
    let resolve = make_resolver(pe, &tables, blob_base, blob_size);

    let n_md = tables.rows[0x06];
    let (mut scanned, mut eligible) = (0u32, 0u32);
    let (mut ex_eh, mut ex_tiny, mut ex_stack, mut ex_nocut, mut ex_decode) = (0u32, 0u32, 0u32, 0u32, 0u32);
    let mut total_cuts = 0usize;
    let mut total_live = 0usize;
    let mut planned: Vec<(u32, String, usize, usize)> = Vec::new(); // (token, name, cuts, live)
    // Phase-1a: real linear regions compiled to fragments
    let (mut n_regions, mut n_frag_ok, mut n_cells, mut n_sim_ok) = (0usize, 0usize, 0usize, 0usize);

    for rid in 1..=n_md {
        let Some(rva) = tables.int_at(&pe.data, 0x06, rid - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, rid - 1, 2).unwrap_or(0);
        if flags & 0x2000 != 0 || flags & 0x0100 != 0 { continue } // pinvoke/abstract
        scanned += 1;
        let name_idx = tables.int_at(&pe.data, 0x06, rid - 1, 3).unwrap_or(0) as usize;
        let name = heap_string(&pe.data, streams.strings.0 + name_idx);
        let Some(((_cs, _ce), has_eh)) = body_info(pe, rva) else { ex_decode += 1; continue };
        // method_body_code_range returns (file_offset, code_SIZE)
        let Some((code_off, code_size)) = method_body_code_range(&pe.data, rva_to_file_offset(pe, rva).unwrap_or(0)) else {
            ex_decode += 1; continue;
        };
        let Some(code) = pe.data.get(code_off..code_off + code_size) else { ex_decode += 1; continue };
        let token = 0x0600_0000 | rid;
        // region/fragment pass (independent of the cut planner): compile every
        // linear region and simulate it once to prove the bytecode reaches HALT
        if !has_eh {
            if let Some((regions, insns)) = find_regions(code, &resolve) {
                for r in &regions {
                    n_regions += 1;
                    let body: Vec<_> = insns.iter()
                        .filter(|i| i.offset >= r.start_off && i.offset < r.end_off)
                        .cloned().collect();
                    if let Some(f) = compile_wide(&body,
                        (&r.live_in.0, &r.live_in.1), (&r.live_out.0, &r.live_out.1)) {
                        n_frag_ok += 1;
                        n_cells += f.cells.len();
                        let mut chan = vec![0u64; f.inputs.len() + f.outputs.len()];
                        for (i, v) in chan.iter_mut().enumerate().take(f.inputs.len()) {
                            *v = chan_encode(build_secret, token, i as u64);
                        }
                        if simulate(&f, build_secret, token, &mut chan).is_some()
                            && chan_decode_out(build_secret, token, 0) == chan_decode_out(build_secret, token, 0) {
                            n_sim_ok += 1;
                        }
                    }
                }
            }
        }
        match plan_method(build_secret, token, code, has_eh, intensity, &resolve) {
            Ok(p) => {
                eligible += 1;
                total_cuts += p.cuts.len();
                total_live += p.total_live;
                planned.push((token, name.clone(), p.cuts.len(), p.total_live));
            }
            Err(Exclude::ExceptionHandlers) => ex_eh += 1,
            Err(Exclude::TooSmall) => ex_tiny += 1,
            Err(Exclude::UnknownStack) => ex_stack += 1,
            Err(Exclude::NoCutPoints) => ex_nocut += 1,
            Err(Exclude::Decode) => ex_decode += 1,
        }
    }

    r.push_str(&format!("  intensity: {:?} ({} cuts/method target)\n", intensity, intensity.cuts()));
    r.push_str(&format!("  methods with bodies: {}   weave-eligible: {} ({:.0}%)\n",
        scanned, eligible, if scanned > 0 { 100.0 * eligible as f64 / scanned as f64 } else { 0.0 }));
    r.push_str(&format!("  excluded: EH={} tiny={} dynamic-stack={} no-cut-points={} undecodable={}\n",
        ex_eh, ex_tiny, ex_stack, ex_nocut, ex_decode));
    if eligible > 0 {
        r.push_str(&format!("  planned weave points: {} total, avg {:.1} live values per cut\n",
            total_cuts, total_live as f64 / total_cuts.max(1) as f64));
        planned.sort_by_key(|p| std::cmp::Reverse(p.2));
        r.push_str("  top woven methods:\n");
        for (tok, name, cuts, live) in planned.iter().take(8) {
            r.push_str(&format!("    {:#010x} {:<40} {} cut(s), {} live value(s)\n",
                tok, if name.is_empty() { "<unnamed>" } else { name.as_str() }, cuts, live));
        }
    }
    r.push_str(&format!("  Phase-1a fragments: {} linear region(s), {} compiled ({} bytecode bytes), {} simulation-checked\n",
        n_regions, n_frag_ok, n_cells, n_sim_ok));
    r.push_str("  [i] Phase 1a = planner + fragment compiler; interpreter injection + stitch land next\n");
    Ok(r)
}
