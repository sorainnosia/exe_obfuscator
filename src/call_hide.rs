//! Call hiding for native PE32+ images (--hide-calls): direct `call rel32`
//! sites into image functions are retargeted at per-function `jmp rel32`
//! thunks living in their own section. The runtime semantics are untouched
//! (a thunk is a plain tail jump), but static call-graph recovery no longer
//! sees the real targets - every call disappears into the table.
//!
//! Full control-flow flattening of arbitrary code is deliberately NOT
//! attempted here: splitting real basic blocks requires .pdata/.xdata
//! exception-frame rewiring that is unsafe to do blind. Thunk indirection
//! gives the analyst-hiding benefit without touching a single instruction of
//! application code.

use anyhow::{Context, Result};
use std::collections::HashMap;

use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

const MAX_PATCHES: usize = 8192;

pub fn apply(pe: &mut PEFile) -> Result<usize> {
    let opt = pe.pe_header_offset + 24;
    if opt + 2 > pe.data.len() {
        anyhow::bail!("optional header outside file");
    }
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let machine = u16::from_le_bytes([pe.data[pe.pe_header_offset + 4], pe.data[pe.pe_header_offset + 5]]);
    let is64 = magic == 0x20B && machine == 0x8664;
    let is32 = magic == 0x10B && machine == 0x014C;
    if !is64 && !is32 {
        anyhow::bail!("call hiding requires an x86 or x86-64 image");
    }
    let dd = opt + if is64 { 112 } else { 96 };

    let rva2off = |pe: &PEFile, rva: usize| -> Option<usize> {
        for s in &pe.sections {
            let span = s.virtual_size.max(s.raw_size) as usize;
            if rva >= s.virtual_address as usize && rva < s.virtual_address as usize + span {
                return Some(s.raw_address as usize + (rva - s.virtual_address as usize));
            }
        }
        None
    };

    // function begin RVAs: .pdata on x64; on x86 (no .pdata) the call-target
    // set harvested by a linear iced-x86 sweep of the code sections - only
    // REAL decoded call instructions become sites, so immediates that happen
    // to contain 0xE8 never produce bogus patches.
    let mut funcs = std::collections::HashSet::new();
    let mut sites: Vec<(usize, usize)> = Vec::new(); // (site rva, target rva)
    if is64 {
        let pdata_rva = u32::from_le_bytes(pe.data[dd + 3 * 8..dd + 3 * 8 + 4].try_into().unwrap()) as usize;
        let pdata_sz = u32::from_le_bytes(pe.data[dd + 3 * 8 + 4..dd + 3 * 8 + 8].try_into().unwrap()) as usize;
        if pdata_rva == 0 || pdata_sz == 0 {
            anyhow::bail!("no exception directory - nothing to protect");
        }
        let poff = rva2off(pe, pdata_rva).ok_or_else(|| anyhow::anyhow!(".pdata unmapped"))?;
        let n = pdata_sz / 12;
        for i in 0..n {
            let o = poff + i * 12;
            if o + 12 > pe.data.len() { break }
            let begin = u32::from_le_bytes(pe.data[o..o + 4].try_into().unwrap()) as usize;
            if begin != 0 {
                funcs.insert(begin);
            }
        }
        if funcs.is_empty() {
            anyhow::bail!("no functions in .pdata");
        }
    }

    // sections that actually hold image functions (per .pdata). Protection
    // stubs (fcry/api-hash/anti-tamper/ps) are also executable - their
    // high-entropy bytes (LCG constants, tables, code) occasionally match
    // "E8 <rel32 into a function>" and would be "patched" into garbage.
    // Scanning only function-bearing sections removes the hazard entirely.
    if is32 {
        // x86: linear iced-x86 sweep; every REAL direct-call instruction whose
        // target lands in an executable section is a site (and its target a
        // "function"). Protection stubs appended by earlier layers decode as
        // valid code too, but their calls are left alone only if they leave
        // the image - in practice the guard stubs use IAT-indirect calls, so
        // no E8 sites exist there.
        let mut exec_ranges: Vec<(usize, usize)> = Vec::new();
        for s in &pe.sections {
            if s.characteristics & 0x2000_0000 == 0 { continue }
            exec_ranges.push((s.virtual_address as usize,
                              s.virtual_address as usize + s.virtual_size.max(s.raw_size) as usize));
        }
        for s in &pe.sections {
            if s.characteristics & 0x2000_0000 == 0 { continue }
            let start = s.raw_address as usize;
            let end = (s.raw_address + s.raw_size) as usize;
            if end > pe.data.len() || sites.len() >= MAX_PATCHES { continue }
            let base_va = s.virtual_address as usize;
            let code = &pe.data[start..end.min(pe.data.len())];
            let mut decoder = iced_x86::Decoder::with_ip(
                32, code, base_va as u64, iced_x86::DecoderOptions::NONE);
            while decoder.can_decode() && sites.len() < MAX_PATCHES {
                let ins = decoder.decode();
                if ins.is_invalid() { continue }
                if ins.mnemonic() == iced_x86::Mnemonic::Call
                    && ins.op0_kind() == iced_x86::OpKind::NearBranch32
                {
                    let tgt = ins.near_branch_target() as usize;
                    if exec_ranges.iter().any(|&(a, b)| tgt >= a && tgt < b)
                        && tgt != ins.ip() as usize + ins.len() as usize
                    {
                        sites.push((ins.ip() as usize, tgt));
                    }
                }
            }
        }
    } else {
    let mut code_secs = std::collections::HashSet::new();
    for s in &pe.sections {
        if funcs.iter().any(|&f| {
            f >= s.virtual_address as usize
                && f < s.virtual_address as usize + s.virtual_size.max(s.raw_size) as usize
        }) {
            code_secs.insert(s.virtual_address);
        }
    }
    // scan the executable image section(s) for call rel32 into a known function
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 == 0 { continue } // EXECUTE
        if !code_secs.contains(&s.virtual_address) { continue }
        let start = s.raw_address as usize;
        let end = (s.raw_address + s.raw_size) as usize;
        let base_va = s.virtual_address as usize;
        let mut p = start;
        while p + 5 <= end.min(pe.data.len()) && sites.len() < MAX_PATCHES {
            if pe.data[p] == 0xE8 {
                let rel = i32::from_le_bytes(pe.data[p + 1..p + 5].try_into().unwrap());
                let site_rva = base_va + (p - start);
                let tgt = (site_rva as i64 + 5 + rel as i64) as usize;
                if funcs.contains(&tgt) && tgt != site_rva + 5 {
                    sites.push((site_rva, tgt));
                }
            }
            p += 1;
        }
    }
    }
    if sites.is_empty() {
        return Ok(0);
    }

    // one thunk per unique target: 16-byte slot, `jmp rel32` + int3 padding
    let mut thunk_for: HashMap<usize, u32> = HashMap::new();
    let mut thunks: Vec<u8> = Vec::new();
    let mut thunk_rvas: Vec<u32> = Vec::new();
    // predict the section RVA the same way PEInjector will (append-aligned)
    let stub_rva = predict_next_section_rva(pe).ok_or_else(|| anyhow::anyhow!("cannot predict thunk RVA"))?;
    let mut cursor = stub_rva;
    for &(_, tgt) in &sites {
        if thunk_for.contains_key(&tgt) { continue }
        thunk_for.insert(tgt, cursor);
        thunk_rvas.push(cursor);
        thunks.extend_from_slice(&[0xE9, 0, 0, 0, 0]); // jmp rel32 (patched below)
        thunks.extend_from_slice(&[0xCC; 11]);          // int3 padding to 16
        cursor += 16;
    }
    // patch thunk displacements (target may be in any section)
    for (k, &thunk_rva) in thunk_rvas.iter().enumerate() {
        let tgt = *thunk_for.iter().find(|(_, v)| **v == thunk_rva).map(|(k, _)| k).unwrap();
        let rel = (tgt as i64 - (thunk_rva as i64 + 5)) as i32;
        let o = k * 16 + 1;
        thunks[o..o + 4].copy_from_slice(&rel.to_le_bytes());
    }

    let mut injector = PEInjector::new(pe.data.clone())?;
    let got = injector.add_section(".chd", thunks, 0x6000_0020)?; // CODE|EXEC|READ
    anyhow::ensure!(got == stub_rva, "call-hide thunk RVA mismatch {got:#x} != {stub_rva:#x}");
    pe.set_data(injector.write());
    refresh_sections(pe);

    // retarget the recorded call sites at their thunks
    let mut patched = 0usize;
    for (site_rva, tgt) in &sites {
        let Some(soff) = rva2off(pe, *site_rva) else { continue };
        let Some(thunk_rva) = thunk_for.get(tgt) else { continue };
        let rel = (*thunk_rva as i64 - (*site_rva as i64 + 5)) as i32;
        pe.data[soff..soff + 1].copy_from_slice(&[0xE8]);
        pe.data[soff + 1..soff + 5].copy_from_slice(&rel.to_le_bytes());
        patched += 1;
    }
    Ok(patched)
}

/// Re-parse the section table (the injector added a section; downstream
/// rva->file mapping must see it).
fn refresh_sections(pe: &mut PEFile) {
    let coff = pe.pe_header_offset + 4;
    if coff + 20 > pe.data.len() { return }
    let nsec = u16::from_le_bytes([pe.data[coff + 2], pe.data[coff + 3]]) as usize;
    let optsz = u16::from_le_bytes([pe.data[coff + 16], pe.data[coff + 17]]) as usize;
    let soff = pe.pe_header_offset + 24 + optsz;
    let mut v = Vec::new();
    for i in 0..nsec {
        let o = soff + i * 40;
        if o + 40 > pe.data.len() { break }
        v.push(crate::advanced_obfuscator::SectionInfo {
            name: String::from_utf8_lossy(&pe.data[o..o + 8])
                .trim_end_matches('\x00').to_string(),
            virtual_address: u32::from_le_bytes(pe.data[o + 12..o + 16].try_into().unwrap()),
            virtual_size: u32::from_le_bytes(pe.data[o + 8..o + 12].try_into().unwrap()),
            raw_address: u32::from_le_bytes(pe.data[o + 20..o + 24].try_into().unwrap()),
            raw_size: u32::from_le_bytes(pe.data[o + 16..o + 20].try_into().unwrap()),
            characteristics: u32::from_le_bytes(pe.data[o + 36..o + 40].try_into().unwrap()),
            header_offset: o,
        });
    }
    pe.sections = v;
}

fn predict_next_section_rva(pe: &PEFile) -> Option<u32> {
    let data = &pe.data;
    let peo = pe.pe_header_offset;
    let nsec = u16::from_le_bytes([data[peo + 6], data[peo + 7]]) as usize;
    let optsz = u16::from_le_bytes([data[peo + 20], data[peo + 21]]) as usize;
    let soff = peo + 24 + optsz;
    if nsec == 0 || soff + nsec * 40 > data.len() { return None }
    let last = soff + (nsec - 1) * 40;
    let vs = u32::from_le_bytes(data[last + 8..last + 12].try_into().ok()?) as usize;
    let va = u32::from_le_bytes(data[last + 12..last + 16].try_into().ok()?) as usize;
    let opt = peo + 24;
    let sa = u32::from_le_bytes(data[opt + 32..opt + 36].try_into().ok()?) as usize;
    if sa == 0 { return None }
    Some((((va + vs) + sa - 1) / sa * sa) as u32)
}
