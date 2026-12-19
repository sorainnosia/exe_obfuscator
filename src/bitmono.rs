//! BitMono-inspired .NET protections (see ADVANCED_OBFUSCATION.md):
//! - `inject_calli`        -- CallToCalli: direct `call` sites become `calli`
//!                            through a BitMono-style runtime-resolved
//!                            function pointer (Module.ResolveMethod +
//!                            GetFunctionPointer); static call-graph analysis
//!                            breaks: ILSpy/dnSpy see opaque pointers
//! - `object_return_type`  -- BitMono ObjectReturnType parity: selected static
//!                            methods return System.Object; every call site
//!                            gains a castclass back to the real type
//! - `inject_anti_tooling` -- SuppressIldasmAttribute on the assembly +
//!                            decoy protector TypeRefs (de4dot/ildasm bait)
//! - `local_variable_encoding` -- LocalVariableEncoding parity: integer
//!                            locals stored xor/mul/add-encoded; loads decode
//! - `inject_anti_breakpoints` -- AntiDebugBreakpoints parity: per-method
//!                            timing traps (UtcNow delta > 5s => 1/0)
//! - `antidnspy`           -- AntiDnSpyAnalyzer parity: <Module> flipped to
//!                            ExplicitLayout (dnSpy analyzers crash)
//! - `overlay_junk`        -- BitDecompiler parity: RNG junk appended after
//!                            the last section (the PE overlay)
//!
//! Note: two BitMono protections were evaluated and dropped - UnmanagedString
//! (the #US decryptor reads the heap at runtime, wiping it breaks the app)
//! and the BitDotNet PE-signature quirk (modern Windows rejects 0x00014550).
//!
//! All metadata edits are append-only row additions (the
//! `inject_ref_proxies` pattern): new rows land at table ends, heaps are
//! rebuilt by appending, the #~ stream and metadata root are re-spliced at
//! the end of the .obf carrier section. Call sites grow by a handful of
//! bytes, so affected method bodies are relocated into the carrier exactly
//! like `obfuscate_il` does.

use crate::advanced_obfuscator::PEFile;
use crate::dotnet::{
    self, cli_header_file_offset, heap_string, il_decode_body, il_encode, il_is_prefix,
    il_maxstack, is_mixed_mode, locate_streams_pub, obf_carrier, random_ident_string,
    rva_to_file_offset, strip_authenticode, table_schema, Col, Coded, IlBody, IlEhClause, RIns,
    Streams, Tables, TABLE_COUNT,
};
use anyhow::{Context, Result};
use std::collections::{HashMap, HashSet};

fn rd32(data: &[u8], off: usize) -> u32 {
    if off + 4 <= data.len() {
        u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
    } else { 0 }
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

fn str_add_to(adds: &mut Vec<Vec<u8>>, base_size: usize, s: &str) -> usize {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    let mut off = 0usize;
    for a in adds.iter() {
        if *a == v { return base_size + off }
        off += a.len();
    }
    adds.push(v);
    base_size + off
}

fn blob_add_to(adds: &mut Vec<Vec<u8>>, base: usize, b: &[u8]) -> usize {
    let mut entry = Vec::with_capacity(b.len() + 4);
    dotnet::write_compressed(&mut entry, b.len() as u32);
    entry.extend_from_slice(b);
    let mut off = 0usize;
    for a in adds.iter() {
        if *a == entry { return base + off }
        off += a.len();
    }
    adds.push(entry);
    base + off
}

/// Projected-row width guard: appending rows must not change ANY table's row
/// width or heap index width (mirrors inject_ref_proxies).
fn width_guard(tables: &Tables, proj: &[u32], str_new: usize, blob_new: usize) -> Result<()> {
    for tid in 0..TABLE_COUNT {
        if tables.rows[tid] == 0 && proj[tid] == 0 { continue }
        let schema = table_schema(tid as u8);
        if schema.is_empty() { anyhow::bail!("unsupported metadata table 0x{tid:02X}") }
        let new_size: usize = schema.iter().map(|&c| match c {
            Col::Simple(t) => if proj[t as usize] < 0x10000 { 2 } else { 4 },
            Col::Cd(cd) => {
                let bits = cd.tag_bits();
                let mx = cd.tables().iter().map(|&t| proj[t as usize] as u64).max().unwrap_or(0);
                if mx < (1u64 << (16 - bits)) { 2 } else { 4 }
            }
            c => tables.col_size(c),
        }).sum();
        let old_size: usize = if tables.rows[tid] == 0 {
            schema.iter().map(|&c| tables.col_size(c)).sum()
        } else { tables.row_size[tid] };
        if new_size != old_size {
            anyhow::bail!("appended rows would change row width of table 0x{tid:02X}");
        }
    }
    if !tables.layout.strings_is_u32 && str_new >= 0x10000 { anyhow::bail!("#Strings would cross 64 KiB") }
    if !tables.layout.blob_is_u32 && blob_new >= 0x10000 { anyhow::bail!("#Blob would cross 64 KiB") }
    Ok(())
}

/// Repoint relocated MethodDef RVAs after a metadata splice (the tables moved
/// with the root, so recompute the layout before patching).
fn repoint_method_rvas(pe: &mut PEFile, reloc: &HashMap<u32, u32>) -> Result<()> {
    if reloc.is_empty() { return Ok(()) }
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let md_base = tables.base[0x06];
    let md_rs = tables.row_size[0x06];
    for (row, nrva) in reloc {
        let e = md_base + (*row as usize - 1) * md_rs;
        if e + 4 <= pe.data.len() {
            pe.data[e..e + 4].copy_from_slice(&nrva.to_le_bytes());
        }
    }
    Ok(())
}

/// Rebuild one body's EH section bytes from the old->new offset map.
/// Returns None when any clause fails to remap (caller must then drop the
/// whole body rewrite - a partially remapped EH table corrupts the method).
fn rebuild_eh(eh: &[Vec<IlEhClause>], map: &HashMap<usize, usize>) -> Option<Vec<u8>> {
    let mut eh_bytes: Vec<u8> = Vec::new();
    if eh.is_empty() { return Some(eh_bytes) }
    for sec in eh {
        let mut clauses: Vec<IlEhClause> = Vec::with_capacity(sec.len());
        for c in sec {
            let at = |o: u32| -> Option<u32> { map.get(&(o as usize)).map(|&v| v as u32) };
            let (t0, t1, h0, h1) = (at(c.try_off)?, at(c.try_off + c.try_len)?, at(c.h_off)?, at(c.h_off + c.h_len)?);
            let extra = if c.flags & 0x01 != 0 { at(c.extra)? } else { c.extra };
            clauses.push(IlEhClause { flags: c.flags, try_off: t0, try_len: t1 - t0, h_off: h0, h_len: h1 - h0, extra });
        }
        let need_fat = clauses.iter().any(|c|
            c.try_off > 0xFFFF || c.h_off > 0xFFFF || c.try_len > 0xFF || c.h_len > 0xFF);
        if need_fat {
            let size = (4 + 24 * clauses.len()) as u32;
            eh_bytes.push(0x01 | 0x40);
            eh_bytes.extend_from_slice(&size.to_le_bytes()[..3]);
            for c in &clauses {
                eh_bytes.extend_from_slice(&c.flags.to_le_bytes());
                eh_bytes.extend_from_slice(&c.try_off.to_le_bytes());
                eh_bytes.extend_from_slice(&c.try_len.to_le_bytes());
                eh_bytes.extend_from_slice(&c.h_off.to_le_bytes());
                eh_bytes.extend_from_slice(&c.h_len.to_le_bytes());
                eh_bytes.extend_from_slice(&c.extra.to_le_bytes());
            }
        } else {
            let size = (4 + 12 * clauses.len()) as u32;
            eh_bytes.push(0x01);
            eh_bytes.extend_from_slice(&size.to_le_bytes()[..3]);
            for c in &clauses {
                eh_bytes.extend_from_slice(&(c.flags as u16).to_le_bytes());
                eh_bytes.extend_from_slice(&(c.try_off as u16).to_le_bytes());
                eh_bytes.push(c.try_len as u8);
                eh_bytes.extend_from_slice(&(c.h_off as u16).to_le_bytes());
                eh_bytes.push(c.h_len as u8);
                eh_bytes.extend_from_slice(&c.extra.to_le_bytes());
            }
        }
    }
    eh_bytes.push(0);
    Some(eh_bytes)
}

/// Encode rewritten instruction streams and assemble fat bodies for the
/// carrier. Returns (body_image, row->new_rva). Bodies that fail to encode or
/// whose EH cannot be remapped are silently left in place (untouched).
fn relocate_bodies(
    pe: &PEFile,
    car_rva: u32,
    patches: Vec<(u32, IlBody, Vec<RIns>)>, // (MethodDef row, orig body, new stream)
    stack_headroom: u16,
) -> (Vec<u8>, HashMap<u32, u32>) {
    let mut rva_cursor = car_rva;
    let mut body_image: Vec<u8> = Vec::new();
    let mut reloc: HashMap<u32, u32> = HashMap::new();
    for (row, orig, ins) in patches {
        let mut widen: HashSet<usize> = HashSet::new();
        let (code, map) = loop {
            match il_encode(&ins, &widen) {
                Some((c, m, nw)) if nw.is_empty() => break (c, m),
                Some((_, _, nw)) => { widen.extend(nw); }
                None => break (Vec::new(), HashMap::new()),
            }
        };
        if code.is_empty() && !ins.is_empty() { continue }
        let old_len: usize = orig.ins.iter().map(|i| i.len).sum();
        let mut map = map;
        map.insert(old_len, code.len());
        let Some(eh_bytes) = rebuild_eh(&orig.eh, &map) else { continue };
        let mut bytes = Vec::with_capacity(12 + code.len() + eh_bytes.len() + 8);
        let flags: u16 = 0x3000 | 0x03
            | if eh_bytes.is_empty() { 0 } else { 0x08 }
            | if orig.init_locals { 0x10 } else { 0 };
        bytes.extend_from_slice(&flags.to_le_bytes());
        bytes.extend_from_slice(&(il_maxstack(&code).max(orig.maxstack as u32 + stack_headroom as u32) as u16).to_le_bytes());
        bytes.extend_from_slice(&(code.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&orig.localsig.to_le_bytes());
        bytes.extend_from_slice(&code);
        if !eh_bytes.is_empty() {
            while bytes.len() % 4 != 0 { bytes.push(0) }
            bytes.extend_from_slice(&eh_bytes);
        }
        while bytes.len() % 4 != 0 { bytes.push(0) }
        reloc.insert(row, rva_cursor);
        body_image.extend_from_slice(&bytes);
        rva_cursor += (bytes.len() as u32 + 3) & !3;
        while car_rva + (body_image.len() as u32) < rva_cursor { body_image.push(0) }
    }
    (body_image, reloc)
}

/// Splice appended metadata rows + relocated bodies into the image: rebuild
/// #~, extend #Strings/#Blob, re-splice the metadata root at the carrier end,
/// fix section/optional headers. `appends` maps table id -> rows to append;
/// `row_edits` maps (table id, 1-based row) -> replacement row bytes.
fn splice_metadata(
    pe: &mut PEFile,
    car_idx: usize,
    car_rva: u32,
    streams: &Streams,
    tables: &Tables,
    proj: &[u32],
    extra_valid: u64,
    appends: &[(u8, Vec<Vec<u8>>)],
    row_edits: &HashMap<(u8, u32), Vec<u8>>,
    str_adds: &[Vec<u8>],
    blob_adds: &[Vec<u8>],
    body_image: &[u8],
) -> Result<()> {
    let data_len = pe.data.len();
    let opt = pe.pe_header_offset + 24;
    let file_align = rd32(&pe.data, opt + 36).max(0x200) as usize;
    let sec_align = rd32(&pe.data, opt + 32).max(0x1000) as u64;

    let mut valid_mask = u64::from_le_bytes(pe.data[streams.tables + 8..streams.tables + 16].try_into().unwrap());
    valid_mask |= extra_valid;
    let mut tbl: Vec<u8> = Vec::with_capacity(4096);
    tbl.extend_from_slice(&pe.data[streams.tables..streams.tables + 8]);
    tbl.extend_from_slice(&valid_mask.to_le_bytes());
    tbl.extend_from_slice(&pe.data[streams.tables + 16..streams.tables + 24]);
    for tid in 0..TABLE_COUNT {
        if valid_mask >> tid & 1 == 0 { continue }
        tbl.extend_from_slice(&proj[tid].to_le_bytes());
    }
    // corrupt images can carry row counts past EOF: verify the tables region
    // is fully present before copying rows (fuzz-found panic)
    for tid in 0..TABLE_COUNT {
        if valid_mask >> tid & 1 == 0 { continue }
        let n = tables.rows[tid] as usize;
        let end = tables.base[tid] + n * tables.row_size[tid];
        if end > pe.data.len() { anyhow::bail!("table 0x{tid:02X} extends past EOF (corrupt image)") }
    }
    for tid in 0..TABLE_COUNT {
        if valid_mask >> tid & 1 == 0 { continue }
        let n = tables.rows[tid] as usize;
        for r in 0..n {
            let e = tables.base[tid] + r * tables.row_size[tid];
            let key = (tid as u8, r as u32 + 1);
            if let Some(edit) = row_edits.get(&key) {
                tbl.extend_from_slice(edit);
            } else {
                tbl.extend_from_slice(&pe.data[e..e + tables.row_size[tid]]);
            }
        }
        if let Some((_, rows)) = appends.iter().find(|(t, _)| *t as usize == tid) {
            for row in rows { tbl.extend_from_slice(row) }
        }
    }
    while tbl.len() % 4 != 0 { tbl.push(0) }

    let mut strs_heap = pe.data[streams.strings.0..streams.strings.0 + streams.strings.1].to_vec();
    for a in str_adds { strs_heap.extend_from_slice(a) }
    while strs_heap.len() % 4 != 0 { strs_heap.push(0) }
    let (blob_base, blob_size) = streams.blob.context("no #Blob heap")?;
    let mut blob_heap = pe.data[blob_base..blob_base + blob_size].to_vec();
    for a in blob_adds { blob_heap.extend_from_slice(a) }
    while blob_heap.len() % 4 != 0 { blob_heap.push(0) }

    let Some(cli_off) = cli_header_file_offset(pe) else { anyhow::bail!("no CLI header") };
    let md_rva = rd32(&pe.data, cli_off + 8);
    let Some(md_off) = rva_to_file_offset(pe, md_rva) else { anyhow::bail!("metadata RVA outside image") };
    let md_end = md_off + rd32(&pe.data, cli_off + 12) as usize;
    // ENCC images stream tables as "#-": the rebuild below only knows "#~"
    // and would silently drop the appended rows while keeping new counts.
    if pe.data[md_off..md_end].windows(2).any(|w| w == b"#-") {
        anyhow::bail!("ENC (#-) tables stream not supported")
    }
    let version_len = rd32(&pe.data, md_off + 12) as usize;
    let sh_base = md_off + 16 + ((version_len + 3) & !3);
    if sh_base + 4 > data_len { anyhow::bail!("truncated metadata root header") }
    let stream_count = u16::from_le_bytes(pe.data[sh_base + 2..sh_base + 4].try_into().unwrap()) as usize;
    let mut entries: Vec<(String, usize, usize, usize, usize)> = Vec::new();
    {
        let mut sp = sh_base + 4;
        for _ in 0..stream_count {
            if sp + 8 > md_end { anyhow::bail!("truncated stream header") }
            let rel = rd32(&pe.data, sp) as usize;
            let size = rd32(&pe.data, sp + 4) as usize;
            let mut name_end = sp + 8;
            while name_end < md_end && pe.data[name_end] != 0 { name_end += 1 }
            if name_end >= md_end { anyhow::bail!("unterminated stream name") }
            let name = String::from_utf8_lossy(&pe.data[sp + 8..name_end]).into_owned();
            let name_padded = (name_end + 1 - (sp + 8) + 3) & !3;
            entries.push((name, rel, size, sp, name_padded));
            sp += 8 + name_padded;
        }
    }
    let first_rel = entries.first().map(|e| e.1).unwrap_or(0);
    let hdr_len = (sh_base + 4 - md_off) + entries.iter().map(|e| 8 + e.4).sum::<usize>();
    let new_content = |name: &str| -> Vec<u8> {
        match name {
            "#~" => tbl.clone(),
            "#Strings" => strs_heap.clone(),
            "#Blob" => blob_heap.clone(),
            _ => entries.iter().find(|e| e.0 == name)
                .map(|e| pe.data[md_off + e.1..md_off + e.1 + e.2].to_vec()).unwrap_or_default(),
        }
    };
    let mut root: Vec<u8> = Vec::with_capacity(md_end - md_off + 1024);
    root.extend_from_slice(&pe.data[md_off..md_off + 16]);
    let vp = (version_len + 3) & !3;
    root.extend_from_slice(&pe.data[md_off + 16..md_off + 16 + vp]);
    root.extend_from_slice(&pe.data[sh_base..sh_base + 2]);
    root.extend_from_slice(&(stream_count as u16).to_le_bytes());
    let mut cursor = first_rel.max(hdr_len);
    let stream_base = cursor;
    for e in &entries {
        let content = new_content(&e.0);
        root.extend_from_slice(&(cursor as u32).to_le_bytes());
        root.extend_from_slice(&(content.len() as u32).to_le_bytes());
        root.extend_from_slice(&pe.data[e.3 + 8..e.3 + 8 + e.4]);
        cursor += (content.len() + 3) & !3;
    }
    while root.len() < stream_base { root.push(0) }
    for e in &entries {
        let content = new_content(&e.0);
        root.extend_from_slice(&content);
        for _ in 0..(4 - content.len() % 4) % 4 { root.push(0) }
    }
    let md_size = md_end - md_off;
    if root.len() < md_size { root.resize(md_size, 0) }
    let root_pad = (root.len() + 3) & !3;

    let body_pad = (body_image.len() + 3) & !3;
    let append_size = body_pad + root_pad;
    let delta = (append_size + file_align - 1) / file_align * file_align;
    let q = (pe.sections[car_idx].raw_address + pe.sections[car_idx].raw_size) as usize;
    if q > data_len || md_end > q { anyhow::bail!("section layout inconsistent with metadata") }
    let new_md_rva = car_rva + body_pad as u32;

    let mut nd: Vec<u8> = Vec::with_capacity(data_len + delta);
    nd.extend_from_slice(&pe.data[..q]);
    nd.extend_from_slice(body_image);
    for _ in 0..body_pad - body_image.len() { nd.push(0) }
    nd.extend_from_slice(&root);
    for _ in 0..root_pad - root.len() { nd.push(0) }
    nd.resize(q + delta, 0);
    nd.extend_from_slice(&pe.data[q..]);

    let mut max_image_end = 0u64;
    for (i, s) in pe.sections.iter_mut().enumerate() {
        let h = s.header_offset;
        let vsize = if i == car_idx {
            s.raw_size.saturating_add(append_size as u32).max(s.virtual_size)
        } else { s.virtual_size };
        let mut rawsize = s.raw_size;
        let mut ch = s.characteristics;
        if i == car_idx {
            rawsize += delta as u32;
            ch &= !0x0200_0000;
            ch |= 0x4000_0000; // READ
        }
        nd[h + 8..h + 12].copy_from_slice(&vsize.to_le_bytes());
        nd[h + 16..h + 20].copy_from_slice(&rawsize.to_le_bytes());
        nd[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
        if i != car_idx && s.raw_size > 0 && s.raw_address >= q as u32 {
            s.raw_address += delta as u32;
            nd[h + 20..h + 24].copy_from_slice(&s.raw_address.to_le_bytes());
        }
        s.virtual_size = vsize; s.raw_size = rawsize; s.characteristics = ch;
        max_image_end = max_image_end.max(s.virtual_address as u64 + vsize as u64);
    }
    let size_image = ((max_image_end + sec_align - 1) / sec_align * sec_align) as u32;
    nd[opt + 56..opt + 60].copy_from_slice(&size_image.to_le_bytes());
    let size_code: u32 = pe.sections.iter()
        .filter(|s| s.characteristics & 0x20 != 0)
        .map(|s| (s.raw_size as u64 + file_align as u64 - 1) / file_align as u64 * file_align as u64)
        .sum::<u64>() as u32;
    nd[opt + 4..opt + 8].copy_from_slice(&size_code.to_le_bytes());
    nd[opt + 64..opt + 68].copy_from_slice(&0u32.to_le_bytes());
    nd[cli_off + 8..cli_off + 12].copy_from_slice(&new_md_rva.to_le_bytes());
    nd[cli_off + 12..cli_off + 16].copy_from_slice(&(root.len() as u32).to_le_bytes());

    pe.data = nd;
    Ok(())
}

/// Signature tail walker: locates the end of one type in a #Blob signature.
/// Copy of the proven walker in inject_ref_proxies (compound types before
/// the simple 0x01..=0x1C range).
fn type_end(d: &[u8], mut p: usize, depth: usize) -> Option<usize> {
    if depth > 8 { return None }
    let et = *d.get(p)?; p += 1;
    match et {
        0x0F | 0x10 | 0x1D | 0x45 => type_end(d, p, depth + 1),
        0x11 | 0x12 | 0x13 | 0x1E => { let (_, n) = dotnet::read_compressed(d, p)?; Some(p + n) }
        0x15 => {
            let et2 = *d.get(p)?; p += 1;
            if et2 != 0x11 && et2 != 0x12 { return None }
            let (_, n) = dotnet::read_compressed(d, p)?; p += n;
            let (ac, an) = dotnet::read_compressed(d, p)?; p += an;
            for _ in 0..ac { p = type_end(d, p, depth + 1)?; }
            Some(p)
        }
        0x1B => {
            let cc2 = *d.get(p)?; p += 1;
            if cc2 & 0x10 != 0 { let (_, n) = dotnet::read_compressed(d, p)?; p += n; }
            let (pc, n) = dotnet::read_compressed(d, p)?; p += n;
            p = type_end(d, p, depth + 1)?;
            for _ in 0..pc { p = type_end(d, p, depth + 1)?; }
            Some(p)
        }
        0x1F | 0x20 => { let (_, n) = dotnet::read_compressed(d, p)?; p += n; type_end(d, p, depth + 1) }
        0x14 => None,
        0x01..=0x1C => Some(p),
        _ => None,
    }
}

/// MethodDef row -> declaring TypeDef row (via MethodList ranges).
fn td_of_method(tables: &Tables, data: &[u8], mrid: u32) -> Option<u32> {
    let n_md = tables.rows[0x06];
    let mut ranges: Vec<(u32, u32, u32)> = Vec::new(); // (td, methodlist, end)
    for td in 1..=tables.rows[0x02] {
        ranges.push((td, tables.int_at(data, 0x02, td - 1, 5).unwrap_or(0), 0));
    }
    for i in 0..ranges.len() {
        let next = ranges.get(i + 1).map(|r| r.1).unwrap_or(n_md + 1);
        ranges[i].2 = next.saturating_sub(1);
    }
    ranges.iter().find(|(_, a, b)| mrid >= *a && mrid <= *b).map(|r| r.0)
}

/// Does this TypeDef (or its method) own GenericParam rows?
fn is_generic_owner(tables: &Tables, data: &[u8], coded_owner: u32) -> bool {
    // GenericParam.Owner: TypeOrMethodDef coded (tag 0=TypeDef, 1=MethodDef)
    let om_w = tables.col_size(Col::Cd(Coded::TypeOrMethodDef));
    let _ = om_w;
    for r in 0..tables.rows[0x2A] {
        let Some(owner) = tables.int_at(data, 0x2A, r, 2) else { continue };
        if owner == coded_owner { return true }
    }
    false
}

/// Does the type have a .cctor among its MethodDef range?
fn type_has_cctor(tables: &Tables, data: &[u8], strings_base: usize, td: u32) -> bool {
    let Some(ml) = tables.int_at(data, 0x02, td - 1, 5) else { return false };
    let end = (td + 1..=tables.rows[0x02])
        .map(|t2| tables.int_at(data, 0x02, t2 - 1, 5).unwrap_or(tables.rows[0x06] + 1))
        .min().unwrap_or(tables.rows[0x06] + 1);
    for m in ml..end.min(tables.rows[0x06] + 1) {
        let Some(nidx) = tables.int_at(data, 0x06, m - 1, 3) else { continue };
        if heap_string(data, strings_base + nidx as usize) == ".cctor" { return true }
    }
    false
}

// ---------------------------------------------------------------------------
// CallToCalli (--dotnet-calli)
// ---------------------------------------------------------------------------

struct CalliTarget {
    rid: u32,
    token: u32,        // 0x06000000 | rid, the ldftn operand
    nparams: usize,    // parameters EXCLUDING 'this'
    sig_tail: Vec<u8>, // [ret type][param types...] verbatim from the method sig
    hasthis: bool,
    this_type: Vec<u8>,// encoded this-type bytes for the calli sig (empty when static)
    class_this: bool,  // class instance (callvirt sites get a null-this check)
    sites: Vec<CalliSite2>,
}

struct CalliSite2 {
    body_row: u32,
    call_idx: usize,
    insert_idx: usize, // null-check goes here for callvirt sites (== call_idx for `call`)
    virt: bool,
}

/// BitMono CallToCalli parity. Selected call sites are rewritten from
/// `call`/`callvirt target` into:
///
/// ```il
/// <args already on the stack>
/// ldftn <MethodDef token>     // pushes the function pointer on TOP
/// calli <stand-alone sig>
/// ```
///
/// ECMA-335 III.3.20: calli's stack transition is `…, arg0..argN, ftn` - the
/// pointer is pushed last, so replacing just the call opcode keeps the
/// argument evaluation untouched. For `callvirt` on non-virtual instance
/// methods an explicit null-this check (dup/brtrue/pop/ldnull/throw) is
/// planted at the start of the argument sequence - that is exactly the
/// semantics callvirt adds over `call`.
///
/// (The BitMono-style Module.ResolveMethod + RuntimeMethodHandle sequence was
/// evaluated and rejected: `Type.GetTypeFromHandle` on the module type throws
/// TypeLoadException on .NET Framework - verified with an ilasm reference.)
///
/// Restrictions (correctness): non-virtual, non-generic, default-cc targets;
/// the declaring type must have no .cctor (a normal call triggers it; the
/// pointer path bypasses it); virtual dispatch (overrides) is never converted
/// (ldftn yields the exact method); prefixed calls and calls whose argument
/// suffix is not a contiguous straight-line region are skipped.
pub fn inject_calli(pe: &mut PEFile, max_targets: usize, skip_rvas: &[(u32, u32)]) -> Result<usize> {
    if pe.pin_md_root { eprintln!("  [!] inject_calli skipped: pinned metadata root (assembly-merge image)"); return Ok(0); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] calli skipped for this assembly: {}", format!($($arg)*));
            return Ok(0);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let (car_idx, car_rva, _car_off) = match obf_carrier(pe, 0) {
        Some(v) => v,
        None => bail_warn!("cannot reserve .obf carrier section (no header room)"),
    };
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let data_len = pe.data.len();

    let Some(cli_off) = cli_header_file_offset(pe) else { bail_warn!("no CLI header") };
    if rd32(&pe.data, cli_off + 64) != 0 { bail_warn!("ReadyToRun image") }
    if rd32(&pe.data, cli_off + 48) != 0 { bail_warn!("VTableFixups present") }
    if tables.rows[0x20] > 0 {
        if let Some(f) = tables.int_at(&pe.data, 0x20, 0, 5) {
            if f & 1 != 0 { bail_warn!("strong-named assembly"); }
        }
    }
    if tables.rows[0x05] > 0 || tables.rows[0x07] > 0 { bail_warn!("MethodPtr/ParamPtr present (ENC)") }

    let Some((blob_base, blob_size)) = streams.blob else { bail_warn!("no #Blob heap") };
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };

    // is this TypeDef a value type (extends System.ValueType / System.Enum)?
    let is_value_td = |td: u32| -> bool {
        let ext = tables.int_at(&pe.data, 0x02, td - 1, 3).unwrap_or(0);
        if ext & 0x3 != 1 { return false } // must be a TypeRef
        let tr = (ext >> 2) as u32;
        if tr == 0 || tr > tables.rows[0x01] { return false }
        let n = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 1).unwrap_or(0) as usize);
        let ns = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 2).unwrap_or(0) as usize);
        ns == "System" && (n == "ValueType" || n == "Enum")
    };

    // ---- candidate targets (static + non-virtual instance) ----
    let mut candidates: HashMap<u32, CalliTarget> = HashMap::new();
    for mrid in 1..=tables.rows[0x06] as u32 {
        let Some(rva) = tables.int_at(&pe.data, 0x06, mrid - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, mrid - 1, 2).unwrap_or(0);
        if flags & 0x2000 != 0 { continue } // PInvokeImpl
        if flags & 0x0100 != 0 { continue } // abstract
        if flags & 0x0040 != 0 { continue } // virtual: ldftn yields the exact method, dispatch would break
        let name = heap_string_at(tables.int_at(&pe.data, 0x06, mrid - 1, 3).unwrap_or(0) as usize);
        if name.starts_with('.') { continue }
        let Some(td) = td_of_method(&tables, &pe.data, mrid) else { continue };
        let td_name = heap_string_at(tables.int_at(&pe.data, 0x02, td - 1, 1).unwrap_or(0) as usize);
        if td_name == "<Module>" { continue }
        if type_has_cctor(&tables, &pe.data, streams.strings.0, td) { continue }
        if is_generic_owner(&tables, &pe.data, td << 1) { continue }
        if is_generic_owner(&tables, &pe.data, (mrid << 1) | 1) { continue }
        let hasthis = flags & 0x0010 == 0;
        let sig_idx = tables.int_at(&pe.data, 0x06, mrid - 1, 4).unwrap_or(0) as usize;
        let sig_abs = blob_base + sig_idx;
        if sig_abs >= data_len { continue }
        let Some((_blen, blen_n)) = dotnet::read_compressed(&pe.data, sig_abs) else { continue };
        let sig_start = sig_abs + blen_n;
        if sig_start >= data_len { continue }
        let cc = pe.data[sig_start];
        if cc & 0x10 != 0 { continue }          // generic
        if cc & 0x0F != 0x00 { continue }       // DEFAULT calling convention
        if hasthis != (cc & 0x20 != 0) { continue }
        let Some((nparams, n_cnt)) = dotnet::read_compressed(&pe.data, sig_start + 1) else { continue };
        if nparams > 16 { continue }
        let tail_start = sig_start + 1 + n_cnt;
        let mut q = tail_start;
        let mut ok = true;
        for _ in 0..=nparams {
            match type_end(&pe.data, q, 0) {
                Some(e) => q = e,
                None => { ok = false; break }
            }
        }
        if !ok || q > blob_base + blob_size { continue }
        // calli and valuetype returns are incompatible: unlike `call`, the
        // calli caller must supply the hidden return-buffer pointer as an
        // implicit first argument (ECMA-335 III.1.5/III.3.20); our rewritten
        // sites push only the declared args, so the callee scribbles over the
        // caller's stack (verified: BigInteger/SdbValue getters return
        // garbage/null fields). Skip VALUETYPE returns (custom modifiers may
        // precede the type); enum-sized valuetypes would work in registers
        // but the ABI cutoff is JIT-internal, so all are excluded.
        {
            let mut p = tail_start;
            while pe.data.get(p) == Some(&0x1F) || pe.data.get(p) == Some(&0x20) { // custom modifiers
                let Some((_, n)) = dotnet::read_compressed(&pe.data, p + 1) else { break };
                p += 1 + n;
            }
            if pe.data.get(p) == Some(&0x11) { continue }
        }
        // this-type encoding for the calli signature
        let vt = is_value_td(td);
        let coded_td = td << 2; // TypeDefOrRef tag 0 = TypeDef
        let mut this_type: Vec<u8> = Vec::new();
        if hasthis {
            if vt {
                this_type.push(0x10); // BYREF
                this_type.push(0x11); // VALUETYPE
            } else {
                this_type.push(0x12); // CLASS
            }
            // coded TypeDefOrRef is compressed; td is small in practice
            if coded_td < 0x80 {
                this_type.push(coded_td as u8);
            } else if coded_td < 0x4000 {
                this_type.push(0x80 | ((coded_td >> 8) as u8));
                this_type.push((coded_td & 0xFF) as u8);
            } else {
                this_type.push(0xC0 | ((coded_td >> 24) as u8));
                this_type.push(((coded_td >> 16) & 0xFF) as u8);
                this_type.push(((coded_td >> 8) & 0xFF) as u8);
                this_type.push((coded_td & 0xFF) as u8);
            }
        }
        candidates.insert(mrid, CalliTarget {
            rid: mrid, token: 0x0600_0000u32 | mrid,
            nparams: nparams as usize, sig_tail: pe.data[tail_start..q].to_vec(),
            hasthis, this_type, class_this: hasthis && !vt, sites: Vec::new(),
        });
    }
    if candidates.is_empty() { bail_warn!("no suitable methods"); }

    // ---- find call sites ----
    for row in 1..=tables.rows[0x06] {
        let Some(rva) = tables.int_at(&pe.data, 0x06, row - 1, 0) else { continue };
        if rva == 0 { continue }
        if skip_rvas.iter().any(|&(r, _)| r == rva) { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(body) = il_decode_body(&pe.data, fo) else { continue };
        let ins = &body.ins;
        let mut targets_set: HashSet<usize> = HashSet::new();
        for r in ins {
            if r.br_target >= 0 { targets_set.insert(r.br_target as usize); }
            for &t in &r.sw { targets_set.insert(t as usize); }
        }
        let region_of = |body: &IlBody, pos: usize| -> usize {
            let mut idx = 0usize;
            for (si, sec) in body.eh.iter().enumerate() {
                for c in sec {
                    let (lo, hi) = (c.try_off as usize, (c.h_off + c.h_len) as usize);
                    if pos >= lo && pos < hi { idx = idx.max(si + 1) }
                }
            }
            idx
        };
        for i in 0..ins.len() {
            let r = &ins[i];
            if r.bytes.len() != 5 || (r.op != 0x28 && r.op != 0x6F) { continue }
            let tok = u32::from_le_bytes(r.bytes[1..5].try_into().unwrap());
            if tok >> 24 != 0x06 { continue }
            let Some(t) = candidates.get(&(tok & 0x00FF_FFFF)) else { continue };
            if i > 0 && (ins[i - 1].op == 0xFE || il_is_prefix(&ins[i - 1])) { continue }
            if r.op == 0x6F {
                // callvirt: class-instance non-virtual targets only; needs the
                // null-this check planted after the 'this' push
                if !t.class_this { continue }
                let call_pos = r.map_key.unwrap_or(0);
                let region_i = region_of(&body, call_pos);
                // insert AFTER 'this' completes: largest j whose suffix [j..i)
                // pushes exactly the args (depth == nparams). j == i means a
                // zero-arg callvirt - the check goes right before the call.
                let need = t.nparams as i64;
                let mut depth: i64 = 0;
                let mut j = i;
                let mut okk = true;
                loop {
                    if depth == need { break }
                    if j == 0 { okk = false; break }
                    let cand = &ins[j - 1];
                    let pos = cand.map_key.unwrap_or(0);
                    if targets_set.contains(&pos) { okk = false; break }
                    if region_of(&body, pos) != region_i { okk = false; break }
                    if il_is_prefix(cand) || cand.op == 0xFE { okk = false; break }
                    if cand.op == 0x45 || (0x2B..=0x44).contains(&cand.op) || cand.op == 0xDD || cand.op == 0xDE {
                        okk = false; break
                    }
                    let Some(d) = dotnet::il_stack_delta(cand) else { okk = false; break };
                    depth += d as i64;
                    if depth > need { okk = false; break }
                    j -= 1;
                }
                if !okk || j > i { continue }
                if let Some(t) = candidates.get_mut(&(tok & 0x00FF_FFFF)) {
                    t.sites.push(CalliSite2 { body_row: row, call_idx: i, insert_idx: j, virt: true });
                }
            } else if let Some(t) = candidates.get_mut(&(tok & 0x00FF_FFFF)) {
                t.sites.push(CalliSite2 { body_row: row, call_idx: i, insert_idx: i, virt: false });
            }
        }
    }

    let mut targets: Vec<CalliTarget> = candidates.into_values()
        .filter(|t| !t.sites.is_empty())
        .collect();
    targets.sort_by(|a, b| b.sites.len().cmp(&a.sites.len()));
    targets.truncate(max_targets);
    if targets.is_empty() { bail_warn!("no call sites qualify"); }

    // ---- calli stand-alone signatures ----
    let sas_w = tables.col_size(Col::Blob);
    let row_11 = if tables.rows[0x11] > 0 { tables.row_size[0x11] } else { sas_w };
    let mut blob_adds: Vec<Vec<u8>> = Vec::new();
    let mut sas_rows: Vec<Vec<u8>> = Vec::new();
    let first_sas_rid = tables.rows[0x11] + 1;
    let mut sas_map: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut sas_for = |t: &CalliTarget, sas_map: &mut HashMap<Vec<u8>, u32>, sas_rows: &mut Vec<Vec<u8>>, blob_adds: &mut Vec<Vec<u8>>| -> u32 {
        let count = t.nparams + if t.hasthis { 1 } else { 0 };
        let mut sig: Vec<u8> = Vec::with_capacity(t.sig_tail.len() + t.this_type.len() + 6);
        sig.push(0x00); // DEFAULT
        dotnet::write_compressed(&mut sig, count as u32);
        // split [ret][params] so 'this' can be inserted after the return type
        let ret_end = type_end(&t.sig_tail, 0, 0).unwrap_or(t.sig_tail.len());
        sig.extend_from_slice(&t.sig_tail[..ret_end]);
        if t.hasthis { sig.extend_from_slice(&t.this_type) }
        sig.extend_from_slice(&t.sig_tail[ret_end..]);
        if let Some(&rid) = sas_map.get(&sig) { return rid }
        let idx = blob_add_to(blob_adds, blob_size, &sig);
        let mut row = Vec::with_capacity(row_11);
        row.extend_from_slice(&idx.to_le_bytes()[..sas_w]);
        sas_rows.push(row);
        let rid = first_sas_rid + sas_rows.len() as u32 - 1;
        sas_map.insert(sig, rid);
        rid
    };

    // ---- rewrite bodies ----
    let mut per_body: HashMap<u32, Vec<(usize, usize)>> = HashMap::new(); // body row -> (site idx in flat list, target idx)
    let mut flat_sites: Vec<CalliSite2> = Vec::new();
    for (ti, t) in targets.iter().enumerate() {
        for s in &t.sites {
            per_body.entry(s.body_row).or_default().push((flat_sites.len(), ti));
            flat_sites.push(CalliSite2 { body_row: s.body_row, call_idx: s.call_idx, insert_idx: s.insert_idx, virt: s.virt });
        }
    }

    let mut patches: Vec<(u32, IlBody, Vec<RIns>)> = Vec::new();
    for (row, site_refs) in &per_body {
        let Some(rva) = tables.int_at(&pe.data, 0x06, *row - 1, 0) else { continue };
        if rva == 0 { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(body) = il_decode_body(&pe.data, fo) else { continue };
        let mut ins: Vec<RIns> = body.ins.clone();
        let mut sorted = site_refs.clone();
        sorted.sort_by(|a, b| flat_sites[b.0].insert_idx.cmp(&flat_sites[a.0].insert_idx));
        let mut ok = true;
        for (si, ti) in &sorted {
            let site = &flat_sites[*si];
            if site.call_idx >= ins.len() { ok = false; break }
            let t = &targets[*ti];
            let sas_rid = sas_for(t, &mut sas_map, &mut sas_rows, &mut blob_adds);
            // callvirt: plant the null-this check FIRST (it sits at or before
            // the call, shifting the call index by its length)
            let mut call_at = site.call_idx;
            if site.virt {
                let k = 0x7000_0000usize + (*row as usize) * 32 + *si;
                let chk: Vec<RIns> = vec![
                    RIns { len: 1, op: 0x25, bytes: vec![0x25], br_target: -1, sw: Vec::new(), map_key: None }, // dup
                    RIns { len: 2, op: 0x2D, bytes: vec![0x2D, 0x00], br_target: k as i64, sw: Vec::new(), map_key: None }, // brtrue.s K
                    RIns { len: 1, op: 0x26, bytes: vec![0x26], br_target: -1, sw: Vec::new(), map_key: None }, // pop
                    RIns { len: 1, op: 0x14, bytes: vec![0x14], br_target: -1, sw: Vec::new(), map_key: None }, // ldnull
                    RIns { len: 1, op: 0x7A, bytes: vec![0x7A], br_target: -1, sw: Vec::new(), map_key: None }, // throw
                    RIns { len: 1, op: 0x00, bytes: vec![0x00], br_target: -1, sw: Vec::new(), map_key: Some(k) }, // K: nop
                ];
                ins.splice(site.insert_idx..site.insert_idx, chk);
                if site.insert_idx <= site.call_idx { call_at = site.call_idx + chk_len(); }
            }
            fn chk_len() -> usize { 6 }
            // replace the call with ldftn (+ calli)
            let mut b = vec![0xFE, 0x06];
            b.extend_from_slice(&t.token.to_le_bytes());
            ins[call_at] = RIns { len: 6, op: 0xFE, bytes: b, br_target: -1, sw: Vec::new(), map_key: ins[call_at].map_key };
            let mut b = vec![0x29];
            b.extend_from_slice(&(0x1100_0000u32 | sas_rid).to_le_bytes());
            ins.insert(call_at + 1, RIns { len: 5, op: 0x29, bytes: b, br_target: -1, sw: Vec::new(), map_key: None });
        }
        if !ok { continue }
        patches.push((*row, body, ins));
    }
    if patches.is_empty() { bail_warn!("no bodies could be rewritten"); }

    // projected row counts + width guard AFTER every blob addition
    let mut proj: Vec<u32> = tables.rows.clone();
    proj[0x11] += sas_rows.len() as u32;
    let blob_new = blob_size + blob_adds.iter().map(|a| a.len()).sum::<usize>();
    width_guard(&tables, &proj, streams.strings.1, blob_new)?;

    let (body_image, reloc) = relocate_bodies(pe, car_rva, patches, 3);
    if body_image.is_empty() { bail_warn!("no bodies relocated"); }

    let appends: Vec<(u8, Vec<Vec<u8>>)> = vec![(0x11, sas_rows)];
    let extra_valid = 1u64 << 0x11;
    let row_edits = HashMap::new();
    let str_adds: Vec<Vec<u8>> = Vec::new();
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, extra_valid,
                    &appends, &row_edits, &str_adds, &blob_adds, &body_image)?;
    repoint_method_rvas(pe, &reloc)?;

    let total_sites: usize = targets.iter().map(|t| t.sites.len()).sum();
    let n_virt = targets.iter().flat_map(|t| t.sites.iter()).filter(|s| s.virt).count();
    println!("  [✓] CallToCalli: {} targets, {} call sites -> calli ({} bodies relocated, {} callvirt w/ null-check)",
             targets.len(), total_sites, reloc.len(), n_virt);
    Ok(total_sites)
}
fn ins_prev_ok(body: &IlBody, i: usize) -> bool {
    i > 0 && body.ins[i - 1].op != 0xFE && !il_is_prefix(&body.ins[i - 1])
}

struct ObjRetTarget {
    rid: u32,
    ret_coded: Option<u32>, // coded TypeDefOrRef of a CLASS return (castclass operand)
    ret_is_string: bool,
}

/// BitMono ObjectReturnType parity (static-only flavor). Selected static
/// methods have their return type rewritten to System.Object in the metadata
/// (new sig blob appended to #Blob, MethodDef repointed - old bytes stay
/// orphaned) and every `call` site gains a castclass back to the real type,
/// so semantics are identical while decompilers see useless Object returns.
///
/// Restrictions: static, non-generic, default-cc, reference-type return
/// (ELEMENT_TYPE_CLASS or System.String), value-type-free tail, token used
/// ONLY as a direct call operand (no ldtoken/ldftn/delegate usage), not the
/// CLI entry point.
pub fn object_return_type(pe: &mut PEFile, max_targets: usize, skip_rvas: &[(u32, u32)]) -> Result<usize> {
    if pe.pin_md_root { eprintln!("  [!] object_return_type skipped: pinned metadata root (assembly-merge image)"); return Ok(0); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] object-return skipped for this assembly: {}", format!($($arg)*));
            return Ok(0);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let (car_idx, car_rva, _car_off) = match obf_carrier(pe, 0) {
        Some(v) => v,
        None => bail_warn!("cannot reserve .obf carrier section (no header room)"),
    };
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let data_len = pe.data.len();

    let Some(cli_off) = cli_header_file_offset(pe) else { bail_warn!("no CLI header") };
    if rd32(&pe.data, cli_off + 64) != 0 { bail_warn!("ReadyToRun image") }
    if rd32(&pe.data, cli_off + 48) != 0 { bail_warn!("VTableFixups present") }
    if tables.rows[0x20] > 0 {
        if let Some(f) = tables.int_at(&pe.data, 0x20, 0, 5) {
            if f & 1 != 0 { bail_warn!("strong-named assembly"); }
        }
    }
    if tables.rows[0x05] > 0 || tables.rows[0x07] > 0 { bail_warn!("MethodPtr/ParamPtr present (ENC)") }
    let entry_tok = rd32(&pe.data, cli_off + 20);

    let Some((blob_base, blob_size)) = streams.blob else { bail_warn!("no #Blob heap") };
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };
    let str_w = if tables.layout.strings_is_u32 { 4 } else { 2 };
    let blob_w = if tables.layout.blob_is_u32 { 4 } else { 2 };
    let sig_col_w = tables.col_size(Col::Blob);
    let row_06 = tables.row_size[0x06];

    // ---- candidates ----
    let mut cands: Vec<ObjRetTarget> = Vec::new();
    for mrid in 1..=tables.rows[0x06] as u32 {
        if (0x0600_0000u32 | mrid) == entry_tok { continue }
        let Some(rva) = tables.int_at(&pe.data, 0x06, mrid - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, mrid - 1, 2).unwrap_or(0);
        if flags & 0x2000 != 0 { continue }
        if flags & 0x0100 != 0 { continue }
        if flags & 0x0040 != 0 { continue }
        if flags & 0x0010 == 0 { continue }
        let name = heap_string_at(tables.int_at(&pe.data, 0x06, mrid - 1, 3).unwrap_or(0) as usize);
        if name.starts_with('.') { continue }
        if is_generic_owner(&tables, &pe.data, (mrid << 1) | 1) { continue }
        let Some(td) = td_of_method(&tables, &pe.data, mrid) else { continue };
        let _ = td;
        let sig_idx = tables.int_at(&pe.data, 0x06, mrid - 1, 4).unwrap_or(0) as usize;
        let sig_abs = blob_base + sig_idx;
        if sig_abs >= data_len { continue }
        let Some((_bl, bl_n)) = dotnet::read_compressed(&pe.data, sig_abs) else { continue };
        let sig_start = sig_abs + bl_n;
        if sig_start >= data_len || pe.data[sig_start] != 0x00 { continue }
        let Some((nparams, n_cnt)) = dotnet::read_compressed(&pe.data, sig_start + 1) else { continue };
        let tail_start = sig_start + 1 + n_cnt;
        if tail_start >= data_len { continue }
        let ret0 = pe.data[tail_start];
        let (ret_coded, ret_is_string) = match ret0 {
            0x12 => { // CLASS <coded>
                let Some((cd, _n)) = dotnet::read_compressed(&pe.data, tail_start + 1) else { continue };
                (Some(cd), false)
            }
            0x0E => (None, true),
            _ => continue,
        };
        // validate the whole tail walks (and reject FNPTR/ARRAY params)
        let mut q = tail_start;
        let mut ok = true;
        for _ in 0..=nparams {
            match type_end(&pe.data, q, 0) {
                Some(e) => q = e,
                None => { ok = false; break }
            }
        }
        if !ok || q > blob_base + blob_size { continue }
        cands.push(ObjRetTarget { rid: mrid, ret_coded, ret_is_string });
    }
    if cands.is_empty() { bail_warn!("no suitable static methods with reference returns"); }

    // ---- token usage scan: keep only direct-call usages ----
    let cand_set: HashSet<u32> = cands.iter().map(|c| c.rid).collect();
    let mut bad: HashSet<u32> = HashSet::new();
    let mut sites: HashMap<u32, Vec<(u32, usize)>> = HashMap::new(); // rid -> (body_row, call_idx)
    for row in 1..=tables.rows[0x06] {
        let Some(rva) = tables.int_at(&pe.data, 0x06, row - 1, 0) else { continue };
        if rva == 0 { continue }
        if skip_rvas.iter().any(|&(r, _)| r == rva) { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(body) = il_decode_body(&pe.data, fo) else { continue };
        for (i, r) in body.ins.iter().enumerate() {
            if r.bytes.len() != 5 { continue }
            let tok = u32::from_le_bytes(r.bytes[1..5].try_into().unwrap());
            if tok >> 24 != 0x06 { continue }
            let crid = tok & 0x00FF_FFFF;
            if !cand_set.contains(&crid) { continue }
            let direct_call = r.op == 0x28 && ins_prev_ok(&body, i);
            if direct_call {
                sites.entry(crid).or_default().push((row, i));
            } else {
                bad.insert(crid);
            }
        }
    }
    cands.retain(|c| !bad.contains(&c.rid) && !sites.get(&c.rid).map(|v| v.is_empty()).unwrap_or(true));
    cands.sort_by_key(|c| std::cmp::Reverse(sites.get(&c.rid).map(|v| v.len()).unwrap_or(0)));
    cands.truncate(max_targets);
    if cands.is_empty() { bail_warn!("no targets left after usage scan"); }

    // castclass operand tokens
    let mut str_adds: Vec<Vec<u8>> = Vec::new();
    let mut blob_adds: Vec<Vec<u8>> = Vec::new();
    let tr_w = tables.col_size(Col::Cd(Coded::ResolutionScope));
    let row_01 = tables.row_size[0x01];
    let mut tr_extra = 0u32;
    let mut add_tr: Option<Vec<u8>> = None;
    let mut cast_toks: Vec<u32> = Vec::new();
    for c in &cands {
        if let Some(cd) = c.ret_coded {
            // coded TypeDefOrRef -> metadata token
            let tok = match cd & 0x3 {
                0 => 0x0200_0000u32 | (cd >> 2),
                1 => 0x0100_0000u32 | (cd >> 2),
                2 => 0x1B00_0000u32 | (cd >> 2),
                _ => unreachable!(),
            };
            cast_toks.push(tok);
            continue;
        }
        // System.String: find or append a TypeRef
        let mut str_tr = 0u32;
        for tr in 1..=tables.rows[0x01] as u32 {
            let n = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 1).unwrap_or(0) as usize);
            let ns = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 2).unwrap_or(0) as usize);
            if n == "String" && ns == "System" { str_tr = tr; break }
        }
        if str_tr == 0 {
            if add_tr.is_none() {
                let mut mscorlib_ar = 0u32;
                for ar in 1..=tables.rows[0x23] as u32 {
                    let n = heap_string_at(tables.int_at(&pe.data, 0x23, ar - 1, 6).unwrap_or(0) as usize);
                    if n == "mscorlib" || n == "System.Runtime" || n == "System.Private.CoreLib" || n == "netstandard" {
                        mscorlib_ar = ar; break;
                    }
                }
                if mscorlib_ar == 0 { bad.insert(c.rid); continue }
                let name_o = str_add_to(&mut str_adds, streams.strings.1, "String");
                let name_s = str_add_to(&mut str_adds, streams.strings.1, "System");
                let mut row = Vec::with_capacity(row_01);
                row.extend_from_slice(&((mscorlib_ar << 2) | 2).to_le_bytes()[..tr_w]);
                row.extend_from_slice(&name_o.to_le_bytes()[..str_w]);
                row.extend_from_slice(&name_s.to_le_bytes()[..str_w]);
                add_tr = Some(row);
                tr_extra = 1;
            }
            str_tr = tables.rows[0x01] + 1;
        }
        cast_toks.push(0x0100_0000 | str_tr);
    }
    cands.retain(|c| !bad.contains(&c.rid));
    if cands.is_empty() { bail_warn!("no usable return-type tokens"); }

    // ---- build new sig blobs + row edits ----
    let mut row_edits: HashMap<(u8, u32), Vec<u8>> = HashMap::new();
    let mut per_body: HashMap<u32, Vec<(u32, u32)>> = HashMap::new(); // body_row -> (call_idx, cand_idx)
    for (ci, c) in cands.iter().enumerate() {
        for (row, idx) in &sites[&c.rid] {
            per_body.entry(*row).or_default().push((*idx as u32, ci as u32));
        }
        // new sig: same as old with ret type replaced by OBJECT
        let sig_idx = tables.int_at(&pe.data, 0x06, c.rid - 1, 4).unwrap_or(0) as usize;
        let sig_abs = blob_base + sig_idx;
        let Some((_bl, bl_n)) = dotnet::read_compressed(&pe.data, sig_abs) else { continue };
        let sig_start = sig_abs + bl_n;
        let Some((nparams, n_cnt)) = dotnet::read_compressed(&pe.data, sig_start + 1) else { continue };
        let tail_start = sig_start + 1 + n_cnt;
        let Some(ret_end) = type_end(&pe.data, tail_start, 0) else { continue };
        // end of the whole tail (ret + params) for verbatim param copy
        let mut q = ret_end;
        let mut ok = true;
        for _ in 0..nparams {
            match type_end(&pe.data, q, 0) {
                Some(e) => q = e,
                None => { ok = false; break }
            }
        }
        if !ok { continue }
        // new sig: DEFAULT cc, same count, OBJECT return, params verbatim
        let mut sig: Vec<u8> = Vec::with_capacity(4 + (q - ret_end));
        sig.push(0x00);
        dotnet::write_compressed(&mut sig, nparams);
        sig.push(0x1C); // OBJECT
        sig.extend_from_slice(&pe.data[ret_end..q]);
        let new_idx = blob_add_to(&mut blob_adds, blob_size, &sig);
        let e = tables.base[0x06] + (c.rid as usize - 1) * row_06;
        let mut row = pe.data[e..e + row_06].to_vec();
        let sig_off_in_row = row_06 - sig_col_w - tables.col_size(Col::Simple(0x08));
        row[sig_off_in_row..sig_off_in_row + sig_col_w]
            .copy_from_slice(&new_idx.to_le_bytes()[..sig_col_w]);
        row_edits.insert((0x06, c.rid), row);
    }

    // ---- rewrite bodies (insert castclass after each call) ----
    let mut patches: Vec<(u32, IlBody, Vec<RIns>)> = Vec::new();
    for (row, calls) in &per_body {
        let Some(rva) = tables.int_at(&pe.data, 0x06, *row - 1, 0) else { continue };
        if rva == 0 { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(body) = il_decode_body(&pe.data, fo) else { continue };
        let mut ins: Vec<RIns> = body.ins.clone();
        let mut sorted = calls.clone();
        sorted.sort_by(|a, b| b.0.cmp(&a.0));
        let mut ok = true;
        for (idx, ci) in &sorted {
            let idx = *idx as usize;
            if idx >= ins.len() { ok = false; break }
            // skip tail.-prefixed sites (conservative)
            if idx > 0 && ins[idx - 1].op == 0xFE { ok = false; break }
            let mut cast: Vec<u8> = vec![0x74]; // castclass
            cast.extend_from_slice(&cast_toks[*ci as usize].to_le_bytes());
            ins.insert(idx + 1, RIns {
                len: 5, op: 0x74, bytes: cast, br_target: -1, sw: Vec::new(), map_key: None,
            });
        }
        if !ok { continue }
        patches.push((*row, body, ins));
    }
    if patches.is_empty() { bail_warn!("no bodies could be rewritten"); }

    let str_new = streams.strings.1 + str_adds.iter().map(|a| a.len()).sum::<usize>();
    let blob_new = blob_size + blob_adds.iter().map(|a| a.len()).sum::<usize>();
    // width guard with projected rows (only TypeRef may grow; tables stay same size)
    let mut proj: Vec<u32> = tables.rows.clone();
    proj[0x01] += tr_extra;
    width_guard(&tables, &proj, str_new, blob_new)?;

    let (body_image, reloc) = relocate_bodies(pe, car_rva, patches, 1);
    let appends: Vec<(u8, Vec<Vec<u8>>)> = if tr_extra > 0 { vec![(0x01, vec![add_tr.unwrap()])] } else { Vec::new() };
    let extra_valid = if tr_extra > 0 { 1u64 << 0x01 } else { 0 };
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, extra_valid,
                    &appends, &row_edits, &str_adds, &blob_adds, &body_image)?;

    let total: usize = cands.iter().map(|c| sites[&c.rid].len()).sum();
    repoint_method_rvas(pe, &reloc)?;
    println!("  [✓] ObjectReturnType: {} methods now return object, {} call sites patched ({} bodies relocated)",
             cands.len(), total, reloc.len());
    Ok(cands.len())
}

// ---------------------------------------------------------------------------
// LocalVariableEncoding (--dotnet-locals-encode)
// ---------------------------------------------------------------------------

/// Per-slot encoding plan: slot always holds encode(value) =
/// ((value ^ xor_key) * multiplier + addend) & mask; loads decode, stores
/// encode. Multiplier is odd (invertible mod 2^bits); inverse via Newton
/// iteration (BitMono's exact construction).
struct LocEnc {
    slot: usize,
    width64: bool,
    mask: u64,
    xor_key: u64,
    mult: u64,
    addend: u64,
    inv_mult: u64,
    conv: Option<u8>, // conv.i1/u1/i2/u2 for sub-32-bit slots
}

impl LocEnc {
    fn encode(&self, v: u64) -> u64 { ((v ^ self.xor_key).wrapping_mul(self.mult).wrapping_add(self.addend)) & self.mask }
    fn ldc_const(&self, v: u64) -> Vec<u8> {
        if self.width64 {
            let mut b = vec![0x21];
            b.extend_from_slice(&(v as i64).to_le_bytes());
            b
        } else {
            let mut b = vec![0x20];
            b.extend_from_slice(&((v & self.mask) as u32).to_le_bytes());
            b
        }
    }
    fn conv_op(&self) -> Option<u8> { self.conv }
}

/// One decoded local-access site.
enum LocAccess {
    Load(usize),  // instruction index
    Store(usize), // instruction index
}

/// BitMono LocalVariableEncoding parity: integer local slots (i1/u1/char/i2/
/// u2/i4/u4/i8/u8; enum-underlying types are skipped in this port) are stored
/// encoded - every stloc becomes xor/mul/add before the store, every ldloc is
/// followed by sub/mul(inverse)/xor to decode, and the slot is initialized
/// with encode(0) at method entry. Decompilers see garbage arithmetic around
/// every local access while semantics are unchanged (IL arithmetic wraps mod
/// 2^32/2^64, matching the encoding ring).
///
/// Safety: slots whose address is taken (ldloca) are skipped; a slot is also
/// skipped when any of its accesses is immediately followed by a branch
/// target (an incoming branch would bypass the encode/decode sequence).
pub fn local_variable_encoding(pe: &mut PEFile, max_bodies: usize) -> Result<usize> {
    if pe.pin_md_root { eprintln!("  [!] local_variable_encoding skipped: pinned metadata root (assembly-merge image)"); return Ok(0); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] locals-encode skipped for this assembly: {}", format!($($arg)*));
            return Ok(0);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let (car_idx, car_rva, _car_off) = match obf_carrier(pe, 0) {
        Some(v) => v,
        None => bail_warn!("cannot reserve .obf carrier section (no header room)"),
    };
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;

    let Some(cli_off) = cli_header_file_offset(pe) else { bail_warn!("no CLI header") };
    if rd32(&pe.data, cli_off + 64) != 0 { bail_warn!("ReadyToRun image") }
    if rd32(&pe.data, cli_off + 48) != 0 { bail_warn!("VTableFixups present") }
    if tables.rows[0x20] > 0 {
        if let Some(f) = tables.int_at(&pe.data, 0x20, 0, 5) {
            if f & 1 != 0 { bail_warn!("strong-named assembly"); }
        }
    }
    if tables.rows[0x05] > 0 || tables.rows[0x07] > 0 { bail_warn!("MethodPtr/ParamPtr present (ENC)") }
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };

    let mut rng = crate::obf_rng::rng();
    use rand::Rng as _;
    let mut patches: Vec<(u32, IlBody, Vec<RIns>)> = Vec::new();
    let mut n_done = 0usize;
    'rows: for row in 1..=tables.rows[0x06] {
        if n_done >= max_bodies { break }
        let Some(rva) = tables.int_at(&pe.data, 0x06, row - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, row - 1, 2).unwrap_or(0);
        if flags & 0x0100 != 0 { continue } // abstract
        let name = heap_string_at(tables.int_at(&pe.data, 0x06, row - 1, 3).unwrap_or(0) as usize);
        if name.starts_with('.') { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(body) = il_decode_body(&pe.data, fo) else { continue };
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] lve: row {row} '{}' ins={} init_locals={} localsig={:08X}",
                name, body.ins.len(), body.init_locals, body.localsig);
        }
        if !body.init_locals { continue } // mirror BitMono: only zero-init bodies
        if body.ins.is_empty() { continue }
        let Some((nlocals, types)) = locals_info(&pe.data, &streams, body.localsig) else { continue };
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] lve: row {row} nlocals={} types={}", nlocals,
                types.iter().map(|b| format!("{b:02X}")).collect::<String>());
        }

        // ---- per-slot element types (only primitive encodable slots)
        // For VALUETYPE slots keep the coded TypeDefOrRef too so enum
        // underlying types can be resolved (BitMono parity).
        let mut slot_types: Vec<Option<(u8, u32)>> = Vec::with_capacity(nlocals);
        {
            let mut q = 0usize;
            for _ in 0..nlocals {
                let Some(end) = type_end(&types, q, 0) else { continue 'rows };
                let coded = if types[q] == 0x11 || types[q] == 0x12 {
                    dotnet::read_compressed(&types, q + 1).map(|(v, _)| v).unwrap_or(0)
                } else { 0 };
                slot_types.push(Some((types[q], coded)));
                q = end;
            }
        }
        // enum underlying type: VALUETYPE coded -> TypeDef extends System.Enum
        // -> first instance field (value__) signature element type.
        let enum_underlying = |coded: u32| -> Option<u8> {
            if coded & 0x3 != 0 { return None } // TypeDef tag 0 only
            let td = coded >> 2;
            if td == 0 || td > tables.rows[0x02] { return None }
            let ext = tables.int_at(&pe.data, 0x02, td - 1, 3)?;
            if ext & 0x3 != 1 { return None }
            let tr = (ext >> 2) as u32;
            if tr == 0 || tr > tables.rows[0x01] { return None }
            let tn = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 1)? as usize);
            let tns = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 2)? as usize);
            if !(tns == "System" && tn == "Enum") { return None }
            let fl = tables.int_at(&pe.data, 0x02, td - 1, 4)?;
            let next_fl = (td + 1..=tables.rows[0x02])
                .map(|t2| tables.int_at(&pe.data, 0x02, t2 - 1, 4).unwrap_or(tables.rows[0x04] + 1))
                .min().unwrap_or(tables.rows[0x04] + 1);
            for f in fl..next_fl.min(tables.rows[0x04] + 1) {
                let fflags = tables.int_at(&pe.data, 0x04, f - 1, 0).unwrap_or(0);
                if fflags & 0x0010 != 0 { continue } // static (value__ is instance)
                let sig = tables.int_at(&pe.data, 0x04, f - 1, 2)? as usize;
                let (blob_base2, blob_size2) = streams.blob?;
                let abs = blob_base2 + sig;
                if abs >= pe.data.len() || abs > blob_base2 + blob_size2 { return None }
                let Some((_l, ln)) = dotnet::read_compressed(&pe.data, abs) else { return None };
                let et = *pe.data.get(abs + ln)?;
                return Some(et);
            }
            None
        };
        let plan_for = |et: u8| -> Option<(bool, u64, Option<u8>)> {
            let (width, conv) = match et {
                0x04 => (8, Some(0x67)),   // I1
                0x05 => (8, Some(0xD2)),   // U1
                0x03 => (16, Some(0xD1)),  // CHAR (conv.u2)
                0x06 => (16, Some(0x68)),  // I2
                0x07 => (16, Some(0xD1)),  // U2
                0x08 => (32, None),        // I4
                0x09 => (32, None),        // U4
                0x0A => (64, None),        // I8
                0x0B => (64, None),        // U8
                _ => return None,
            };
            let mask: u64 = if width == 64 { u64::MAX } else { (1u64 << width) - 1 };
            Some((width == 64, mask, conv))
        };

        // ---- collect accesses + addressed slots + branch targets
        let mut targets: HashSet<usize> = HashSet::new();
        for r in &body.ins {
            if r.br_target >= 0 { targets.insert(r.br_target as usize); }
            for &t in &r.sw { targets.insert(t as usize); }
        }
        // A back-edge to offset 0 would re-run the entry init and clobber the
        // accumulated encoded value - skip such bodies.
        if targets.contains(&0) { continue }
        fn slot_of(r: &RIns) -> Option<(bool, usize)> { // (is_load, slot)
            match r.op {
                0x06..=0x09 => Some((true, (r.op - 0x06) as usize)),
                0x0A..=0x0D => Some((false, (r.op - 0x0A) as usize)),
                0x11 if r.bytes.len() == 2 => Some((true, r.bytes[1] as usize)),
                0x13 if r.bytes.len() == 2 => Some((false, r.bytes[1] as usize)),
                0xFE if r.bytes.len() == 4 => match r.bytes[1] {
                    0x0C => Some((true, u16::from_le_bytes([r.bytes[2], r.bytes[3]]) as usize)),
                    0x0E => Some((false, u16::from_le_bytes([r.bytes[2], r.bytes[3]]) as usize)),
                    _ => None,
                },
                _ => None,
            }
        }
        fn is_ldloca(r: &RIns) -> Option<usize> {
            match (r.op, r.bytes.len()) {
                (0x12, 2) => Some(r.bytes[1] as usize),
                (0xFE, 4) if r.bytes[1] == 0x0D => Some(u16::from_le_bytes([r.bytes[2], r.bytes[3]]) as usize),
                _ => None,
            }
        }
        let mut addressed: HashSet<usize> = HashSet::new();
        for r in &body.ins {
            if let Some(s) = is_ldloca(r) { addressed.insert(s); }
        }
        // accesses per slot; a slot is dropped if any access successor is a branch target
        let mut accesses: HashMap<usize, Vec<LocAccess>> = HashMap::new();
        let mut dropped: HashSet<usize> = HashSet::new();
        for (i, r) in body.ins.iter().enumerate() {
            let Some((is_load, slot)) = slot_of(r) else { continue };
            if slot >= nlocals { continue }
            if let Some(nx) = body.ins.get(i + 1) {
                if let Some(k) = nx.map_key {
                    if targets.contains(&k) { dropped.insert(slot); continue }
                }
            }
            accesses.entry(slot).or_default().push(if is_load { LocAccess::Load(i) } else { LocAccess::Store(i) });
        }

        // ---- build encoding plans
        let mut plans: HashMap<usize, LocEnc> = HashMap::new();
        for (slot, accs) in &accesses {
            if addressed.contains(slot) || dropped.contains(slot) { continue }
            let Some((et0, coded)) = slot_types.get(*slot).copied().flatten() else { continue };
            // enum underlying-type resolution (BitMono parity)
            let et = if et0 == 0x11 {
                match enum_underlying(coded) {
                    Some(u) => u,
                    None => continue,
                }
            } else { et0 };
            let Some((width64, mask, conv)) = plan_for(et) else { continue };
            let mut xor_key = (rng.gen::<u64>() & mask).wrapping_add(1) & mask;
            if xor_key == 0 { xor_key = 1 }
            let mut mult = (rng.gen::<u64>() & mask) | 1;
            if mult == 1 { mult = 3 }
            let mut addend = (rng.gen::<u64>() & mask).wrapping_add(1) & mask;
            if addend == 0 { addend = 1 }
            if (xor_key.wrapping_mul(mult).wrapping_add(addend)) & mask == 0 {
                addend = (addend + 1) & mask;
                if addend == 0 { addend = 1 }
            }
            let mut inv = mult;
            for _ in 0..6 {
                inv = inv.wrapping_mul(2u64.wrapping_sub(mult.wrapping_mul(inv)));
            }
            plans.insert(*slot, LocEnc {
                slot: *slot, width64, mask, xor_key, mult, addend,
                inv_mult: inv & mask, conv,
            });
        }
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] lve: row {row} accesses={} dropped={} addressed={} plans={}",
                accesses.len(), dropped.len(), addressed.len(), plans.len());
        }
        if plans.is_empty() { continue }

        // ---- rewrite (single pass; branch targets ride original map_keys)
        let mut ins: Vec<RIns> = Vec::with_capacity(body.ins.len() * 3);
        let mk = |bytes: Vec<u8>, mk: Option<usize>| -> RIns {
            let op = bytes[0];
            RIns { len: bytes.len(), op, bytes, br_target: -1, sw: Vec::new(), map_key: mk }
        };
        // entry initialization rides a synthetic key space like the junk pass
        let entry_key = 0x6000_0000usize;
        let mut entry_inits: Vec<RIns> = Vec::new();
        for (slot, p) in &plans {
            let v0 = p.encode(0);
            entry_inits.push(mk(p.ldc_const(v0), None));
            let mut st = vec![0xFE, 0x0E];
            st.extend_from_slice(&(*slot as u16).to_le_bytes());
            entry_inits.push(mk(st, None));
        }
        let _ = entry_key;
        for (i, r) in body.ins.iter().enumerate() {
            match slot_of(r) {
                Some((is_load, slot)) if plans.contains_key(&slot) => {
                    let p = &plans[&slot];
                    if is_load {
                        ins.push(r.clone()); // ldloc (keeps map_key)
                        // decode: sub addend; mul inv; xor key; conv
                        ins.push(mk(p.ldc_const(p.addend), None));
                        ins.push(mk(vec![0x59], None)); // sub
                        ins.push(mk(p.ldc_const(p.inv_mult), None));
                        ins.push(mk(vec![0x5A], None)); // mul
                        ins.push(mk(p.ldc_const(p.xor_key), None));
                        ins.push(mk(vec![0x61], None)); // xor
                        if let Some(c) = p.conv_op() { ins.push(mk(vec![c], None)); }
                    } else {
                        // store: ldc key; xor; ldc mult; mul; ldc addend; add; conv; stloc
                        let mk0 = r.map_key;
                        ins.push(mk(p.ldc_const(p.xor_key), mk0));
                        ins.push(mk(vec![0x61], None)); // xor
                        ins.push(mk(p.ldc_const(p.mult), None));
                        ins.push(mk(vec![0x5A], None)); // mul
                        ins.push(mk(p.ldc_const(p.addend), None));
                        ins.push(mk(vec![0x58], None)); // add
                        if let Some(c) = p.conv_op() { ins.push(mk(vec![c], None)); }
                        let mut st = vec![0xFE, 0x0E];
                        st.extend_from_slice(&(slot as u16).to_le_bytes());
                        ins.push(mk(st, None));
                    }
                }
                _ => ins.push(r.clone()),
            }
            let _ = i;
        }
        let mut full = entry_inits;
        full.extend(ins);
        patches.push((row, body, full));
        n_done += 1;
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] lve: row {row} '{}' encoded {} slots", name, plans.len());
        }
    }
    if patches.is_empty() { bail_warn!("no eligible bodies with integer locals"); }

    // no metadata rows change: only bodies move
    let proj: Vec<u32> = tables.rows.clone();
    let str_adds: Vec<Vec<u8>> = Vec::new();
    let blob_adds: Vec<Vec<u8>> = Vec::new();
    let (body_image, reloc) = relocate_bodies(pe, car_rva, patches, 4);
    if body_image.is_empty() { bail_warn!("no bodies relocated"); }
    let appends: Vec<(u8, Vec<Vec<u8>>)> = Vec::new();
    let row_edits = HashMap::new();
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, 0,
                    &appends, &row_edits, &str_adds, &blob_adds, &body_image)?;
    repoint_method_rvas(pe, &reloc)?;
    println!("  [✓] LocalVariableEncoding: {} bodies relocated with encoded integer locals", reloc.len());
    Ok(reloc.len())
}

// ---------------------------------------------------------------------------
// AntiDebugBreakpoints (--dotnet-anti-breakpoints) + AntiDnSpy (--dotnet-antidnspy)
// ---------------------------------------------------------------------------

/// Parse a body's locals signature -> (declared local count, verbatim type
/// bytes of exactly those locals). None when the sig is missing/undecodable.
fn locals_info(data: &[u8], streams: &Streams, localsig: u32) -> Option<(usize, Vec<u8>)> {
    if localsig == 0 { return Some((0, Vec::new())) }
    if localsig >> 24 != 0x11 { return None }
    let rid = (localsig & 0x00FF_FFFF) as usize;
    let t = Tables::compute(data, streams.tables).ok()?;
    if rid == 0 || rid > t.rows[0x11] as usize || t.row_size[0x11] == 0 { return None }
    let (blob_base, blob_size) = streams.blob?;
    let e = t.base[0x11] + (rid - 1) * t.row_size[0x11];
    let bi = if t.layout.blob_is_u32 {
        if e + 4 > data.len() { return None }
        u32::from_le_bytes(data[e..e + 4].try_into().ok()?) as usize
    } else {
        if e + 2 > data.len() { return None }
        u16::from_le_bytes(data[e..e + 2].try_into().ok()?) as usize
    };
    let base = blob_base + bi;
    if base + 2 > data.len() || base > blob_base + blob_size { return None }
    let b = &data[base..(blob_base + blob_size).min(data.len())];
    let (blen, mut i) = if b[0] & 0x80 == 0 { (b[0] as usize, 1usize) }
    else if b[0] & 0xC0 == 0x80 {
        if b.len() < 2 { return None }
        ((((b[0] & 0x3F) as usize) << 8) | b[1] as usize, 2usize)
    } else {
        if b.len() < 4 { return None }
        ((((b[0] & 0x1F) as usize) << 24) | ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | b[3] as usize, 4usize)
    };
    let end = (i + blen).min(b.len());
    let b = &b[..end];
    if i >= b.len() || b[i] != 0x07 { return None }
    i += 1;
    // NB: read_compressed returns (value, ENCODING LENGTH) - not the next
    // absolute index. Treating it as an index sliced the type list one byte
    // early (including the count byte, dropping the last real type), which
    // type-punned a GC-tracked String local as R8 and segfaulted the GC.
    let (count, ncnt) = dotnet::read_compressed(b, i)?;
    i += ncnt;
    // Walk EXACTLY `count` types: upstream blobs may carry trailing garbage
    // bytes after the declared locals (observed in the wild: a blob declaring
    // 4 slots with a stray 5th type byte - the CLR ignores bytes past the
    // count, but slicing them in would misalign appended locals and make
    // stloc/ldloca hit the wrong slot type -> "Bad method token" at JIT).
    let mut end_t = i;
    for _ in 0..count {
        end_t = type_end(b, end_t, 0)?;
    }
    Some((count as usize, b[i..end_t].to_vec()))
}

/// BitMono AntiDebugBreakpoints parity: timing-trap instrumentation. Eligible
/// method bodies get `t0 = DateTime.UtcNow` at entry and, just before the
/// final instruction, `if ((UtcNow - t0).TotalMilliseconds > 5000) 1/0`. A
/// debugger that pauses the process inside the method for more than five
/// seconds trips a DivideByZeroException on resume. Methods containing
/// Thread.Sleep / Task.Delay calls and methods with EH are skipped.
pub fn inject_anti_breakpoints(pe: &mut PEFile, max_bodies: usize) -> Result<usize> {
    if pe.pin_md_root { eprintln!("  [!] inject_anti_breakpoints skipped: pinned metadata root (assembly-merge image)"); return Ok(0); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] anti-breakpoints skipped for this assembly: {}", format!($($arg)*));
            return Ok(0);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let (car_idx, car_rva, _car_off) = match obf_carrier(pe, 0) {
        Some(v) => v,
        None => bail_warn!("cannot reserve .obf carrier section (no header room)"),
    };
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let data_len = pe.data.len();

    let Some(cli_off) = cli_header_file_offset(pe) else { bail_warn!("no CLI header") };
    if rd32(&pe.data, cli_off + 64) != 0 { bail_warn!("ReadyToRun image") }
    if rd32(&pe.data, cli_off + 48) != 0 { bail_warn!("VTableFixups present") }
    if tables.rows[0x20] > 0 {
        if let Some(f) = tables.int_at(&pe.data, 0x20, 0, 5) {
            if f & 1 != 0 { bail_warn!("strong-named assembly"); }
        }
    }
    if tables.rows[0x05] > 0 || tables.rows[0x07] > 0 { bail_warn!("MethodPtr/ParamPtr present (ENC)") }

    let Some((blob_base, blob_size)) = streams.blob else { bail_warn!("no #Blob heap") };
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };
    let str_w = if tables.layout.strings_is_u32 { 4 } else { 2 };
    let blob_w = if tables.layout.blob_is_u32 { 4 } else { 2 };
    let sas_w = tables.col_size(Col::Blob);
    let tr_w = tables.col_size(Col::Cd(Coded::ResolutionScope));
    let mr_cls_w = tables.col_size(Col::Cd(Coded::MemberRefParent));
    let row_01 = tables.row_size[0x01];
    let row_0a = tables.row_size[0x0A];
    let row_11 = if tables.rows[0x11] > 0 { tables.row_size[0x11] } else { sas_w };

    let mut mscorlib_ar = 0u32;
    for ar in 1..=tables.rows[0x23] as u32 {
        let n = heap_string_at(tables.int_at(&pe.data, 0x23, ar - 1, 6).unwrap_or(0) as usize);
        if n == "mscorlib" || n == "System.Runtime" || n == "System.Private.CoreLib" || n == "netstandard" {
            mscorlib_ar = ar; break;
        }
    }
    if mscorlib_ar == 0 { bail_warn!("no mscorlib AssemblyRef"); }

    let mut str_adds: Vec<Vec<u8>> = Vec::new();
    let mut blob_adds: Vec<Vec<u8>> = Vec::new();
    let mut tr_rows: Vec<Vec<u8>> = Vec::new();
    let mut next_tr = tables.rows[0x01] as u32 + 1;
    let scope = (mscorlib_ar << 2) | 2;

    let mut typeref = |name: &str, ns: &str, tr_rows: &mut Vec<Vec<u8>>, str_adds: &mut Vec<Vec<u8>>, next_tr: &mut u32| -> u32 {
        for tr in 1..=tables.rows[0x01] as u32 {
            let n = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 1).unwrap_or(0) as usize);
            let ns2 = heap_string_at(tables.int_at(&pe.data, 0x01, tr - 1, 2).unwrap_or(0) as usize);
            if n == name && ns2 == ns { return tr }
        }
        let name_o = str_add_to(str_adds, streams.strings.1, name);
        let name_s = str_add_to(str_adds, streams.strings.1, ns);
        let mut row = Vec::with_capacity(row_01);
        row.extend_from_slice(&scope.to_le_bytes()[..tr_w]);
        row.extend_from_slice(&name_o.to_le_bytes()[..str_w]);
        row.extend_from_slice(&name_s.to_le_bytes()[..str_w]);
        tr_rows.push(row);
        let tr = *next_tr;
        *next_tr += 1;
        tr
    };
    let tr_dt = typeref("DateTime", "System", &mut tr_rows, &mut str_adds, &mut next_tr);
    let tr_ts = typeref("TimeSpan", "System", &mut tr_rows, &mut str_adds, &mut next_tr);
    let coded = |tr: u32| -> u32 { (tr << 2) | 1 };

    let mut mr_rows: Vec<Vec<u8>> = Vec::new();
    let mut next_mr = tables.rows[0x0A] as u32 + 1;
    let mut memberref = |parent_tr: u32, name: &str, sig: &[u8], mr_rows: &mut Vec<Vec<u8>>, str_adds: &mut Vec<Vec<u8>>, blob_adds: &mut Vec<Vec<u8>>, next_mr: &mut u32| -> u32 {
        let name_i = str_add_to(str_adds, streams.strings.1, name);
        let sig_i = blob_add_to(blob_adds, blob_size, sig);
        let mut row = Vec::with_capacity(row_0a);
        row.extend_from_slice(&((parent_tr << 3) | 1).to_le_bytes()[..mr_cls_w]);
        row.extend_from_slice(&name_i.to_le_bytes()[..str_w]);
        row.extend_from_slice(&sig_i.to_le_bytes()[..blob_w]);
        mr_rows.push(row);
        let mr = *next_mr;
        *next_mr += 1;
        mr
    };
    // static DateTime DateTime::get_UtcNow()
    let mut sig: Vec<u8> = vec![0x00, 0x00];
    sig.push(0x11); dotnet::write_compressed(&mut sig, coded(tr_dt));
    let mr_utcnow = memberref(tr_dt, "get_UtcNow", &sig, &mut mr_rows, &mut str_adds, &mut blob_adds, &mut next_mr);
    // static TimeSpan DateTime::op_Subtraction(DateTime, DateTime)
    let mut sig = vec![0x00, 0x02];
    sig.push(0x11); dotnet::write_compressed(&mut sig, coded(tr_ts));
    sig.push(0x11); dotnet::write_compressed(&mut sig, coded(tr_dt));
    sig.push(0x11); dotnet::write_compressed(&mut sig, coded(tr_dt));
    let mr_sub = memberref(tr_dt, "op_Subtraction", &sig, &mut mr_rows, &mut str_adds, &mut blob_adds, &mut next_mr);
    // instance double TimeSpan::get_TotalMilliseconds()
    let sig = vec![0x20, 0x00, 0x0D];
    let mr_ms = memberref(tr_ts, "get_TotalMilliseconds", &sig, &mut mr_rows, &mut str_adds, &mut blob_adds, &mut next_mr);
    let tok = |mr: u32| -> u32 { 0x0A00_0000 | mr };

    // ---- eligible bodies ----
    let mut patches: Vec<(u32, IlBody, Vec<RIns>)> = Vec::new();
    let mut sas_rows: Vec<Vec<u8>> = Vec::new();
    let first_sas_rid = tables.rows[0x11] + 1;
    let mut locals_map: HashMap<Vec<u8>, u32> = HashMap::new();
    let mut n_done = 0usize;
    'rows: for row in 1..=tables.rows[0x06] {
        if n_done >= max_bodies { break }
        let Some(rva) = tables.int_at(&pe.data, 0x06, row - 1, 0) else { continue };
        if rva == 0 { continue }
        let flags = tables.int_at(&pe.data, 0x06, row - 1, 2).unwrap_or(0);
        if flags & 0x0100 != 0 { continue } // abstract
        let name = heap_string_at(tables.int_at(&pe.data, 0x06, row - 1, 3).unwrap_or(0) as usize);
        if name.starts_with('.') || name.starts_with("get_") || name.starts_with("set_") { continue }
        let Some(fo) = rva_to_file_offset(pe, rva) else { continue };
        let Some(mut body) = il_decode_body(&pe.data, fo) else { continue };
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] abp: row {row} ins={} eh={}", body.ins.len(), body.eh.len());
        }
        if body.ins.len() < 5 { continue }
        if !body.eh.is_empty() { continue } // conservative: no EH bodies
        // skip methods that call Thread.Sleep / Task.Delay (legit long methods)
        for r in &body.ins {
            if (r.op == 0x28 || r.op == 0x6F) && r.bytes.len() == 5 {
                let t = u32::from_le_bytes(r.bytes[1..5].try_into().unwrap());
                if t >> 24 == 0x0A {
                    let mn = heap_string_at(tables.int_at(&pe.data, 0x0A, (t & 0x00FF_FFFF) as u32 - 1, 1).unwrap_or(0) as usize);
                    if mn == "Sleep" || mn == "Delay" { continue 'rows }
                }
            }
        }
        let Some((nlocals, types)) = locals_info(&pe.data, &streams, body.localsig) else { continue };
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] abp: row {row} '{}' localsig={:08X} parsed count={} types={}",
                name, body.localsig, nlocals, types.iter().map(|b| format!("{b:02X}")).collect::<String>());
        }
        // locals blob: existing + DateTime + TimeSpan + int32
        let mut lblob: Vec<u8> = Vec::with_capacity(4 + types.len() + 12);
        lblob.push(0x07);
        dotnet::write_compressed(&mut lblob, (nlocals + 3) as u32);
        lblob.extend_from_slice(&types);
        lblob.push(0x11); dotnet::write_compressed(&mut lblob, coded(tr_dt));
        lblob.push(0x11); dotnet::write_compressed(&mut lblob, coded(tr_ts));
        lblob.push(0x08); // I4
        let slot_t = nlocals;
        let locals_tok = if let Some(&rid) = locals_map.get(&lblob) {
            0x1100_0000 | rid
        } else {
            let idx = blob_add_to(&mut blob_adds, blob_size, &lblob);
            let mut srow = Vec::with_capacity(row_11);
            srow.extend_from_slice(&idx.to_le_bytes()[..sas_w]);
            sas_rows.push(srow);
            let rid = first_sas_rid + sas_rows.len() as u32 - 1;
            locals_map.insert(lblob.clone(), rid);
            0x1100_0000 | rid
        };
        body.localsig = locals_tok;

        let mut ins: Vec<RIns> = body.ins.clone();
        let mk = |bytes: Vec<u8>| -> RIns {
            let op = bytes[0];
            RIns { len: bytes.len(), op, bytes, br_target: -1, sw: Vec::new(), map_key: None }
        };
        // entry: t0 = UtcNow
        let mut entry: Vec<RIns> = Vec::with_capacity(2);
        let mut b = vec![0x28]; b.extend_from_slice(&tok(mr_utcnow).to_le_bytes());
        entry.push(mk(b));
        let mut b = vec![0xFE, 0x0E]; b.extend_from_slice(&(slot_t as u16).to_le_bytes());
        entry.push(mk(b));
        ins.splice(0..0, entry);

        // exit trap before the final instruction
        let last = ins.len() - 1;
        let skip_key = 0x7000_0000usize + (row as usize) * 16;
        let mut exit_seq: Vec<RIns> = Vec::with_capacity(14);
        let mut b = vec![0x28]; b.extend_from_slice(&tok(mr_utcnow).to_le_bytes());
        exit_seq.push(mk(b));
        let mut b = vec![0xFE, 0x0C]; b.extend_from_slice(&(slot_t as u16).to_le_bytes()); // ldloc (long) t0
        exit_seq.push(mk(b));
        let mut b = vec![0x28]; b.extend_from_slice(&tok(mr_sub).to_le_bytes());
        exit_seq.push(mk(b));
        let mut b = vec![0xFE, 0x0E]; b.extend_from_slice(&((slot_t + 1) as u16).to_le_bytes()); // stloc ts
        exit_seq.push(mk(b));
        let mut b = vec![0xFE, 0x0D]; b.extend_from_slice(&((slot_t + 1) as u16).to_le_bytes()); // ldloca ts
        exit_seq.push(mk(b));
        let mut b = vec![0x28]; b.extend_from_slice(&tok(mr_ms).to_le_bytes());
        exit_seq.push(mk(b));
        let mut b = vec![0x23]; b.extend_from_slice(&5000.0f64.to_le_bytes()); // ldc.r8 5000
        exit_seq.push(mk(b));
        exit_seq.push(RIns { len: 2, op: 0x36, bytes: vec![0x36, 0x00], br_target: skip_key as i64, sw: Vec::new(), map_key: None }); // ble.un.s SKIP
        exit_seq.push(mk(vec![0x17])); // ldc.i4.1
        exit_seq.push(mk(vec![0x16])); // ldc.i4.0
        exit_seq.push(mk(vec![0x5B])); // div -> DivideByZero when elapsed > 5s
        exit_seq.push(mk(vec![0x26])); // pop
        exit_seq.push(RIns { len: 1, op: 0x00, bytes: vec![0x00], br_target: -1, sw: Vec::new(), map_key: Some(skip_key) }); // SKIP: nop
        ins.splice(last..last, exit_seq);

        patches.push((row, body, ins));
        n_done += 1;
    }
    if patches.is_empty() { bail_warn!("no eligible method bodies"); }

    let mut proj: Vec<u32> = tables.rows.clone();
    proj[0x01] += tr_rows.len() as u32;
    proj[0x0A] += mr_rows.len() as u32;
    proj[0x11] += sas_rows.len() as u32;
    let str_new = streams.strings.1 + str_adds.iter().map(|a| a.len()).sum::<usize>();
    let blob_new = blob_size + blob_adds.iter().map(|a| a.len()).sum::<usize>();
    width_guard(&tables, &proj, str_new, blob_new)?;

    if std::env::var_os("EXEOBF_DEBUG").is_some() {
        eprintln!("[dbg] abp: patches={}", patches.len());
    }
    let n_patches = patches.len();
    let (body_image, reloc) = relocate_bodies(pe, car_rva, patches, 12);
    if std::env::var_os("EXEOBF_DEBUG").is_some() {
        eprintln!("[dbg] abp: relocated={} (dropped {})", reloc.len(), n_patches - reloc.len());
    }
    if body_image.is_empty() { bail_warn!("no bodies relocated"); }

    let mut appends: Vec<(u8, Vec<Vec<u8>>)> = Vec::new();
    if !tr_rows.is_empty() { appends.push((0x01, tr_rows)); }
    appends.push((0x0A, mr_rows));
    appends.push((0x11, sas_rows));
    let extra_valid = (1u64 << 0x0A) | (1u64 << 0x11) | if appends.iter().any(|(t, _)| *t == 0x01) { 1u64 << 0x01 } else { 0 };
    let row_edits = HashMap::new();
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, extra_valid,
                    &appends, &row_edits, &str_adds, &blob_adds, &body_image)?;
    let _ = data_len;
    repoint_method_rvas(pe, &reloc)?;
    println!("  [✓] AntiDebugBreakpoints: {} bodies instrumented with a 5s timing trap", reloc.len());
    Ok(reloc.len())
}

/// BitMono AntiDnSpyAnalyzer parity: flip the <Module> type to ExplicitLayout.
/// dnSpy's analyzers crash on an explicitly-laid-out module type (their
/// defensive code expects Auto/Sequential). The CLR loads it fine (verified
/// on .NET Framework); Mono-only per BitMono's own moniker, so opt-in.
pub fn antidnspy(pe: &mut PEFile) -> Result<bool> {
    if pe.pin_md_root { eprintln!("  [!] antidnspy skipped: pinned metadata root (assembly-merge image)"); return Ok(false); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] antidnspy skipped for this assembly: {}", format!($($arg)*));
            return Ok(false);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let (car_idx, car_rva, _car_off) = match obf_carrier(pe, 0) {
        Some(v) => v,
        None => bail_warn!("cannot reserve .obf carrier section"),
    };
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    if tables.rows[0x02] == 0 { bail_warn!("no TypeDef table"); }
    // <Module> is NOT necessarily typedef row 1: earlier pipeline stages
    // (module-init injection) insert typedefs mid-table. Find it by name,
    // exactly like inject_calli's ldtoken operand does.
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };
    let mut module_td = 0u32;
    for td in 1..=tables.rows[0x02] as u32 {
        if heap_string_at(tables.int_at(&pe.data, 0x02, td - 1, 1).unwrap_or(0) as usize) == "<Module>" {
            module_td = td;
            break;
        }
    }
    if module_td == 0 { bail_warn!("no <Module> typedef"); }
    let row_02 = tables.row_size[0x02];
    let e = tables.base[0x02] + (module_td as usize - 1) * row_02;
    let flags = u32::from_le_bytes(pe.data[e..e + 4].try_into().unwrap());
    if flags & 0x18 == 0x10 { return Ok(false) } // already ExplicitLayout
    let new_flags = (flags & !0x18) | 0x10;
    let mut row = pe.data[e..e + row_02].to_vec();
    row[0..4].copy_from_slice(&new_flags.to_le_bytes());
    let mut row_edits = HashMap::new();
    row_edits.insert((0x02u8, module_td), row);
    let proj: Vec<u32> = tables.rows.clone();
    let appends: Vec<(u8, Vec<Vec<u8>>)> = Vec::new();
    let str_adds: Vec<Vec<u8>> = Vec::new();
    let blob_adds: Vec<Vec<u8>> = Vec::new();
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, 0,
                    &appends, &row_edits, &str_adds, &blob_adds, &[])?;
    println!("  [✓] AntiDnSpy: <Module> flipped to ExplicitLayout (dnSpy analyzers crash)");
    Ok(true)
}

// ---------------------------------------------------------------------------
// Anti-tooling: SuppressIldasm + de4dot decoys
// ---------------------------------------------------------------------------

/// ildasm refuses to disassemble any assembly carrying
/// SuppressIldasmAttribute (a one-row CustomAttribute addition, append-only).
/// The decoy TypeRefs are anti-de4dot bait: namespaced like well-known
/// commercial protectors so signature-driven unpackers latch onto the wrong
/// family of decrypter.
pub fn inject_anti_tooling(pe: &mut PEFile) -> Result<bool> {
    if pe.pin_md_root { eprintln!("  [!] inject_anti_tooling skipped: pinned metadata root (assembly-merge image)"); return Ok(false); }
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] anti-tooling skipped for this assembly: {}", format!($($arg)*));
            return Ok(false);
        }};
    }
    if is_mixed_mode(pe) { bail_warn!("mixed-mode C++/CLI image"); }
    strip_authenticode(pe);
    let Some((car_idx, car_rva, _car_off)) = obf_carrier(pe, 0) else { bail_warn!("cannot reserve .obf carrier section") };
    let streams = match locate_streams_pub(pe) { Ok(s) => s, Err(_) => bail_warn!("not a .NET assembly") };
    let tables = match Tables::compute(&pe.data, streams.tables) { Ok(t) => t, Err(_) => bail_warn!("bad metadata") };
    if tables.rows[0x20] == 0 { bail_warn!("no Assembly row"); }
    if tables.rows[0x05] > 0 || tables.rows[0x07] > 0 { bail_warn!("MethodPtr/ParamPtr present (ENC)") }

    let str_w = if tables.layout.strings_is_u32 { 4 } else { 2 };
    let blob_w = if tables.layout.blob_is_u32 { 4 } else { 2 };
    let tr_w = tables.col_size(Col::Cd(Coded::ResolutionScope));
    let ca_parent_w = tables.col_size(Col::Cd(Coded::HasCustomAttribute));
    let ca_type_w = tables.col_size(Col::Cd(Coded::CustomAttributeType));
    let ca_val_w = tables.col_size(Col::Blob);
    let row_01 = tables.row_size[0x01];
    let row_0a = tables.row_size[0x0A];
    let Some((_blob_base, blob_size)) = streams.blob else { bail_warn!("no #Blob heap") };
    let heap_string_at = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };

    let mut str_adds: Vec<Vec<u8>> = Vec::new();
    let mut blob_adds: Vec<Vec<u8>> = Vec::new();
    let mut tr_rows: Vec<Vec<u8>> = Vec::new();
    let mut ca_rows: Vec<Vec<u8>> = Vec::new();
    let mut mr_rows: Vec<Vec<u8>> = Vec::new();
    let mut extra_valid = 0u64;

    // ---- SuppressIldasmAttribute TypeRef + CA on the Assembly ----
    let mut mscorlib_ar = 0u32;
    for ar in 1..=tables.rows[0x23] as u32 {
        let n = heap_string_at(tables.int_at(&pe.data, 0x23, ar - 1, 6).unwrap_or(0) as usize);
        if n == "mscorlib" || n == "System.Runtime" || n == "System.Private.CoreLib" || n == "netstandard" {
            mscorlib_ar = ar; break;
        }
    }
    if mscorlib_ar > 0 {
        let name_o = str_add_to(&mut str_adds, streams.strings.1, "SuppressIldasmAttribute");
        let name_s = str_add_to(&mut str_adds, streams.strings.1, "System.Runtime.CompilerServices");
        let mut row = Vec::with_capacity(row_01);
        row.extend_from_slice(&((mscorlib_ar << 2) | 2).to_le_bytes()[..tr_w]);
        row.extend_from_slice(&name_o.to_le_bytes()[..str_w]);
        row.extend_from_slice(&name_s.to_le_bytes()[..str_w]);
        tr_rows.push(row);
        extra_valid |= 1u64 << 0x01;
        let sil_tr = tables.rows[0x01] as u32 + 1;
        // The CA's Type must be a MEMBERREF to the attribute's .ctor - coding
        // the TypeRef row here (the old bug) pointed the CA at whatever
        // MemberRef occupied that row, so the attribute was garbage and
        // reflection over assembly attributes could throw.
        let mr_cls_w = tables.col_size(Col::Cd(Coded::MemberRefParent));
        let ctor_name = str_add_to(&mut str_adds, streams.strings.1, ".ctor");
        let ctor_sig = blob_add_to(&mut blob_adds, blob_size, &[0x20, 0x00, 0x01]); // HASTHIS void()
        let mut mr = Vec::with_capacity(row_0a);
        mr.extend_from_slice(&((sil_tr << 3) | 1).to_le_bytes()[..mr_cls_w]); // MemberRefParent: TypeRef
        mr.extend_from_slice(&ctor_name.to_le_bytes()[..str_w]);
        mr.extend_from_slice(&ctor_sig.to_le_bytes()[..blob_w]);
        mr_rows.push(mr);
        extra_valid |= 1u64 << 0x0A;
        let sil_mr = tables.rows[0x0A] as u32 + 1;
        // CA blob: prolog 0x0001, no fields
        let ca_val = blob_add_to(&mut blob_adds, blob_size, &[0x01, 0x00, 0x00, 0x00]);
        let mut ca = Vec::with_capacity(ca_parent_w + ca_type_w + ca_val_w);
        ca.extend_from_slice(&((1u32 << 5) | 15).to_le_bytes()[..ca_parent_w]); // Assembly (tag 15)
        ca.extend_from_slice(&((sil_mr << 3) | 3).to_le_bytes()[..ca_type_w]); // CustomAttributeType: MemberRef
        ca.extend_from_slice(&ca_val.to_le_bytes()[..ca_val_w]);
        ca_rows.push(ca);
        extra_valid |= 1u64 << 0x0C;
    }

    // ---- decoy protector TypeRefs (anti-de4dot bait) ----
    let decoys = [
        ("AgileDotNet", "SecureTeam.Attributes"),
        ("ObfuscatedByGoliath", "SecureTeam.Attributes"),
        ("PoweredByAttribute", "NetGuard"),
    ];
    for (name, ns) in decoys {
        let name_o = str_add_to(&mut str_adds, streams.strings.1, name);
        let name_s = str_add_to(&mut str_adds, streams.strings.1, ns);
        let scope = if mscorlib_ar > 0 { (mscorlib_ar << 2) | 2 } else { (1 << 2) | 2 };
        let mut row = Vec::with_capacity(row_01);
        row.extend_from_slice(&scope.to_le_bytes()[..tr_w]); // ResolutionScope: AssemblyRef
        row.extend_from_slice(&name_o.to_le_bytes()[..str_w]);
        row.extend_from_slice(&name_s.to_le_bytes()[..str_w]);
        tr_rows.push(row);
    }
    extra_valid |= 1u64 << 0x01;

    let mut proj: Vec<u32> = tables.rows.clone();
    proj[0x01] += tr_rows.len() as u32;
    proj[0x0A] += mr_rows.len() as u32;
    proj[0x0C] += ca_rows.len() as u32;
    let str_new = streams.strings.1 + str_adds.iter().map(|a| a.len()).sum::<usize>();
    let blob_new = blob_size + blob_adds.iter().map(|a| a.len()).sum::<usize>();
    width_guard(&tables, &proj, str_new, blob_new)?;

    let row_0c = if tables.rows[0x0C] > 0 { tables.row_size[0x0C] } else { ca_parent_w + ca_type_w + ca_val_w };
    if ca_rows.iter().any(|r| r.len() != row_0c) { bail_warn!("CustomAttribute row width mismatch"); }

    let appends: Vec<(u8, Vec<Vec<u8>>)> = vec![(0x01, tr_rows), (0x0A, mr_rows), (0x0C, ca_rows)];
    let row_edits = HashMap::new();
    splice_metadata(pe, car_idx, car_rva, &streams, &tables, &proj, extra_valid,
                    &appends, &row_edits, &str_adds, &blob_adds, &[])?;
    println!("  [✓] Anti-tooling: SuppressIldasmAttribute + {} decoy TypeRefs", appends[0].1.len());
    Ok(true)
}

// ---------------------------------------------------------------------------
// PE-level cheap wins (BitDecompiler parity)
// ---------------------------------------------------------------------------

/// Append `kb` KiB of RNG junk after the final section raw data (the PE
/// "overlay"). Breaks naive parsers and hash-based tooling.
pub fn overlay_junk(pe: &mut PEFile, kb: usize) -> usize {
    let n = kb.saturating_mul(1024);
    if n == 0 { return 0 }
    let mut rng = crate::obf_rng::rng();
    use rand::RngCore;
    let mut buf = vec![0u8; n];
    rng.fill_bytes(&mut buf);
    pe.data.extend_from_slice(&buf);
    n
}
