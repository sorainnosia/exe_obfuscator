//! Portable PDB regeneration: remap the debug tables of an input Portable PDB
//! onto obfuscated method bodies (RegenerateDebugInfo parity, remap slice).
//!
//! Valid only for transforms that keep MethodDef row ids stable (il-obf:
//! control flow / constants / junk / flattening — bodies are rewritten in
//! place, no rows inserted). The PDB id is preserved verbatim, so the
//! regenerated PDB matches the output PE's existing RSDS debug directory
//! entry without touching the PE.
//!
//! Format: ECMA-335 metadata root (BSJB) with #Pdb, #~, #Strings, #GUID,
//! #Blob, (#US) streams; debug tables 0x30..0x37 per the Portable PDB v1.0
//! spec. Any layout we do not fully understand (non-debug tables in #~,
//! missing streams) returns None and the caller keeps the skip-with-note
//! behavior.

use std::collections::HashMap;

/// method rid -> (old IL offset -> new IL offset), from obfuscate_il.
pub type MethodOffsetMaps = HashMap<u32, HashMap<u32, u32>>;

// ---------- little helpers ----------
fn ru16(d: &[u8], p: usize) -> Option<u16> {
    Some(u16::from_le_bytes(d.get(p..p + 2)?.try_into().ok()?))
}
fn ru32(d: &[u8], p: usize) -> Option<u32> {
    Some(u32::from_le_bytes(d.get(p..p + 4)?.try_into().ok()?))
}
fn ru64(d: &[u8], p: usize) -> Option<u64> {
    Some(u64::from_le_bytes(d.get(p..p + 8)?.try_into().ok()?))
}

/// ECMA-335 compressed unsigned integer.
fn read_cuint(d: &[u8], p: &mut usize) -> Option<u32> {
    let b = *d.get(*p)?;
    *p += 1;
    if b & 0x80 == 0 {
        Some(b as u32)
    } else if b & 0xC0 == 0x80 {
        let b2 = *d.get(*p)?;
        *p += 1;
        Some((((b & 0x3F) as u32) << 8) | b2 as u32)
    } else if b & 0xE0 == 0xC0 {
        let rest = d.get(*p..*p + 3)?;
        *p += 3;
        Some((((b & 0x1F) as u32) << 24)
            | ((rest[0] as u32) << 16)
            | ((rest[1] as u32) << 8)
            | rest[2] as u32)
    } else {
        None
    }
}

/// ECMA-335 compressed signed integer (zigzag).
fn read_cint(d: &[u8], p: &mut usize) -> Option<i32> {
    let u = read_cuint(d, p)?;
    Some(((u >> 1) as i32) ^ -((u & 1) as i32))
}

fn write_cuint(out: &mut Vec<u8>, mut v: u32) {
    if v < 0x80 {
        out.push(v as u8);
    } else if v < 0x4000 {
        out.push(0x80 | (v >> 8) as u8);
        out.push(v as u8);
    } else {
        out.push(0xC0 | (v >> 24) as u8);
        out.push((v >> 16) as u8);
        out.push((v >> 8) as u8);
        out.push(v as u8);
    }
}

fn write_cint(out: &mut Vec<u8>, v: i32) {
    let zz = ((v << 1) ^ (v >> 31)) as u32;
    write_cuint(out, zz);
}

// ---------- root / stream parsing ----------
struct StreamEnt {
    name: String,
    content: Vec<u8>,
}

fn parse_root(data: &[u8]) -> Option<(u16, Vec<u8>, Vec<StreamEnt>)> {
    if data.len() < 16 || &data[0..4] != b"BSJB" {
        return None;
    }
    let vlen = ru32(data, 12)? as usize;
    let shb = 16 + ((vlen + 3) & !3);
    let flags = ru16(data, shb)?;
    let nstreams = ru16(data, shb + 2)? as usize;
    let mut p = shb + 4;
    let mut hdrs: Vec<(u32, u32, usize, usize)> = Vec::new(); // rel, size, name_off, name_pad
    for _ in 0..nstreams {
        let rel = ru32(data, p)?;
        let size = ru32(data, p + 4)?;
        let noff = p + 8;
        let mut e = noff;
        while e < data.len() && data[e] != 0 {
            e += 1;
        }
        if e >= data.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&data[noff..e]).into_owned();
        let padded = (e + 1 - noff + 3) & !3;
        hdrs.push((rel, size, noff, padded));
        p = noff + padded;
        let _ = name;
    }
    // second pass needs names; redo with names kept
    let mut streams: Vec<StreamEnt> = Vec::new();
    let mut i = 0;
    let mut p2 = shb + 4;
    for _ in 0..nstreams {
        let (rel, size, noff, padded) = hdrs[i];
        let name = String::from_utf8_lossy(&data[noff..noff + padded]).trim_end_matches('\0').to_string();
        let start = rel as usize;
        let end = start.checked_add(size as usize)?;
        streams.push(StreamEnt {
            name,
            content: data.get(start..end)?.to_vec(),
        });
        p2 = noff + padded;
        i += 1;
    }
    let _ = p2;
    Some((flags, data[16..16 + vlen].to_vec(), streams))
}

// ---------- table model ----------
#[derive(Clone, Copy)]
enum Col {
    U16,
    U32,
    Rid(u8),   // simple index into table id
    Blob,
    Str,
    Guid,
    Cdi,       // HasCustomDebugInformation coded index
}

fn schema(t: u8) -> Option<&'static [Col]> {
    Some(match t {
        0x30 => &[Col::Blob, Col::Guid, Col::Blob, Col::Guid],
        0x31 => &[Col::Rid(0x30), Col::Blob],
        0x32 => &[Col::Rid(0x06), Col::Rid(0x35), Col::Rid(0x33), Col::Rid(0x34), Col::U32, Col::U32],
        0x33 => &[Col::U16, Col::U16, Col::Str],
        0x34 => &[Col::Str, Col::Blob],
        0x35 => &[Col::Rid(0x35), Col::Blob],
        0x36 => &[Col::Rid(0x06), Col::Rid(0x06)],
        0x37 => &[Col::Cdi, Col::Guid, Col::Blob],
        _ => return None,
    })
}

/// HasCustomDebugInformation tag -> table id (Portable PDB spec).
const CDI_TAGS: [u8; 27] = [
    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20,
    0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B, 0x30, 0x32, 0x33, 0x34, 0x35,
];

fn cdi_max_rows(ts_rows: &[u32; 64], rows: &[u32; 64]) -> u32 {
    let mut m = 0u32;
    for &t in CDI_TAGS.iter() {
        let r = if t >= 0x30 { rows[t as usize] } else { ts_rows[t as usize] };
        m = m.max(r);
    }
    m
}

struct Tbl {
    cols: &'static [Col],
    rows: Vec<Vec<u64>>,
}

pub fn regenerate_pdb(pdb: &[u8], remap: &MethodOffsetMaps) -> Option<Vec<u8>> {
    if remap.is_empty() {
        return None;
    }
    let (_flags, version, mut streams) = parse_root(pdb)?;

    // #Pdb: id (20), entryPoint u32, referencedTS u64, rows for referenced TS tables
    let pdbi = streams.iter().find(|s| s.name == "#Pdb")?.content.clone();
    if pdbi.len() < 32 {
        return None;
    }
    let mut ts_rows = [0u32; 64];
    {
        let mut p = 24usize;
        let refmask = ru64(&pdbi, 24 - 8)?;
        let mut p = 24usize;
        let _ = p;
        let mut p = 32usize;
        let _ = refmask;
        let refmask = ru64(&pdbi, 24)?;
        let mut p = 32usize;
        for t in 0..64 {
            if refmask >> t & 1 == 1 {
                ts_rows[t] = ru32(&pdbi, p)?;
                p += 4;
            }
        }
        let _ = &mut p;
    }

    let tilde_idx = streams.iter().position(|s| s.name == "#~" || s.name == "#-")?;
    let blob_idx = streams.iter().position(|s| s.name == "#Blob")?;
    let strings_idx = streams.iter().position(|s| s.name == "#Strings");
    let guid_idx = streams.iter().position(|s| s.name == "#GUID");

    // ---- parse #~ ----
    let td = streams[tilde_idx].content.clone();
    if td.len() < 24 {
        return None;
    }
    let heap_sizes = td[6];
    let valid = ru64(&td, 8)?;
    let sorted = ru64(&td, 16)?;
    if valid == 0 || (valid >> 32) != 0 && (valid >> 32) & !0xFFu64 != 0 {
        // debug tables are 0x30..0x37: bits 48..56 of the u64
    }
    // only debug tables allowed in #~
    if valid & !0x00FF_0000_0000_0000u64 != 0 {
        return None;
    }
    let mut rows = [0u32; 64];
    let mut p = 24usize;
    for t in 0..64 {
        if valid >> t & 1 == 1 {
            rows[t] = ru32(&td, p)?;
            p += 4;
        }
    }
    let str_big = strings_idx
        .map(|i| streams[i].content.len() >= 0x10000)
        .unwrap_or(false)
        || heap_sizes & 0x01 != 0;
    let guid_big = guid_idx
        .map(|i| streams[i].content.len() >= 0x10000)
        .unwrap_or(false)
        || heap_sizes & 0x02 != 0;
    let blob_big = streams[blob_idx].content.len() >= 0x10000 || heap_sizes & 0x04 != 0;

    let col_width = |c: &Col| -> usize {
        match c {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Blob => if blob_big { 4 } else { 2 },
            Col::Str => if str_big { 4 } else { 2 },
            Col::Guid => if guid_big { 4 } else { 2 },
            Col::Rid(t) => {
                let n = if *t >= 0x30 { rows[*t as usize] } else { ts_rows[*t as usize] };
                if n >= 0x10000 { 4 } else { 2 }
            }
            Col::Cdi => {
                if cdi_max_rows(&ts_rows, &rows) >= (1 << 11) { 4 } else { 2 }
            }
        }
    };

    let mut tbls: HashMap<u8, Tbl> = HashMap::new();
    for t in 0..64 {
        if valid >> t & 1 == 0 {
            continue;
        }
        let cols = schema(t as u8)?;
        let w: usize = cols.iter().map(|c| col_width(c)).sum();
        let n = rows[t] as usize;
        let mut tr = Vec::with_capacity(n);
        for r in 0..n {
            let mut row = Vec::with_capacity(cols.len());
            let mut q = p + r * w;
            for c in cols {
                let v = match col_width(c) {
                    2 => ru16(&td, q)? as u64,
                    _ => ru32(&td, q)? as u64,
                };
                row.push(v);
                q += col_width(c);
            }
            tr.push(row);
        }
        p += w * n;
        tbls.insert(t as u8, Tbl { cols, rows: tr });
    }

    // ---- blob heap: parse originals, append remapped ones ----
    let mut blob_heap: Vec<u8> = streams[blob_idx].content.clone();
    let mut new_blob_at = |heap: &mut Vec<u8>, bytes: &[u8]| -> u32 {
        let off = heap.len() as u32;
        write_cuint(heap, bytes.len() as u32);
        heap.extend_from_slice(bytes);
        while heap.len() % 4 != 0 {
            heap.push(0);
        }
        off
    };

    // remap MethodDebugInformation (0x31): row index+1 == MethodDef rid
    if let Some(t31) = tbls.get_mut(&0x31u8) {
        for (i, row) in t31.rows.iter_mut().enumerate() {
            let rid = (i + 1) as u32;
            let Some(map) = remap.get(&rid) else { continue };
            if row[1] == 0 {
                continue; // no sequence points for this method
            }
            if std::env::var_os("EXEOBF_PDBDBG").is_some() {
                eprintln!("[pdbdbg] t31 rid {} has map ({} entries), sp idx={}", rid, map.len(), row[1]);
            }
            let bi = row[1] as usize;
            let Some(sp) = remap_sequence_points(&blob_heap, bi, map, row[0] != 0) else { continue };
            if sp.is_empty() {
                continue;
            }
            row[1] = new_blob_at(&mut blob_heap, &sp) as u64;
        }
    }

    // remap LocalScope (0x32): StartOffset col 4, Length col 5
    if let Some(t32) = tbls.get_mut(&0x32u8) {
        for row in t32.rows.iter_mut() {
            let m = row[0] as u32;
            let Some(map) = remap.get(&m) else { continue };
            let start = row[4] as u32;
            let len = row[5] as u32;
            let Some(&ns) = map.get(&start) else { continue };
            let Some(&ne) = map.get(&(start.wrapping_add(len))) else { continue };
            if ne > ns {
                row[4] = ns as u64;
                row[5] = (ne - ns) as u64;
            }
        }
    }

    // remap StateMachineHoistedLocalScopes CDI blobs (0x37, parent tag 0 MethodDef)
    const HOISTED_KIND: [u8; 16] = [
        0x1E, 0xA6, 0xA9, 0x6D, 0xC7, 0xF8, 0x74, 0x48, 0xBE, 0x62, 0x68, 0xBC, 0x56, 0x30,
        0xDF, 0x71,
    ];
    if let (Some(t37), Some(gi)) = (tbls.get_mut(&0x37u8), guid_idx) {
        let guids = &streams[gi].content;
        for row in t37.rows.iter_mut() {
            let coded = row[0];
            if coded & 0x1F != 0 {
                continue; // parent is not MethodDef
            }
            let m = (coded >> 5) as u32;
            let Some(map) = remap.get(&m) else { continue };
            let kidx = (row[1] as usize).checked_sub(1)?.checked_mul(16)?;
            let kind = guids.get(kidx..kidx + 16)?;
            if kind != HOISTED_KIND {
                continue;
            }
            let bi = row[2] as usize;
            let blob = blob_range(&blob_heap, bi)?;
            if blob.len() % 8 != 0 {
                continue;
            }
            let mut out = Vec::with_capacity(blob.len());
            let mut ok = true;
            for c in 0..blob.len() / 8 {
                let s = ru32(blob, c * 8)?;
                let l = ru32(blob, c * 8 + 4)?;
                let (Some(&ns), Some(&ne)) = (map.get(&s), map.get(&s.wrapping_add(l))) else {
                    ok = false;
                    break;
                };
                if ne <= ns {
                    ok = false;
                    break;
                }
                out.extend_from_slice(&ns.to_le_bytes());
                out.extend_from_slice(&(ne - ns).to_le_bytes());
            }
            if ok && !out.is_empty() {
                row[2] = new_blob_at(&mut blob_heap, &out) as u64;
            }
        }
    }

    // ---- re-encode #~ with recomputed heap widths ----
    let str_big2 = str_big;
    let guid_big2 = guid_big;
    let blob_big2 = blob_heap.len() >= 0x10000;
    let cw2 = |c: &Col| -> usize {
        match c {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Blob => if blob_big2 { 4 } else { 2 },
            Col::Str => if str_big2 { 4 } else { 2 },
            Col::Guid => if guid_big2 { 4 } else { 2 },
            Col::Rid(t) => {
                let n = if *t >= 0x30 { rows[*t as usize] } else { ts_rows[*t as usize] };
                if n >= 0x10000 { 4 } else { 2 }
            }
            Col::Cdi => {
                if cdi_max_rows(&ts_rows, &rows) >= (1 << 11) { 4 } else { 2 }
            }
        }
    };
    // safety: a 2-byte column whose values now exceed 16 bits must widen the
    // table set; our only growth path is Blob (handled) — assert the rest.
    let mut new_td: Vec<u8> = Vec::with_capacity(td.len() + 4096);
    new_td.extend_from_slice(&[0; 4]);
    new_td.push(td[4]);
    new_td.push(td[5]);
    new_td.push((if str_big2 { 0x01 } else { 0 }) | (if guid_big2 { 0x02 } else { 0 }) | (if blob_big2 { 0x04 } else { 0 }));
    new_td.push(0);
    new_td.extend_from_slice(&valid.to_le_bytes());
    new_td.extend_from_slice(&sorted.to_le_bytes());
    for t in 0..64 {
        if valid >> t & 1 == 1 {
            new_td.extend_from_slice(&rows[t].to_le_bytes());
        }
    }
    for t in 0..64 {
        if valid >> t & 1 == 0 {
            continue;
        }
        let tbl = &tbls[&(t as u8)];
        for row in &tbl.rows {
            for (ci, c) in tbl.cols.iter().enumerate() {
                let v = row[ci];
                match cw2(c) {
                    2 => {
                        if v > 0xFFFF {
                            return None; // unexpected growth: refuse rather than corrupt
                        }
                        new_td.extend_from_slice(&(v as u16).to_le_bytes());
                    }
                    _ => new_td.extend_from_slice(&(v as u32).to_le_bytes()),
                }
            }
        }
    }

    streams[tilde_idx].content = new_td;
    streams[blob_idx].content = blob_heap;

    // ---- rebuild the root: same stream order, fresh offsets ----
    let (flags, version, streams) = (_flags, version, streams);
    let names_pad: Vec<usize> = streams
        .iter()
        .map(|s| (s.name.len() + 1 + 3) & !3)
        .collect();
    let hdr_total: usize = 8 * streams.len() + names_pad.iter().sum::<usize>();

    let mut out: Vec<u8> = Vec::with_capacity(pdb.len() + 8192);
    out.extend_from_slice(b"BSJB");
    out.extend_from_slice(&ru16(pdb, 4)?.to_le_bytes());
    out.extend_from_slice(&ru16(pdb, 6)?.to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(version.len() as u32).to_le_bytes());
    out.extend_from_slice(&version);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(streams.len() as u16).to_le_bytes());

    // Root layout: the stream header entries are CONTIGUOUS right after the
    // count; only the stream contents start at the aligned base.
    let content_base = (out.len() + hdr_total + 3) & !3;
    let mut off = content_base as u32;
    for (i, s) in streams.iter().enumerate() {
        out.extend_from_slice(&off.to_le_bytes());
        out.extend_from_slice(&(s.content.len() as u32).to_le_bytes());
        let mut nb = s.name.clone();
        nb.push('\x00');
        while nb.len() < names_pad[i] {
            nb.push('\x00');
        }
        out.extend_from_slice(nb.as_bytes());
        off = off.wrapping_add(((s.content.len() as u32) + 3) & !3);
    }
    while out.len() < content_base {
        out.push(0);
    }
    // stream content
    for s in &streams {
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out.extend_from_slice(&s.content);
    }
    Some(out)
}

/// Extract a heap blob: the #Blob heap stores each blob's size as a compressed
/// unsigned integer, followed by the blob bytes.
fn blob_range<'a>(heap: &'a [u8], idx: usize) -> Option<&'a [u8]> {
    let mut p = idx;
    let len = read_cuint(heap, &mut p)? as usize;
    heap.get(p..p + len)
}

/// Decode the sequence points blob at `idx`, remap every IL offset through
/// `map` (dropping points whose offset vanished and de-duplicating collisions
/// so offsets stay strictly increasing), and re-encode.
///
/// Splicing strategy: everything except the delta-encoded IL offsets (the
/// local-signature header, per-record line/column payloads, document
/// switches) is copied BYTE-FOR-BYTE; only the offset chain is rebuilt. That
/// sidesteps every signed/unsigned compressed-int subtlety in the line/column
/// fields - a corrupt re-encode there cannot happen because we never
/// re-encode them.
///
/// `row_doc_nonzero` is the MethodDebugInformation.Document value: when it is
/// 0 the blob carries an InitialDocument in the header and a 0 delta always
/// means a document-record; otherwise a 0 delta on the FIRST record is a real
/// sequence point at offset 0.
fn remap_sequence_points(heap: &[u8], idx: usize, map: &HashMap<u32, u32>, row_doc_nonzero: bool) -> Option<Vec<u8>> {
    let dbg = std::env::var_os("EXEOBF_PDBDBG").is_some();
    let b = blob_range(heap, idx)?;
    let mut p = 0usize;
    let mut out: Vec<u8> = Vec::with_capacity(b.len() + 16);

    // header: LocalSignature (and InitialDocument when the row has no doc)
    let ls = read_cuint(b, &mut p)?;
    write_cuint(&mut out, ls);
    if !row_doc_nonzero {
        let idoc = read_cuint(b, &mut p)?;
        write_cuint(&mut out, idoc);
    }

    struct Rec {
        off: u32,
        is_doc: bool,
        payload: Vec<u8>, // record bytes AFTER the delta field
    }

    let mut recs: Vec<Rec> = Vec::new();
    let mut cur_off = 0u32;
    let mut first = true;
    while p < b.len() {
        let d = read_cuint(b, &mut p)?;
        let is_doc = d == 0 && (!first || !row_doc_nonzero);
        if is_doc {
            let doc = read_cuint(b, &mut p)?;
            let mut pay = Vec::new();
            write_cuint(&mut pay, doc);
            recs.push(Rec { off: cur_off, is_doc: true, payload: pay });
        } else {
            cur_off = cur_off.checked_add(d)?;
            // Record kind: hidden = ΔLines 0 AND ΔColumns 0; a same-line span
            // (ΔLines 0, ΔColumns != 0) is a normal point with line/cols.
            let start = p;
            let dl = read_cuint(b, &mut p)?;
            let dc = read_cuint(b, &mut p)?;
            if !(dl == 0 && dc == 0) {
                let _ = read_cuint(b, &mut p)?; // δStartLine
                let _ = read_cuint(b, &mut p)?; // δStartColumn
            }
            recs.push(Rec { off: cur_off, is_doc: false, payload: b.get(start..p)?.to_vec() });
        }
        first = false;
    }

    let nrecs = recs.len();
    // remap offsets; keep document switches in place; enforce strict increase
    let mut mapped: Vec<Rec> = Vec::with_capacity(recs.len());
    let mut last: i64 = -1;
    for r in recs {
        if r.is_doc {
            mapped.push(r);
            continue;
        }
        let Some(&no) = map.get(&r.off) else { continue };
        if no as i64 <= last {
            continue;
        }
        last = no as i64;
        mapped.push(Rec { off: no, is_doc: false, payload: r.payload });
    }
    if dbg {
        eprintln!("[pdbdbg] decoded {} recs, {} mapped", nrecs, mapped.len());
    }
    if mapped.is_empty() {
        return None;
    }

    // rebuild the offset chain; payloads verbatim
    let mut first = true;
    let mut prev = 0u32;
    for r in mapped {
        if r.is_doc {
            write_cuint(&mut out, 0);
            out.extend_from_slice(&r.payload);
            continue;
        }
        let delta = if first { r.off } else { r.off - prev };
        if !first && delta == 0 {
            continue;
        }
        write_cuint(&mut out, delta);
        prev = r.off;
        first = false;
        out.extend_from_slice(&r.payload);
    }
    Some(out)
}
