//! Metadata injection for Execution Weaving: append one TypeDef (with the
//! weave interpreter method) plus any extra TypeRefs, all rows landing at the
//! END of their tables so no existing token shifts. The rebuilt metadata root
//! and the interpreter body go into the .obf carrier.
//!
//! Two-pass layout: the root's byte length is independent of the RVA values
//! stored in the new MethodDef rows (fixed row sizes), so pass 1 builds the
//! root with placeholder RVAs to learn its length, pass 2 assigns real RVAs
//! (car_rva + root_len) and rebuilds.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::dotnet::{cli_header_file_offset, heap_string, locate_streams_pub, obf_carrier,
                    rd32, rva_to_file_offset, table_schema, write_compressed, Col, Tables,
                    Coded, TABLE_COUNT};

/// Append ONE blob entry plus ONE StandAloneSig row pointing at it; returns
/// the new StandAloneSig token (0x11000000 | rid). Minimal rebuild: the #Blob
/// heap grows by the entry, #~ gains one row in table 0x11, the metadata root
/// is rewritten at the current carrier append point. Used by the weave pass
/// to extend woven methods' localsigs (channel + scratch locals).
pub fn append_sas_row(pe: &mut PEFile, blob_entry_content: &[u8]) -> Result<u32> {
    let (car_idx, car_rva, car_off) = obf_carrier(pe, 0)
        .ok_or_else(|| anyhow::anyhow!("no .obf carrier room"))?;
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let cli_off = cli_header_file_offset(pe).ok_or_else(|| anyhow::anyhow!("no CLI header"))?;
    let opt = pe.pe_header_offset + 24;
    let file_align = rd32(&pe.data, opt + 36).max(0x200) as u64;
    let sec_align = rd32(&pe.data, opt + 32).max(0x1000) as u64;
    let sas_w = tables.col_size(table_schema(0x11)[0]);
    let Some((blob_base, blob_size)) = streams.blob else { anyhow::bail!("no #Blob heap") };

    let mut entry = Vec::with_capacity(blob_entry_content.len() + 4);
    write_compressed(&mut entry, blob_entry_content.len() as u32);
    entry.extend_from_slice(blob_entry_content);
    let bidx = blob_size; // appended at the very end

    let build_root = |sas_row: &[u8]| -> Result<Vec<u8>> {
        let mut valid_mask = u64::from_le_bytes(pe.data[streams.tables + 8..streams.tables + 16].try_into().unwrap());
        valid_mask |= 1u64 << 0x11;
        let mut proj: Vec<u32> = tables.rows.clone();
        proj[0x11] += 1;
        let mut tbl: Vec<u8> = Vec::with_capacity(4096);
        tbl.extend_from_slice(&pe.data[streams.tables..streams.tables + 8]);
        tbl.extend_from_slice(&valid_mask.to_le_bytes());
        tbl.extend_from_slice(&pe.data[streams.tables + 16..streams.tables + 24]);
        for tid in 0..TABLE_COUNT {
            if valid_mask >> tid & 1 != 0 { tbl.extend_from_slice(&proj[tid].to_le_bytes()) }
        }
        for tid in 0..TABLE_COUNT {
            if valid_mask >> tid & 1 == 0 { continue }
            for r in 0..tables.rows[tid] as usize {
                let e = tables.base[tid] + r * tables.row_size[tid];
                tbl.extend_from_slice(&pe.data[e..e + tables.row_size[tid]]);
            }
            if tid == 0x11 { tbl.extend_from_slice(sas_row); }
        }
        while tbl.len() % 4 != 0 { tbl.push(0) }

        let mut blob_heap = pe.data[blob_base..blob_base + blob_size].to_vec();
        blob_heap.extend_from_slice(&entry);
        while blob_heap.len() % 4 != 0 { blob_heap.push(0) }

        let md_rva = rd32(&pe.data, cli_off + 8);
        let md_off = rva_to_file_offset(pe, md_rva).ok_or_else(|| anyhow::anyhow!("md rva"))?;
        let version_len = rd32(&pe.data, md_off + 12) as usize;
        let sh_base = md_off + 16 + ((version_len + 3) & !3);
        let stream_count = u16::from_le_bytes(pe.data[sh_base + 2..sh_base + 4].try_into().unwrap()) as usize;
        let mut entries: Vec<(String, usize, usize, usize)> = Vec::new();
        {
            let mut sp = sh_base + 4;
            for _ in 0..stream_count {
                let rel = rd32(&pe.data, sp) as usize;
                let size = rd32(&pe.data, sp + 4) as usize;
                let mut name_end = sp + 8;
                while pe.data[name_end] != 0 { name_end += 1 }
                let name = String::from_utf8_lossy(&pe.data[sp + 8..name_end]).into_owned();
                let name_padded = (name_end + 1 - (sp + 8) + 3) & !3;
                entries.push((name, rel, size, name_padded));
                sp += 8 + name_padded;
            }
        }
        let first_rel = entries.first().map(|e| e.1).unwrap_or(0);
        let hdr_len = (sh_base + 4 - md_off) + entries.iter().map(|e| 8 + e.3).sum::<usize>();
        let content_of = |name: &str| -> Vec<u8> {
            match name {
                "#~" => tbl.clone(),
                "#Blob" => blob_heap.clone(),
                _ => entries.iter().find(|e| e.0 == name)
                    .and_then(|e| pe.data.get(md_off + e.1..md_off + e.1 + e.2).map(|s| s.to_vec()))
                    .unwrap_or_default(),
            }
        };
        let mut root: Vec<u8> = Vec::with_capacity(4096);
        root.extend_from_slice(&pe.data[md_off..md_off + 16]);
        let vp = (version_len + 3) & !3;
        root.extend_from_slice(&pe.data[md_off + 16..md_off + 16 + vp]);
        root.extend_from_slice(&pe.data[sh_base..sh_base + 2]);
        root.extend_from_slice(&(stream_count as u16).to_le_bytes());
        let mut cursor = first_rel.max(hdr_len);
        let mut positions: Vec<usize> = Vec::new();
        for e in &entries {
            let content = content_of(&e.0);
            positions.push(cursor);
            root.extend_from_slice(&(cursor as u32).to_le_bytes());
            root.extend_from_slice(&(content.len() as u32).to_le_bytes());
            let mut nb = e.0.as_bytes().to_vec();
            nb.push(0);
            while nb.len() < e.3 { nb.push(0) }
            root.extend_from_slice(&nb);
            cursor += (content.len() + 3) & !3;
        }
        for (i, e) in entries.iter().enumerate() {
            let content = content_of(&e.0);
            while root.len() < positions[i] { root.push(0) }
            root.extend_from_slice(&content);
        }
        while root.len() % 4 != 0 { root.push(0) }
        Ok(root)
    };

    let mut sas_row = Vec::with_capacity(sas_w);
    sas_row.extend_from_slice(&(bidx as u32).to_le_bytes()[..sas_w]);
    let root1 = build_root(&sas_row)?;
    let root = build_root(&sas_row)?;
    if root.len() != root1.len() { anyhow::bail!("append_sas: root length unstable") }

    let mut image: Vec<u8> = root.clone();
    while (car_rva as usize + image.len()) % 4 != 0 { image.push(0) }
    if pe.data.len() < car_off + image.len() { pe.data.resize(car_off + image.len(), 0) }
    pe.data[car_off..car_off + image.len()].copy_from_slice(&image);
    {
        let s = &mut pe.sections[car_idx];
        let vend = car_rva as u64 + image.len() as u64;
        s.virtual_size = (vend - s.virtual_address as u64) as u32;
        s.raw_size = ((s.virtual_size as u64 + file_align - 1) / file_align * file_align) as u32;
        if pe.data.len() < s.raw_address as usize + s.raw_size as usize {
            pe.data.resize(s.raw_address as usize + s.raw_size as usize, 0);
        }
        // write the grown sizes back into the ON-DISK section header -
        // pe.write() clones pe.data verbatim, so a struct-only update leaves
        // the loader/validator mapping a truncated section (the weave's
        // relocated metadata root then lands "outside the image" and the
        // whole dll is dropped from folder outputs)
        let h = s.header_offset;
        pe.data[h + 8..h + 12].copy_from_slice(&s.virtual_size.to_le_bytes());
        pe.data[h + 16..h + 20].copy_from_slice(&s.raw_size.to_le_bytes());
    }
    let img_end = pe.sections.iter()
        .map(|s| s.virtual_address as u64
            + ((s.virtual_size.max(s.raw_size) as u64 + sec_align - 1) / sec_align * sec_align))
        .max().unwrap_or(0);
    pe.data[opt + 56..opt + 60].copy_from_slice(&(img_end as u32).to_le_bytes());
    pe.data[cli_off + 8..cli_off + 12].copy_from_slice(&car_rva.to_le_bytes());
    pe.data[cli_off + 12..cli_off + 16].copy_from_slice(&(root.len() as u32).to_le_bytes());
    Ok(0x1100_0000 | (tables.rows[0x11] + 1))
}

pub struct WeaveMethod {
    pub name: String,
    pub sig: Vec<u8>,      // method signature blob (without length prefix)
    pub localsig: Vec<u8>, // local-var sig blob (without prefix), empty = none
    pub code: Vec<u8>,     // IL code (no header)
}

pub struct InjectedWeave {
    pub tokens: Vec<u32>,          // MethodDef tokens, same order as input
    pub extra_typerefs: Vec<u32>,  // coded TypeDefOrRef values for extra_typerefs input
    pub memberrefs: Vec<u32>,      // MemberRef tokens (0x0A0000xx), same order as extra_memberrefs
}

fn str_add_to(adds: &mut Vec<Vec<u8>>, base: usize, s: &str) -> usize {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    let mut off = 0usize;
    for a in adds.iter() {
        if *a == v { return base + off }
        off += a.len();
    }
    adds.push(v);
    base + off
}

fn blob_add_to(adds: &mut Vec<Vec<u8>>, base: usize, b: &[u8]) -> usize {
    let mut entry = Vec::with_capacity(b.len() + 4);
    write_compressed(&mut entry, b.len() as u32);
    entry.extend_from_slice(b);
    let mut off = 0usize;
    for a in adds.iter() {
        if *a == entry { return base + off }
        off += a.len();
    }
    adds.push(entry);
    base + off
}

pub struct WeaveMemberRef {
    pub ns: &'static str,
    pub type_name: &'static str,
    pub member_name: &'static str,
    pub sig: Vec<u8>, // member sig blob (without length prefix)
}

pub fn inject_weave_type<F>(
    pe: &mut PEFile,
    type_name: &str,
    extra_typerefs: &[(&str, &str)], // (namespace, name)
    extra_memberrefs: &[WeaveMemberRef],
    build_methods: F,
) -> Result<InjectedWeave>
where
    F: FnOnce(&[u32]) -> Vec<WeaveMethod>, // receives extra TypeRef coded tokens
{
    let (car_idx, car_rva, car_off) = obf_carrier(pe, 0)
        .ok_or_else(|| anyhow::anyhow!("no .obf carrier room"))?;
    let streams = locate_streams_pub(pe)?;
    let tables = Tables::compute(&pe.data, streams.tables)?;
    let cli_off = cli_header_file_offset(pe).ok_or_else(|| anyhow::anyhow!("no CLI header"))?;
    if rd32(&pe.data, cli_off + 64) != 0 { anyhow::bail!("ReadyToRun image") }
    let opt = pe.pe_header_offset + 24;
    let file_align = rd32(&pe.data, opt + 36).max(0x200) as u64;
    let sec_align = rd32(&pe.data, opt + 32).max(0x1000) as u64;
    let str_w = if tables.layout.strings_is_u32 { 4 } else { 2 };
    let blob_w = if tables.layout.blob_is_u32 { 4 } else { 2 };
    let pl_w = tables.col_size(table_schema(0x06)[5]);
    let td_ml_w = tables.col_size(Col::Simple(0x06));
    let td_fl_w = tables.col_size(Col::Simple(0x04));
    let td_ext_w = tables.col_size(Col::Cd(Coded::TypeDefOrRef));
    let tr_w = tables.col_size(Col::Cd(Coded::ResolutionScope));
    let (blob_base, blob_size) = streams.blob.ok_or_else(|| anyhow::anyhow!("no #Blob heap"))?;
    let hs = |idx: usize| -> String { heap_string(&pe.data, streams.strings.0 + idx) };

    let mut str_adds: Vec<Vec<u8>> = Vec::new();
    let mut blob_adds: Vec<Vec<u8>> = Vec::new();

    // framework AssemblyRef
    let mut core_asm = 0u32;
    for r in 1..=tables.rows[0x23] {
        let n = hs(tables.int_at(&pe.data, 0x23, r - 1, 6).unwrap_or(0) as usize);
        if n.contains("mscorlib") || n.contains("System.Runtime") || n.contains("netstandard") || n.contains("CoreLib") {
            core_asm = r;
            break;
        }
    }
    if core_asm == 0 { anyhow::bail!("no framework AssemblyRef") }

    // TypeRefs: System.Object + extras (reuse existing rows when present)
    let mut tr_rows: Vec<Vec<u8>> = Vec::new();
    let mut next_tr = tables.rows[0x01] + 1;
    let find_tr = |pe: &PEFile, nm: &str, ns: &str| -> u32 {
        for tr in 1..=tables.rows[0x01] as u32 {
            let n = hs(tables.int_at(&pe.data, 0x01, tr - 1, 1).unwrap_or(0) as usize);
            let s = hs(tables.int_at(&pe.data, 0x01, tr - 1, 2).unwrap_or(0) as usize);
            if n == nm && s == ns { return tr }
        }
        0
    };
    let mut add_tr = |str_adds: &mut Vec<Vec<u8>>, tr_rows: &mut Vec<Vec<u8>>, next_tr: &mut u32,
                      nm: &str, ns: &str| -> u32 {
        let found = find_tr(pe, nm, ns);
        if found != 0 { return found }
        let ni = str_add_to(str_adds, streams.strings.1, nm);
        let nsi = str_add_to(str_adds, streams.strings.1, ns);
        let mut row = Vec::with_capacity(tables.row_size[0x01]);
        row.extend_from_slice(&((core_asm << 2) | 2).to_le_bytes()[..tr_w]);
        row.extend_from_slice(&(ni as u32).to_le_bytes()[..str_w]);
        row.extend_from_slice(&(nsi as u32).to_le_bytes()[..str_w]);
        tr_rows.push(row);
        let r = *next_tr;
        *next_tr += 1;
        r
    };
    let object_tr = add_tr(&mut str_adds, &mut tr_rows, &mut next_tr, "Object", "System");
    let object_coded = (object_tr << 2) | 1;
    let mut extra_coded: Vec<u32> = Vec::new();
    for (ns, nm) in extra_typerefs {
        let tr = add_tr(&mut str_adds, &mut tr_rows, &mut next_tr, nm, ns);
        extra_coded.push((tr << 2) | 1);
    }
    // MemberRefs on TypeRefs (e.g. System.String::.ctor(char[]))
    let mrp_w = tables.col_size(Col::Cd(Coded::MemberRefParent));
    let mut mr_rows: Vec<Vec<u8>> = Vec::new();
    for mref in extra_memberrefs {
        let tr = add_tr(&mut str_adds, &mut tr_rows, &mut next_tr, mref.type_name, mref.ns);
        let ni = str_add_to(&mut str_adds, streams.strings.1, mref.member_name);
        let si = blob_add_to(&mut blob_adds, blob_size, &mref.sig);
        let mut row = Vec::with_capacity(tables.row_size[0x0A]);
        row.extend_from_slice(&(((tr << 3) | 1) as u32).to_le_bytes()[..mrp_w]); // MemberRefParent: 3-BIT tag (TypeRef=1)
        row.extend_from_slice(&(ni as u32).to_le_bytes()[..str_w]);
        row.extend_from_slice(&(si as u32).to_le_bytes()[..blob_w]);
        mr_rows.push(row);
    }

    // method rows (RVA placeholders patched in pass 2)
    let methods = build_methods(&extra_coded);
    let td_name_idx = str_add_to(&mut str_adds, streams.strings.1, type_name);
    let mut md_rows: Vec<Vec<u8>> = Vec::new();
    let mut bodies: Vec<Vec<u8>> = Vec::new();
    // LocalVarSigTok indexes the StandAloneSig TABLE (0x11), whose single
    // column is the #Blob index - localsigs need new SAS rows, not raw blob
    // tokens
    let sas_w = tables.col_size(table_schema(0x11)[0]);
    let mut sas_rows: Vec<Vec<u8>> = Vec::new();
    for m in &methods {
        let (name, sig, lsig, code) = (&m.name, &m.sig, &m.localsig, &m.code);
        let lsig_tok = if lsig.is_empty() { 0u32 } else {
            let bidx = blob_add_to(&mut blob_adds, blob_size, lsig);
            let mut row = Vec::with_capacity(sas_w);
            row.extend_from_slice(&(bidx as u32).to_le_bytes()[..sas_w]);
            sas_rows.push(row);
            0x1100_0000 | (tables.rows[0x11] + sas_rows.len() as u32)
        };
        let mut body: Vec<u8> = Vec::with_capacity(code.len() + 16);
        body.extend_from_slice(&0x3013u16.to_le_bytes()); // fat | initlocals
        body.extend_from_slice(&32u16.to_le_bytes());     // maxstack
        body.extend_from_slice(&(code.len() as u32).to_le_bytes());
        body.extend_from_slice(&lsig_tok.to_le_bytes());
        body.extend_from_slice(code);
        while body.len() % 4 != 0 { body.push(0) }
        let name_idx = str_add_to(&mut str_adds, streams.strings.1, name);
        let sig_idx = blob_add_to(&mut blob_adds, blob_size, sig);
        let mut row = Vec::with_capacity(tables.row_size[0x06]);
        row.extend_from_slice(&0u32.to_le_bytes()); // RVA (pass 2)
        row.extend_from_slice(&0u16.to_le_bytes());
        row.extend_from_slice(&0x0096u16.to_le_bytes()); // public static hidebysig
        row.extend_from_slice(&(name_idx as u32).to_le_bytes()[..str_w]);
        row.extend_from_slice(&(sig_idx as u32).to_le_bytes()[..blob_w]);
        row.extend_from_slice(&(tables.rows[0x08] + 1).to_le_bytes()[..pl_w]);
        md_rows.push(row);
        bodies.push(body);
    }

    // width guards
    let mut proj: Vec<u32> = tables.rows.clone();
    proj[0x01] += tr_rows.len() as u32;
    proj[0x02] += 1;
    proj[0x06] += md_rows.len() as u32;
    proj[0x11] += sas_rows.len() as u32;
    proj[0x0A] += mr_rows.len() as u32;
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
            other => tables.col_size(other),
        }).sum();
        if new_size != tables.row_size[tid] {
            anyhow::bail!("weave inject would change table 0x{tid:02X} row size")
        }
    }

    // metadata root builder (parameterized by the md_rows so pass 2 can patch RVAs)
    let build_root = |md_rows: &[Vec<u8>]| -> Result<Vec<u8>> {
        let mut valid_mask = u64::from_le_bytes(pe.data[streams.tables + 8..streams.tables + 16].try_into().unwrap());
        valid_mask |= 1u64 << 0x01 | 1u64 << 0x02 | 1u64 << 0x06;
        if !sas_rows.is_empty() { valid_mask |= 1u64 << 0x11; }
        if !mr_rows.is_empty() { valid_mask |= 1u64 << 0x0A; }
        let mut tbl: Vec<u8> = Vec::with_capacity(4096);
        tbl.extend_from_slice(&pe.data[streams.tables..streams.tables + 8]);
        tbl.extend_from_slice(&valid_mask.to_le_bytes());
        tbl.extend_from_slice(&pe.data[streams.tables + 16..streams.tables + 24]);
        for tid in 0..TABLE_COUNT {
            if valid_mask >> tid & 1 != 0 { tbl.extend_from_slice(&proj[tid].to_le_bytes()) }
        }
        for tid in 0..TABLE_COUNT {
            if valid_mask >> tid & 1 == 0 { continue }
            for r in 0..tables.rows[tid] as usize {
                let e = tables.base[tid] + r * tables.row_size[tid];
                tbl.extend_from_slice(&pe.data[e..e + tables.row_size[tid]]);
            }
            if tid == 0x01 { for row in &tr_rows { tbl.extend_from_slice(row) } }
            if tid == 0x0A { for row in &mr_rows { tbl.extend_from_slice(row) } }
            if tid == 0x06 { for row in md_rows { tbl.extend_from_slice(row) } }
            if tid == 0x11 { for row in &sas_rows { tbl.extend_from_slice(row) } }
            if tid == 0x02 {
                let mut td = Vec::with_capacity(tables.row_size[0x02]);
                td.extend_from_slice(&0x0000_0001u32.to_le_bytes()); // public auto
                td.extend_from_slice(&(td_name_idx as u32).to_le_bytes()[..str_w]);
                td.extend_from_slice(&0u32.to_le_bytes()[..str_w]);
                td.extend_from_slice(&object_coded.to_le_bytes()[..td_ext_w]);
                td.extend_from_slice(&(tables.rows[0x04] + 1).to_le_bytes()[..td_fl_w]);
                td.extend_from_slice(&(tables.rows[0x06] + 1).to_le_bytes()[..td_ml_w]);
                tbl.extend_from_slice(&td);
            }
        }
        while tbl.len() % 4 != 0 { tbl.push(0) }

        let mut strs_heap = pe.data[streams.strings.0..streams.strings.0 + streams.strings.1].to_vec();
        for a in &str_adds { strs_heap.extend_from_slice(a) }
        while strs_heap.len() % 4 != 0 { strs_heap.push(0) }
        let mut blob_heap = pe.data[blob_base..blob_base + blob_size].to_vec();
        for a in &blob_adds { blob_heap.extend_from_slice(a) }
        while blob_heap.len() % 4 != 0 { blob_heap.push(0) }

        let md_rva = rd32(&pe.data, cli_off + 8);
        let md_off = rva_to_file_offset(pe, md_rva).ok_or_else(|| anyhow::anyhow!("metadata RVA outside image"))?;
        let version_len = rd32(&pe.data, md_off + 12) as usize;
        let sh_base = md_off + 16 + ((version_len + 3) & !3);
        let stream_count = u16::from_le_bytes(pe.data[sh_base + 2..sh_base + 4].try_into().unwrap()) as usize;
        let mut entries: Vec<(String, usize, usize, usize)> = Vec::new(); // (name, rel, size, name_padded)
        {
            let mut sp = sh_base + 4;
            for _ in 0..stream_count {
                let rel = rd32(&pe.data, sp) as usize;
                let size = rd32(&pe.data, sp + 4) as usize;
                let mut name_end = sp + 8;
                while pe.data[name_end] != 0 { name_end += 1 }
                let name = String::from_utf8_lossy(&pe.data[sp + 8..name_end]).into_owned();
                let name_padded = (name_end + 1 - (sp + 8) + 3) & !3;
                entries.push((name, rel, size, name_padded));
                sp += 8 + name_padded;
            }
        }
        let first_rel = entries.first().map(|e| e.1).unwrap_or(0);
        let hdr_len = (sh_base + 4 - md_off) + entries.iter().map(|e| 8 + e.3).sum::<usize>();
        let content_of = |name: &str| -> Vec<u8> {
            match name {
                "#~" => tbl.clone(),
                "#Strings" => strs_heap.clone(),
                "#Blob" => blob_heap.clone(),
                _ => entries.iter().find(|e| e.0 == name)
                    .and_then(|e| pe.data.get(md_off + e.1..md_off + e.1 + e.2).map(|s| s.to_vec()))
                    .unwrap_or_default(),
            }
        };
        // header
        let mut root: Vec<u8> = Vec::with_capacity(md_off + 4096);
        root.extend_from_slice(&pe.data[md_off..md_off + 16]);
        let vp = (version_len + 3) & !3;
        root.extend_from_slice(&pe.data[md_off + 16..md_off + 16 + vp]);
        root.extend_from_slice(&pe.data[sh_base..sh_base + 2]);
        root.extend_from_slice(&(stream_count as u16).to_le_bytes());
        let mut cursor = first_rel.max(hdr_len);
        let mut positions: Vec<usize> = Vec::new();
        for e in &entries {
            let content = content_of(&e.0);
            positions.push(cursor);
            root.extend_from_slice(&(cursor as u32).to_le_bytes());
            root.extend_from_slice(&(content.len() as u32).to_le_bytes());
            // stream name bytes (padded)
            let mut nb = e.0.as_bytes().to_vec();
            nb.push(0);
            while nb.len() < e.3 { nb.push(0) }
            root.extend_from_slice(&nb);
            cursor += (content.len() + 3) & !3;
        }
        // contents in the same order
        for (i, e) in entries.iter().enumerate() {
            let content = content_of(&e.0);
            while root.len() < positions[i] { root.push(0) }
            root.extend_from_slice(&content);
        }
        while root.len() % 4 != 0 { root.push(0) }
        Ok(root)
    };

    // pass 1: root length with placeholder RVAs
    let root1 = build_root(&md_rows)?;
    let body_rva0 = car_rva + root1.len() as u32;
    // pass 2: assign real RVAs and rebuild
    let mut cursor = body_rva0;
    for (i, row) in md_rows.iter_mut().enumerate() {
        row[0..4].copy_from_slice(&cursor.to_le_bytes());
        cursor += bodies[i].len() as u32;
    }
    let root = build_root(&md_rows)?;
    if root.len() != root1.len() { anyhow::bail!("internal: root length unstable") }

    // image = root + bodies
    let mut image: Vec<u8> = root.clone();
    while (car_rva as usize + image.len()) % 4 != 0 { image.push(0) }
    for b in &bodies { image.extend_from_slice(b) }
    while image.len() % 4 != 0 { image.push(0) }

    let raw_start = car_off;
    if pe.data.len() < raw_start + image.len() { pe.data.resize(raw_start + image.len(), 0) }
    pe.data[raw_start..raw_start + image.len()].copy_from_slice(&image);

    // carrier section sizes + SizeOfImage + metadata size
    {
        let s = &mut pe.sections[car_idx];
        let vend = car_rva as u64 + image.len() as u64;
        s.virtual_size = (vend - s.virtual_address as u64) as u32;
        s.raw_size = ((s.virtual_size as u64 + file_align - 1) / file_align * file_align) as u32;
        if pe.data.len() < s.raw_address as usize + s.raw_size as usize {
            pe.data.resize(s.raw_address as usize + s.raw_size as usize, 0);
        }
        s.characteristics |= 0x6000_0020; // code | execute | read
        // on-disk header too: pe.write() clones pe.data verbatim (same
        // struct-only-update trap as append_sas_row - a stale raw_size makes
        // the relocated metadata root unmappable, "metadata RVA outside
        // image", and folder mode then silently drops the dll)
        let h = s.header_offset;
        let vs = s.virtual_size;
        let rs = s.raw_size;
        let ch = s.characteristics;
        pe.data[h + 8..h + 12].copy_from_slice(&vs.to_le_bytes());
        pe.data[h + 16..h + 20].copy_from_slice(&rs.to_le_bytes());
        pe.data[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
    }
    let img_end = pe.sections.iter()
        .map(|s| s.virtual_address as u64
            + ((s.virtual_size.max(s.raw_size) as u64 + sec_align - 1) / sec_align * sec_align))
        .max().unwrap_or(0);
    pe.data[opt + 56..opt + 60].copy_from_slice(&(img_end as u32).to_le_bytes());
    // the metadata directory must point at the REBUILT root in the carrier -
    // leaving the old RVA makes the CLR read the pre-injection metadata (no
    // Wv type, stale MethodDef RVAs)
    pe.data[cli_off + 8..cli_off + 12].copy_from_slice(&car_rva.to_le_bytes());
    pe.data[cli_off + 12..cli_off + 16].copy_from_slice(&(root.len() as u32).to_le_bytes());

    let tokens = (0..methods.len())
        .map(|i| 0x0600_0000 | (tables.rows[0x06] + 1 + i as u32))
        .collect();
    let memberrefs = (0..extra_memberrefs.len())
        .map(|i| 0x0A00_0000 | (tables.rows[0x0A] + 1 + i as u32))
        .collect();
    Ok(InjectedWeave { tokens, extra_typerefs: extra_coded, memberrefs })
}
