//! Export obfuscation for native PE images (--obfuscate-exports): exported
//! symbol names are replaced with random in-place-fitting identifiers, and
//! every in-batch importer's hint/name strings are updated to match - the
//! closed set keeps binding exactly as before, while the DLL's public
//! surface no longer reveals API names to static analysis.
//!
//! In-place constraint: the new name must fit the old name's bytes (the
//! string tables are not rebuilt). Names shorter than 4 bytes are kept.
//! Exports by ordinal, and consumers binding by ordinal, are unaffected.
//! Runtime GetProcAddress("<old name>") breaks by design - the batch scope
//! is the consistency boundary (same contract as .NET cross-assembly
//! renaming and api-hash).

use anyhow::{Context, Result};
use rand::Rng;
use crate::advanced_obfuscator::PEFile;

#[derive(Clone, Debug)]
pub struct ExportRename {
    pub dll: String,   // simple name, lower-case
    pub old: String,
    pub new: String,
}

fn rva2off(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + span {
            return Some(s.raw_address as usize + (rva - s.virtual_address) as usize);
        }
    }
    None
}

fn cstr_at(pe: &PEFile, off: usize) -> Option<String> {
    let end = pe.data[off..].iter().position(|&b| b == 0)? + off;
    Some(String::from_utf8_lossy(&pe.data[off..end]).into_owned())
}

/// Parse the export directory and build a rename plan for this image's
/// exported names. Skips forwarders (names containing '.') and very short
/// names. Deterministic per-call rng - the caller collects plans per DLL.
pub fn plan_for(pe: &PEFile) -> Result<Vec<ExportRename>> {
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    let exp_rva = u32::from_le_bytes(pe.data[dd..dd + 4].try_into().unwrap());
    if exp_rva == 0 { return Ok(Vec::new()) }
    let eo = rva2off(pe, exp_rva).ok_or_else(|| anyhow::anyhow!("export dir unmapped"))?;
    if eo + 40 > pe.data.len() { anyhow::bail!("export dir truncated") }
    let dll_rva = u32::from_le_bytes(pe.data[eo + 12..eo + 16].try_into().unwrap());
    let n_names = u32::from_le_bytes(pe.data[eo + 24..eo + 28].try_into().unwrap()) as usize;
    let names_rva = u32::from_le_bytes(pe.data[eo + 32..eo + 36].try_into().unwrap());
    let ord_rva = u32::from_le_bytes(pe.data[eo + 36..eo + 40].try_into().unwrap());
    let dll_off = rva2off(pe, dll_rva).ok_or_else(|| anyhow::anyhow!("dll name unmapped"))?;
    let dll = cstr_at(pe, dll_off).unwrap_or_default().to_ascii_lowercase();
    if dll.is_empty() { return Ok(Vec::new()) }
    let names_off = rva2off(pe, names_rva).ok_or_else(|| anyhow::anyhow!("name table unmapped"))?;
    let ord_off = rva2off(pe, ord_rva).ok_or_else(|| anyhow::anyhow!("ordinal table unmapped"))?;
    let mut rng = crate::obf_rng::rng();
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut out = Vec::new();
    for i in 0..n_names {
        if names_off + i * 4 + 4 > pe.data.len() { break }
        let nrva = u32::from_le_bytes(pe.data[names_off + i * 4..names_off + i * 4 + 4].try_into().unwrap());
        let Some(noff) = rva2off(pe, nrva) else { continue };
        let Some(name) = cstr_at(pe, noff) else { continue };
        if name.len() < 4 || name.contains('.') { continue } // forwarder or too short
        let mut new_name;
        loop {
            // "_x" + 5-9 hex chars, guaranteed <= old length for len >= 4
            let hex = format!("{:08x}", rng.gen::<u32>());
            let n = rng.gen_range(2..=8usize).min(hex.len()).min(name.len().saturating_sub(2));
            new_name = format!("_x{}", &hex[..n.max(1)]);
            if !used.contains(&new_name) { break }
        }
        used.insert(new_name.clone());
        out.push(ExportRename { dll: dll.clone(), old: name, new: new_name });
    }
    Ok(out)
}

/// Rename this DLL's exported names in place (EAT strings).
pub fn apply_dll(pe: &mut PEFile, plan: &[ExportRename]) -> Result<usize> {
    if plan.is_empty() { return Ok(0) }
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    let exp_rva = u32::from_le_bytes(pe.data[dd..dd + 4].try_into().unwrap());
    if exp_rva == 0 { return Ok(0) }
    let eo = match rva2off(pe, exp_rva) { Some(o) => o, None => return Ok(0) };
    let n_names = u32::from_le_bytes(pe.data[eo + 24..eo + 28].try_into().unwrap()) as usize;
    let names_rva = u32::from_le_bytes(pe.data[eo + 32..eo + 36].try_into().unwrap());
    let names_off = match rva2off(pe, names_rva) { Some(o) => o, None => return Ok(0) };
    let mut n = 0usize;
    for i in 0..n_names {
        if names_off + i * 4 + 4 > pe.data.len() { break }
        let nrva = u32::from_le_bytes(pe.data[names_off + i * 4..names_off + i * 4 + 4].try_into().unwrap());
        let Some(noff) = rva2off(pe, nrva) else { continue };
        let Some(old) = cstr_at(pe, noff) else { continue };
        if let Some(r) = plan.iter().find(|r| r.old == old) {
            let bytes = r.new.as_bytes();
            pe.data[noff..noff + bytes.len()].copy_from_slice(bytes);
            for b in &mut pe.data[noff + bytes.len()..noff + old.len()] { *b = 0; }
            n += 1;
        }
    }
    Ok(n)
}

/// Update an importer's hint/name strings for renamed exports (in place).
pub fn apply_consumer(pe: &mut PEFile, plan: &[ExportRename]) -> Result<usize> {
    if plan.is_empty() { return Ok(0) }
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    let imp_rva = u32::from_le_bytes(pe.data[dd + 8..dd + 12].try_into().unwrap());
    if imp_rva == 0 { return Ok(0) }
    let tsz = if magic == 0x20B { 8usize } else { 4 };
    let Some(mut d0) = rva2off(pe, imp_rva) else { return Ok(0) };
    let mut n = 0usize;
    loop {
        if d0 + 20 > pe.data.len() { break }
        let oft = u32::from_le_bytes(pe.data[d0..d0 + 4].try_into().unwrap());
        let name_rva = u32::from_le_bytes(pe.data[d0 + 12..d0 + 16].try_into().unwrap());
        let ft = u32::from_le_bytes(pe.data[d0 + 16..d0 + 20].try_into().unwrap());
        if oft == 0 && name_rva == 0 && ft == 0 { break }
        if name_rva != 0 {
            if let Some(noff) = rva2off(pe, name_rva) {
                if let Some(dll) = cstr_at(pe, noff) {
                    let dll = dll.to_ascii_lowercase();
                    let lookup = if oft != 0 { oft } else { ft };
                    if plan.iter().any(|r| r.dll == dll) {
                        if let Some(mut li) = rva2off(pe, lookup) {
                            loop {
                                if li + tsz > pe.data.len() { break }
                                let v = if tsz == 8 {
                                    u64::from_le_bytes(pe.data[li..li + 8].try_into().unwrap())
                                } else {
                                    u32::from_le_bytes(pe.data[li..li + 4].try_into().unwrap()) as u64
                                };
                                if v == 0 { break }
                                let ordinal = if tsz == 8 { v & 0x8000_0000_0000_0000 != 0 } else { v & 0x8000_0000 != 0 };
                                if !ordinal {
                                    let hn = (v & 0xFFFF_FFFF) as u32;
                                    if let Some(ho) = rva2off(pe, hn) {
                                        if let Some(fname) = cstr_at(pe, ho + 2) {
                                            if let Some(r) = plan.iter().find(|r| r.dll == dll && r.old == fname) {
                                                let bytes = r.new.as_bytes();
                                                pe.data[ho + 2..ho + 2 + bytes.len()].copy_from_slice(bytes);
                                                for b in &mut pe.data[ho + 2 + bytes.len()..ho + 2 + fname.len()] { *b = 0; }
                                                n += 1;
                                            }
                                        }
                                    }
                                }
                                li += tsz;
                            }
                        }
                    }
                }
            }
        }
        d0 += 20;
    }
    Ok(n)
}
