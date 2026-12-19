//! AV-heuristic hardening: final-pass fixes that keep the output a *clean* PE.
//!
//! Two things here directly address "corrupted file" reports and false positives:
//!
//! 1. `strip_certificate` — if the input PE carries an Authenticode certificate table,
//!    any byte we change invalidates the signature, yet the certificate table is still
//!    advertised in the data directory. Windows reports "the file is corrupted or has an
//!    invalid signature" and several AV engines weight a broken-signature PE heavily.
//!    We zero the data-directory entry and wipe the certificate bytes so the output is a
//!    clean *unsigned* binary (re-sign with signtool to get a valid signature again).
//!
//! 2. `recompute_checksum` — if the input had a non-zero OptionalHeader.CheckSum, our
//!    modifications make it stale, and "checksum mismatch" is a cheap heuristic flag.
//!    The output gets the correct ImageHlp checksum.

use anyhow::Result;

const IMAGE_DIRECTORY_ENTRY_SECURITY: usize = 4;
const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;

fn pe_offset(data: &[u8]) -> Result<usize> {
    if data.len() < 64 || &data[0..2] != b"MZ" {
        anyhow::bail!("not a PE file (missing MZ)");
    }
    let pe = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
    if pe + 24 > data.len() || &data[pe..pe + 4] != b"PE\0\0" {
        anyhow::bail!("not a PE file (missing PE signature)");
    }
    Ok(pe)
}

fn optional_header_offset(data: &[u8]) -> Result<usize> {
    let pe = pe_offset(data)?;
    // bounds-checked: truncated files (fuzz-found) claim headers they don't contain
    if pe + 24 > data.len() {
        anyhow::bail!("truncated PE (COFF header outside file)");
    }
    let optsz = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    if optsz == 0 {
        anyhow::bail!("PE has no optional header");
    }
    if pe + 24 + 2 > data.len() {
        anyhow::bail!("truncated PE (optional header outside file)");
    }
    Ok(pe + 24)
}

fn data_dir_offset(data: &[u8]) -> Result<usize> {
    let opt = optional_header_offset(data)?;
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    // PE32 (0x10B): data dirs start at +96; PE32+ (0x20B): +112
    let dd = match magic {
        0x10B => opt + 96,
        0x20B => opt + 112,
        _ => anyhow::bail!("unknown optional header magic 0x{:04X}", magic),
    };
    if dd + 16 * 8 > data.len() {
        anyhow::bail!("data directory table outside file");
    }
    Ok(dd)
}

/// Remove the Authenticode certificate table from a modified PE.
/// Returns Ok(true) if a certificate was present (and is now stripped).
pub fn strip_certificate(data: &mut Vec<u8>) -> Result<bool> {
    let dd = data_dir_offset(data)?;
    let entry = dd + IMAGE_DIRECTORY_ENTRY_SECURITY * 8;
    let cert_off = u32::from_le_bytes([data[entry], data[entry + 1], data[entry + 2], data[entry + 3]]) as usize;
    let cert_size = u32::from_le_bytes([data[entry + 4], data[entry + 5], data[entry + 6], data[entry + 7]]) as usize;

    if cert_size == 0 {
        return Ok(false);
    }

    // Zero the data directory entry (security dir uses a FILE offset, not an RVA).
    data[entry..entry + 8].fill(0);

    // Wipe the certificate bytes. If they sit at the very end of the file, truncate;
    // otherwise zero-fill in place so no RVA/file offset shifts.
    let end = cert_off.saturating_add(cert_size).min(data.len());
    if end >= data.len() {
        data.truncate(cert_off);
    } else if cert_off < data.len() {
        data[cert_off..end].fill(0);
    }

    println!("  [!] Stripped Authenticode certificate (modifications invalidate it).");
    println!("  [i] Re-sign the output with signtool to restore a valid signature.");
    Ok(true)
}

/// Strip the debug directory (data dir 6) and zero every debug record's raw
/// data - most importantly the CodeView record, which embeds the linker PDB
/// path (RSDS) and is a free fingerprint/product-name pivot in every output.
/// Debug-directory entries address their data by FILE offset
/// (PointerToRawData), not RVA, so the records are scrubbed in place and no
/// section bytes shift.
pub fn strip_debug_directory(data: &mut Vec<u8>) -> Result<bool> {
    let dd = match data_dir_offset(data) {
        Ok(o) => o,
        Err(_) => return Ok(false),
    };
    let entry = dd + IMAGE_DIRECTORY_ENTRY_DEBUG * 8;
    if entry + 8 > data.len() { return Ok(false) }
    let dbg_rva = u32::from_le_bytes(data[entry..entry + 4].try_into().unwrap()) as usize;
    let dbg_sz = u32::from_le_bytes(data[entry + 4..entry + 8].try_into().unwrap()) as usize;
    if dbg_rva == 0 || dbg_sz == 0 {
        return Ok(false);
    }
    // zero the directory entry (a stale-but-pointed-to table is worse than none)
    data[entry..entry + 8].fill(0);
    // map the directory RVA to a file offset via the section table
    let pe = pe_offset(data)?;
    let nsec = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().unwrap()) as usize;
    let optsz = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().unwrap()) as usize;
    let soff = pe + 24 + optsz;
    fn rva2off(data: &[u8], soff: usize, nsec: usize, rva: usize) -> Option<usize> {
        for i in 0..nsec {
            let b = soff + i * 40;
            if b + 24 > data.len() { break }
            let vs = u32::from_le_bytes(data[b + 8..b + 12].try_into().unwrap()) as usize;
            let va = u32::from_le_bytes(data[b + 12..b + 16].try_into().unwrap()) as usize;
            let rs = u32::from_le_bytes(data[b + 16..b + 20].try_into().unwrap()) as usize;
            let rp = u32::from_le_bytes(data[b + 20..b + 24].try_into().unwrap()) as usize;
            if va <= rva && rva < va + vs.max(rs) {
                return Some(rp + (rva - va));
            }
        }
        None
    }

    let mut scrubbed = false;
    if let Some(mut off) = rva2off(data, soff, nsec, dbg_rva) {
        let end = off + dbg_sz;
        while off + 28 <= data.len() && off + 28 <= end {
            let ty = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
            let dsz = u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap()) as usize;
            let draw = u32::from_le_bytes(data[off + 20..off + 24].try_into().unwrap()) as usize; // AddressOfRawData
            let drawp = u32::from_le_bytes(data[off + 24..off + 28].try_into().unwrap()) as usize; // PointerToRawData
            // zero the record itself
            data[off..off + 28].fill(0);
            // zero the raw data. PREFER the RVA view: PointerToRawData is a
            // build-time FILE OFFSET that goes STALE when a transform inserts
            // header slack (every section shifts, the recorded offset does
            // not) - zeroing at the stale offset corrupts live data (observed:
            // Costura signature blobs in #Blob zeroed by the very next strip
            // pass after the .obf carrier header growth).
            if dsz > 0 {
                let by_rva = rva2off(data, soff, nsec, draw).filter(|&o2| o2 + dsz <= data.len());
                match by_rva {
                    Some(o2) => { data[o2..o2 + dsz].fill(0); scrubbed = true; }
                    None => {
                        if drawp != 0 && drawp + dsz <= data.len() {
                            data[drawp..drawp + dsz].fill(0);
                            scrubbed = true;
                        }
                    }
                }
            }
            off += 28;
        }
    }
    Ok(true)
}

/// Recompute OptionalHeader.CheckSum (ImageHlp algorithm) after modification.
/// Skips files that carry no checksum at all (Rust/MinGW default: 0 = "not checked").
pub fn recompute_checksum(data: &mut [u8]) -> Result<bool> {
    let opt = optional_header_offset(data)?;
    let checksum_off = opt + 64;
    if checksum_off + 4 > data.len() {
        anyhow::bail!("checksum field outside file");
    }

    let old = u32::from_le_bytes([
        data[checksum_off],
        data[checksum_off + 1],
        data[checksum_off + 2],
        data[checksum_off + 3],
    ]);
    if old == 0 {
        return Ok(false); // no checksum to keep consistent; 0 is a normal value
    }

    // Sum all 16-bit words, skipping the CheckSum field itself.
    let mut sum: u64 = 0;
    let mut i = 0usize;
    while i + 1 < data.len() {
        if i == checksum_off {
            i += 4;
            continue;
        }
        sum += u16::from_le_bytes([data[i], data[i + 1]]) as u64;
        i += 2;
    }
    if data.len() % 2 == 1 {
        sum += data[data.len() - 1] as u64;
    }

    let mut chk = (sum & 0xFFFF) + (sum >> 16);
    chk = (chk & 0xFFFF) + (chk >> 16);
    chk += data.len() as u64;

    data[checksum_off..checksum_off + 4].copy_from_slice(&(chk as u32).to_le_bytes());
    println!("  [✓] Recomputed PE checksum (was stale after modification)");
    Ok(true)
}
