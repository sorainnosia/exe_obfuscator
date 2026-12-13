//! Watermark embedding and extraction.
//!
//! `--watermark <id>` appends a self-validating text marker to every output:
//!
//! ```text
//! WMK1:<base64url(id)>:<fnv1a32(id) as 8 hex>
//! ```
//!
//! The marker is placement-independent: `--extract-watermark <file>` scans
//! the whole file (and script text) for `WMK1:` records and validates the
//! checksum, so it survives overlays, footers, and re-obfuscation. For binary
//! (PE/.NET) outputs the record is appended as-is; for script outputs it is
//! wrapped in a language-appropriate comment so the file stays runnable.

/// Render the marker text for `id`.
pub fn marker(id: &str) -> String {
    let b64 = crate::zlib_b64::b64_encode(id.as_bytes())
        .replace('+', "-").replace('/', "_");
    let crc = fnv1a32(id.as_bytes());
    format!("WMK1:{b64}:{crc:08x}")
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Append the watermark to a binary (PE/.NET) output.
pub fn embed_binary(data: &mut Vec<u8>, id: &str) {
    data.extend_from_slice(b"\r\n--");
    data.extend_from_slice(marker(id).as_bytes());
    data.extend_from_slice(b"--\r\n");
}

/// Append the watermark to a script output (comment syntax per language).
pub fn embed_script(text: &mut String, id: &str, kind: crate::script_obf::ScriptKind) {
    let m = marker(id);
    match kind {
        crate::script_obf::ScriptKind::Batch => text.push_str(&format!("\r\nrem {m}\r\n")),
        crate::script_obf::ScriptKind::PowerShell => text.push_str(&format!("\r\n# {m}\r\n")),
    }
}

/// Scan a file for watermark records; returns all valid ids found.
pub fn extract(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i + 5 < data.len() {
        if &data[i..i + 5] == b"WMK1:" {
            // find the two ':' separators: WMK1:<b64>:<crc8>
            let rest = &data[i + 5..];
            let c1 = match rest.iter().position(|&b| b == b':') {
                Some(p) => p,
                None => break,
            };
            let b64 = &rest[..c1];
            let crc_s = &rest[c1 + 1..];
            let c2 = crc_s.iter().position(|&b| !b.is_ascii_hexdigit()).unwrap_or(crc_s.len());
            if c2 == 8 {
                let crc_txt = std::str::from_utf8(&crc_s[..8]).unwrap_or("");
                let b64_txt = std::str::from_utf8(b64).unwrap_or("").trim_end_matches('=');
                if let Ok(id_bytes) = base64url_decode(b64_txt) {
                    if let Ok(id) = String::from_utf8(id_bytes) {
                        if format!("{:08x}", fnv1a32(id.as_bytes())) == pad_crc(crc_txt) {
                            out.push(id);
                        }
                    }
                }
            }
            i += 5 + c1 + 1 + c2;
        } else {
            i += 1;
        }
    }
    out
}

fn pad_crc(s: &str) -> String {
    // accept both zero-padded and unpadded crc text
    let v = u32::from_str_radix(s, 16).unwrap_or(0);
    format!("{v:08x}")
}

fn base64url_decode(s: &str) -> Result<Vec<u8>, ()> {
    use std::collections::HashMap;
    let mut tbl: HashMap<u8, u32> = HashMap::new();
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter().enumerate() { tbl.insert(*c, i as u32); }
    // URL-safe alphabet produced by marker()
    tbl.insert(b'-', 62);
    tbl.insert(b'_', 63);
    let mut bits = 0u32;
    let mut nbits = 0u32;
    let mut out = Vec::new();
    for &c in s.as_bytes() {
        let v = match tbl.get(&c) {
            Some(v) => *v,
            None => return Err(()),
        };
        bits = (bits << 6) | v;
        nbits += 6;
        if nbits >= 8 {
            nbits -= 8;
            out.push((bits >> nbits) as u8);
        }
    }
    Ok(out)
}
