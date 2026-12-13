//! WPF BAML support (ConfuserEx `Confuser.Renamer/BAML` parity).
//!
//! Two entry points:
//! - `baml_payloads_in_resources` locates `.baml` streams inside an embedded
//!   `.resources` blob (ResourceManager serialization format, v1 and v2).
//! - `rewrite_baml` renames identifiers inside one BAML document IN PLACE.
//!
//! Renames in this tool are length-preserving (the renamer overwrites #Strings
//! slots without rebuilding the heap), so rewritten BAML strings slot back at
//! exactly the same byte length: record sizes, .resources offsets and defer
//! positions are untouched. Files that carry defer/late-bound records whose
//! layouts are not modelled here are skipped wholesale (fail-open).

fn rd7(d: &[u8], p: &mut usize) -> Option<u32> {
    let mut v: u32 = 0;
    for shift in (0..=28).step_by(7) {
        let b = *d.get(*p)?;
        *p += 1;
        v |= ((b & 0x7F) as u32) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

fn wr7(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// 7-bit-length-prefixed UTF-8 string (BinaryReader.ReadString wire form).
fn rd_str(d: &[u8], p: &mut usize) -> Option<String> {
    let n = rd7(d, p)? as usize;
    if *p + n > d.len() {
        return None;
    }
    let s = String::from_utf8_lossy(&d[*p..*p + n]).into_owned();
    *p += n;
    Some(s)
}

fn wr_str(s: &str, out: &mut Vec<u8>) {
    wr7(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn rd_u16(d: &[u8], p: &mut usize) -> Option<u16> {
    if *p + 2 > d.len() {
        return None;
    }
    let v = u16::from_le_bytes([d[*p], d[*p + 1]]);
    *p += 2;
    Some(v)
}

fn rd_u32(d: &[u8], p: &mut usize) -> Option<u32> {
    if *p + 4 > d.len() {
        return None;
    }
    let v = u32::from_le_bytes(d[*p..*p + 4].try_into().ok()?);
    *p += 4;
    Some(v)
}

// ---------------------------------------------------------------------------
// .resources envelope
// ---------------------------------------------------------------------------

/// One parsed resource entry. `payload_off`/`payload_len` are RELATIVE to the
/// start of the `.resources` blob.
#[derive(Debug)]
pub struct ResourceEntry {
    pub name: String,
    pub type_code: u32,
    pub user_type: Option<u32>,
    pub payload_off: usize,
    pub payload_len: usize,
}

/// Parse the ResourceManager header and return (version, entries). `data` may
/// extend past the end of the blob; the parser is self-limiting via the header
/// counts, but a slice that ends exactly at the blob end is the safe input.
pub fn parse_resources(data: &[u8]) -> Option<(u32, Vec<ResourceEntry>)> {
    if data.len() < 16 {
        return None;
    }
    let magic = rd_u32(data, &mut 0)?;
    if magic != 0xBEEF_CACE {
        return None;
    }
    let mut p = 4usize;
    let version = rd_u32(data, &mut p)?;
    let nres = rd_u32(data, &mut p)? as usize;
    let ntypes = rd_u32(data, &mut p)? as usize;
    if version != 1 && version != 2 {
        return None;
    }
    if version == 2 {
        let _sizeof_type_names = rd_u32(data, &mut p)?;
        let _reader_name = rd_str(data, &mut p)?;
        p = (p + 7) & !7;
    }
    for _ in 0..ntypes {
        let _ = rd_str(data, &mut p)?;
    }
    p = (p + 7) & !7;
    for _ in 0..nres {
        let _hash = rd_u32(data, &mut p)?;
    }
    for _ in 0..nres {
        let _pos = rd_u32(data, &mut p)?;
    }
    // name section: name + 7-bit data offset, absolute from blob start
    let mut offs: Vec<usize> = Vec::with_capacity(nres);
    for _ in 0..nres {
        let _name = rd_str(data, &mut p)?;
        offs.push(rd7(data, &mut p)? as usize);
    }
    let mut entries = Vec::with_capacity(nres);
    for (i, &doff) in offs.iter().enumerate() {
        let mut q = doff;
        let tc = rd7(data, &mut q)?;
        if tc == 0 {
            return None; // Null: no payload
        }
        let user = if tc >= 64 { Some(rd7(data, &mut q)?) } else { None };
        let (plen, fixed): (usize, usize) = match tc {
            1 => (0, 0),              // String: variable, handled below
            2 | 4 | 5 => (1, 1),      // Boolean / Byte / SByte
            3 | 6 | 9 => (2, 2),      // Char / Int16 / UInt16
            7 | 10 | 12 => (4, 4),    // Int32 / UInt32 / Single
            8 | 11 | 13 | 15 | 16 => (8, 8), // Int64 / UInt64 / Double / DateTime / TimeSpan
            14 => (16, 16),           // Decimal
            32 | 33 => (0, 0),        // ByteArray / Stream: u32 length + bytes
            _ => return None,
        };
        let payload_off;
        let payload_len;
        if tc == 1 {
            let s = rd_str(data, &mut q)?;
            payload_off = q - s.len();
            payload_len = s.len();
        } else if tc == 32 || tc == 33 {
            let n = rd_u32(data, &mut q)? as usize;
            payload_off = q;
            payload_len = n;
            q += n;
        } else {
            payload_off = q;
            payload_len = plen.max(fixed);
            q += plen;
        }
        if q > data.len() {
            return None;
        }
        entries.push(ResourceEntry {
            name: String::new(),
            type_code: tc,
            user_type: user,
            payload_off,
            payload_len,
        });
        let _ = i;
    }
    // second pass for names (they were consumed above; re-walk cheaply)
    {
        let mut p2 = if version == 2 {
            let mut t = 16usize;
            let _sz = rd_u32(data, &mut t)?;
            let _rn = rd_str(data, &mut t)?;
            t = (t + 7) & !7;
            t
        } else {
            let mut t = 16usize;
            t
        };
        for _ in 0..ntypes {
            let _ = rd_str(data, &mut p2)?;
        }
        p2 = (p2 + 7) & !7;
        p2 += 4 * nres; // hashes
        p2 += 4 * nres; // positions
        for e in entries.iter_mut() {
            let name = rd_str(data, &mut p2)?;
            let _off = rd7(data, &mut p2)?;
            e.name = name;
        }
    }
    Some((version, entries))
}

/// Locate `.baml` payloads inside a `.resources` blob (classic envelope).
/// Returns `(name, absolute payload offset, payload length)`.
pub fn baml_payloads_in_resources(data: &[u8], base_off: usize) -> Vec<(String, usize, usize)> {
    let Some((_v, entries)) = parse_resources(data) else { return Vec::new() };
    entries
        .into_iter()
        .filter(|e| e.name.ends_with(".baml") && (e.type_code == 33 || e.type_code >= 64))
        .map(|e| (e.name, base_off + e.payload_off, e.payload_len))
        .collect()
}

/// A BAML document located by structural scan.
#[derive(Debug)]
pub struct BamlHit {
    pub name: String,
    pub doc_off: usize,
    pub doc_len: usize,
}

/// UTF-16LE ".baml" signature used to find resource names.
const BAML_NAME_TAIL: &[u8] = b"\x2e\x00\x62\x00\x61\x00\x6d\x00\x6c\x00";

/// Scan a byte region for `.baml` resource entries and return validated BAML
/// document spans. Self-authenticating: a hit requires the UTF-16 ".baml"
/// resource name, a Stream typecode, a u32 length, and the UTF-16 "MSBAML"
/// signature at payload start. Works for both the classic ResourceManager
/// envelope (any .NET Framework layout) and the magicless .NET (Core) embedded
/// form, without decoding either header.
pub fn scan_baml_docs(data: &[u8]) -> Vec<BamlHit> {
    let mut hits = Vec::new();
    let mut from = 0usize;
    while let Some(rel) = find_subslice(&data[from..], BAML_NAME_TAIL) {
        let tail_at = from + rel;
        // walk back over UTF-16 [a-zA-Z0-9_.] name chars
        let mut chars = 0usize;
        let mut q = tail_at;
        while q >= 2 {
            let hi = data[q - 1];
            let lo = data[q - 2];
            let c = lo as char; // low byte first (LE); high byte must be 0
            if hi != 0 || !(c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-') {
                break;
            }
            chars += 1;
            q -= 2;
        }
        if chars < 4 {
            from = tail_at + 2;
            continue;
        }
        // length prefix immediately BEFORE the name (1 or 2 7-bit bytes),
        // counting the FULL name (including the ".baml" tail) in UTF-16 bytes:
        // accept whichever decode lands exactly at the name start.
        let want = ((chars + BAML_NAME_TAIL.len() / 2) * 2) as u32;
        let mut lp1 = q.wrapping_sub(1);
        let mut lp2 = q.wrapping_sub(2);
        let ok1 = q >= 1 && rd7(data, &mut lp1) == Some(want) && lp1 == q;
        let ok2 = q >= 2 && rd7(data, &mut lp2) == Some(want) && lp2 == q;
        if !ok1 && !ok2 {
            from = tail_at + 2;
            continue;
        }
        let name: String = data[q..tail_at + BAML_NAME_TAIL.len()]
            .chunks_exact(2)
            .map(|c| c[0] as char)
            .collect();
        // after the name: up to 8 pad zeros, then the Stream typecode (0x21)
        let mut p = tail_at + BAML_NAME_TAIL.len();
        let mut zeros = 0;
        while p < data.len() && data[p] == 0 && zeros < 9 {
            p += 1;
            zeros += 1;
        }
        // try typecode positions: direct, or a user-type index byte first
        let mut found = None;
        for try_at in [p, p.wrapping_sub(1)] {
            if try_at + 5 > data.len() {
                continue;
            }
            let tc = data[try_at];
            if tc != 0x21 && !(0x40..=0x7f).contains(&tc) {
                continue;
            }
            let len_pos = try_at + 1;
            let dlen = u32::from_le_bytes(data[len_pos..len_pos + 4].try_into().unwrap()) as usize;
            if dlen < 16 || dlen > 64 * 1024 * 1024 || len_pos + 4 + dlen > data.len() {
                continue;
            }
            let doc = len_pos + 4;
            // BAML header: u32 sig byte-length (UTF-16 "MSBAML") then the sig
            if doc + 4 + 12 > data.len() {
                continue;
            }
            let siglen = u32::from_le_bytes(data[doc..doc + 4].try_into().unwrap()) as usize;
            if siglen != 12 || doc + 4 + siglen > data.len() {
                continue;
            }
            let sig: String = data[doc + 4..doc + 4 + siglen]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]) as u32)
                .filter_map(char::from_u32)
                .collect();
            if sig == "MSBAML" {
                found = Some((doc, dlen));
                break;
            }
        }
        if let Some((doc, dlen)) = found {
            hits.push(BamlHit { name, doc_off: doc, doc_len: dlen });
            from = doc + dlen;
        } else {
            from = tail_at + 2;
        }
    }
    hits
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

// ---------------------------------------------------------------------------
// BAML document walk
// ---------------------------------------------------------------------------

// Records that carry defer/late-bound position fixups or layouts not modelled
// here: rewrite nothing in the whole document (sizes WOULD still hold for
// same-length renames, but a wrong layout guess desyncs the walk, so bail).
fn is_skipped_record(t: u8) -> bool {
    // ClrEvent / DefTag / EndAttributes have no record classes even in
    // ConfuserEx (the WPF compiler never emits them). Defer-carrying records
    // (0x25-0x29, 0x30/0x31, 0x32, 0x37) ARE emitted by resource
    // dictionaries and templates; they carry no strings of their own and
    // renames are same-length, so their internal position fields stay valid
    // - they are walked and copied like any other record.
    matches!(t, 0x13 | 0x18 | 0x1A)
}

/// Payload field model for one record type. `Str` fields are candidates for
/// renaming; `Raw` fields are copied verbatim; fixed numbers are skipped.
#[derive(Clone, Copy, PartialEq)]
enum F {
    U16,
    U8,
    U32,
    Str,
    Raw, // sized records: rest of payload; non-sized: caller fixed size
}

fn payload_layout(t: u8) -> Option<&'static [F]> {
    use F::*;
    Some(match t {
        0x05 => &[U16, Str],                             // Property
        0x0F => &[Str, U32, U32],                        // LiteralContent
        0x10 => &[Str],                                  // Text
        0x11 => &[Str, U16],                             // TextWithConverter
        0x12 => &[U16, Str],                             // RoutedEvent
        0x14 => &[Str, Str, U16, Raw],                   // XmlnsProperty (Raw = id array)
        0x15 => &[Str, Str],                             // XmlAttribute
        0x16 => &[Str, Str],                             // ProcessingInstruction
        0x17 => &[Str],                                  // Comment
        0x19 => &[Str, U16],                             // DefAttribute
        0x1B => &[Str, Str, U16],                        // PIMapping
        0x1C => &[U16, Str],                             // AssemblyInfo
        0x1D => &[U16, U16, Str],                        // TypeInfo
        0x1E => &[U16, U16, Str, U16],                   // TypeSerializerInfo
        0x1F => &[U16, U16, U8, Str],                    // AttributeInfo
        0x20 => &[U16, Str],                             // StringInfo
        0x21 | 0x22 | 0x06 => &[Raw],                    // StringRef/TypeRef/PropertyCustom
        0x26 => &[U16, U32, U8, U8],                     // DefAttributeKeyString (ValueId, defer pos, Shared, SharedSet)
        0x24 => &[U16, Str, U16],                        // PropertyWithConverter
        0x33 => &[Str, U16],                             // TextWithId
        0x34 => &[Str, U16],                             // PresentationOptionsAttribute
        _ => return None,
    })
}

/// Non-sized record payload sizes (no length prefix; copied verbatim).
fn fixed_payload_len(t: u8) -> Option<usize> {
    Some(match t {
        0x01 => 6,  // DocumentStart
        0x02 | 0x04 | 0x08 | 0x0A | 0x0C | 0x0E | 0x2A | 0x2B => 0,
        0x03 => 3,  // ElementStart
        0x07 | 0x09 | 0x0B | 0x0D | 0x2C | 0x2E | 0x32 => 2,
        0x23 => 6,  // PropertyWithExtension
        0x2D => 4,  // ConnectionId
        0x25 => 4,  // DeferableContentStart (u32 frame size)
        0x27 => 9,  // DefAttributeKeyType  (u16, u8, u32 pos, bool, bool)
        0x28 => 9,  // KeyElementStart      (same shape)
        0x29 => 0,  // KeyElementEnd
        0x30 => 3,  // StaticResourceStart  (u16, u8)
        0x31 => 0,  // StaticResourceEnd
        0x32 => 2,  // StaticResourceId     (u16)
        0x35 => 8,  // LineNumberAndPosition
        0x36 => 4,  // LinePosition
        0x37 => 3,  // OptimizedStaticResource (u8, u16)
        0x38 => 4,  // PropertyWithStaticResourceId
        _ => return None,
    })
}

/// Which Str field indexes (within payload_layout, counting only Str fields)
/// get TYPE-name rewriting vs plain exact-name rewriting. Type fields are
/// dotted full names.
fn is_type_string_field(t: u8, field_idx: usize) -> bool {
    matches!((t, field_idx), (0x1D, 0) | (0x1E, 0))
}

/// Walk all records of a BAML document, invoking `on_str(record_type,
/// str_field_index, span, value)` for every string field. Returns false when
/// the document is not understood (unknown/skipped record, layout mismatch).
pub fn walk_baml(d: &[u8], mut on_str: impl FnMut(u8, usize, (usize, usize), &str)) -> bool {
    // ---- header ----
    if d.len() < 4 + 12 {
        return false;
    }
    let siglen = u32::from_le_bytes(d[0..4].try_into().unwrap()) as usize;
    if 4 + siglen > d.len() || siglen % 2 != 0 {
        return false;
    }
    let sig = String::from_utf16_lossy(
        &d[4..4 + siglen]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect::<Vec<_>>(),
    );
    if sig != "MSBAML" {
        return false;
    }
    let mut p = 4 + ((siglen + 3) & !3);
    // three BamlVersion pairs (reader/updater/writer)
    if p + 12 > d.len() {
        return false;
    }
    p += 12;

    let mut q = p;
    while q < d.len() {
        let rec_start = q;
        let t = d[q];
        q += 1;
        if is_skipped_record(t) {
            return false;
        }
        let sized = matches!(t,
            0x05 | 0x06 | 0x0F | 0x10 | 0x11 | 0x12 | 0x14 | 0x15 | 0x16 | 0x17 |
            0x19 | 0x1B | 0x1C | 0x1D | 0x1E | 0x1F | 0x20 | 0x21 | 0x22 | 0x24 |
            0x26 | 0x33 | 0x34);
        if sized {
            let size_pos = q;
            let Some(size) = rd7(d, &mut q) else { return false };
            let enc = q - size_pos;
            let payload_end = rec_start + 1 + (size as usize);
            if payload_end > d.len() || (size as usize) < enc {
                return false;
            }
            let Some(layout) = payload_layout(t) else { return false };
            let mut fp = q;
            let mut str_idx = 0usize;
            for &f in layout {
                match f {
                    F::Str => {
                        let Some(n) = rd7(d, &mut fp) else { return false };
                        let sstart = fp;
                        if fp + n as usize > d.len() {
                            return false;
                        }
                        let s: String = String::from_utf8_lossy(&d[fp..fp + n as usize]).into_owned();
                        fp += n as usize;
                        on_str(t, str_idx, (sstart, fp), &s);
                        str_idx += 1;
                    }
                    F::U16 => if rd_u16(d, &mut fp).is_none() { return false },
                    F::U32 => if rd_u32(d, &mut fp).is_none() { return false },
                    F::U8 => {
                        if fp >= d.len() {
                            return false;
                        }
                        fp += 1;
                    }
                    F::Raw => {
                        fp = payload_end;
                        break;
                    }
                }
            }
            if fp != payload_end {
                return false;
            }
            q = payload_end;
        } else if t == 0x2F {
            // NamedElementStart (non-sized): u16 TypeId + string RuntimeName
            if rd_u16(d, &mut q).is_none() {
                return false;
            }
            let Some(n) = rd7(d, &mut q) else { return false };
            let sstart = q;
            if q + n as usize > d.len() {
                return false;
            }
            let s = String::from_utf8_lossy(&d[q..q + n as usize]).into_owned();
            q += n as usize;
            on_str(t, 0, (sstart, q), &s);
        } else {
            let Some(fl) = fixed_payload_len(t) else { return false };
            if q + fl > d.len() {
                return false;
            }
            q += fl;
        }
        if t == 0x02 {
            break; // DocumentEnd
        }
    }
    true
}

/// All string-field values in a BAML document (for keep-list analysis).
pub fn baml_strings(d: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    walk_baml(d, |_, _, _, s| out.push(s.to_string()));
    out
}

/// Rewrite identifiers inside one BAML document in place. `lookup` maps an
/// old identifier to its new name; replacements only apply when the new name
/// has the exact same byte length as the old one. Returns the replacement
/// count (0 = nothing changed / document not understood).
pub fn rewrite_baml(d: &mut [u8], lookup: &dyn Fn(&str) -> Option<String>) -> usize {
    let mut spans: Vec<(usize, usize, String)> = Vec::new();
    let ok = walk_baml(d, |t, field_idx, span, s| {
        let renamed = if is_type_string_field(t, field_idx) {
            rename_type_string(s, lookup)
        } else {
            lookup(s)
        };
        if let Some(ns) = renamed {
            if ns.len() == s.len() && ns != s {
                spans.push((span.0, span.1, ns));
            }
        }
    });
    if !ok {
        return 0;
    }
    // ---- apply. Old and new strings have identical byte length, so the 7-bit
    // length prefix in front of each span is unchanged and only the string
    // bytes are overwritten.
    for (start, end, ns) in &spans {
        d[*start..*end].copy_from_slice(ns.as_bytes());
    }
    spans.len()
}

/// Apply a rename map to a dotted type full name as embedded in BAML TypeInfo
/// records: `Ns.Type`, `Ns.Type, Assembly`, `Ns.Type\`1[[...]], Assembly`,
/// `Ns.Outer/Nested`. Only the simple type name segment is consulted.
fn rename_type_string(s: &str, lookup: &dyn Fn(&str) -> Option<String>) -> Option<String> {
    // split off assembly qualification
    let (type_part, asm_part) = match s.find(',') {
        Some(i) => (&s[..i], Some(&s[i..])),
        None => (s, None),
    };
    // generic argument list
    let (head, gen_part) = match type_part.find('[') {
        Some(i) => (&type_part[..i], Some(&type_part[i..])),
        None => (type_part, None),
    };
    // nested/simple name boundary: last of '.' or '/'
    let split = head.rfind(['.', '/']);
    let (prefix, simple) = match split {
        Some(i) => (&head[..i + 1], &head[i + 1..]),
        None => ("", head),
    };
    let new_simple = lookup(simple)?;
    let mut out = String::with_capacity(s.len());
    out.push_str(prefix);
    out.push_str(&new_simple);
    if let Some(g) = gen_part {
        out.push_str(g);
    }
    if let Some(a) = asm_part {
        out.push_str(a);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn type_string_forms() {
        let map = |s: &str| if s == "MainWindow" { Some("ZqWvXyUi".to_string()) } else { None };
        assert_eq!(
            rename_type_string("MyApp.MainWindow", &map).as_deref(),
            Some("MyApp.ZqWvXyUi")
        );
        assert_eq!(
            rename_type_string("MyApp.MainWindow, MyAssembly", &map).as_deref(),
            Some("MyApp.ZqWvXyUi, MyAssembly")
        );
        assert_eq!(
            rename_type_string("MyApp.Box`1[[System.Int32]], MyAssembly", &map),
            None
        );
        assert_eq!(
            rename_type_string("MyApp.Outer/MainWindow", &map).as_deref(),
            Some("MyApp.Outer/ZqWvXyUi")
        );
    }

    #[test]
    fn resources_roundtrip_offsets() {
        // minimal v2 blob: 1 resource named "a.baml", Stream type
        let mut blob = Vec::new();
        blob.extend_from_slice(&0xBEEF_CACEu32.to_le_bytes());
        blob.extend_from_slice(&2u32.to_le_bytes()); // version
        blob.extend_from_slice(&1u32.to_le_bytes()); // nresources
        blob.extend_from_slice(&1u32.to_le_bytes()); // ntypes
        blob.extend_from_slice(&0u32.to_le_bytes()); // sizeofTypenames
        wr_str("System.Resources.ResourceReader", &mut blob);
        while blob.len() % 8 != 0 {
            blob.push(0);
        }
        wr_str("System.IO.Stream", &mut blob);
        while blob.len() % 8 != 0 {
            blob.push(0);
        }
        blob.extend_from_slice(&0u32.to_le_bytes()); // hash
        let name_pos = blob.len();
        blob.extend_from_slice(&0u32.to_le_bytes()); // name position (patched below)
        let names_start = blob.len();
        wr_str("a.baml", &mut blob);
        blob.push(0u8); // 7-bit data offset placeholder (patched after data_off is known)
        let data_off = blob.len();
        let last = blob.len() - 1;
        blob[last] = (data_off & 0x7F) as u8; // single-byte 7-bit form (< 0x80)
        // patch the name position
        blob[name_pos..name_pos + 4].copy_from_slice(&(names_start as u32).to_le_bytes());
        // data: typecode 33 (Stream) + u32 len + payload
        let baml = b"xxxxMSBAMLyyyy";
        wr7(33, &mut blob);
        blob.extend_from_slice(&(baml.len() as u32).to_le_bytes());
        let payload_at = blob.len();
        blob.extend_from_slice(baml);
        let v = parse_resources(&blob).unwrap();
        assert_eq!(v.0, 2);
        assert_eq!(v.1.len(), 1);
        assert_eq!(v.1[0].name, "a.baml");
        assert_eq!(v.1[0].type_code, 33);
        assert_eq!(payload_at, v.1[0].payload_off);
        assert_eq!(baml.len(), v.1[0].payload_len);
        let hits = baml_payloads_in_resources(&blob, 100);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].1, 100 + payload_at);
    }

    #[test]
    fn scan_finds_magicless_core_layout() {
        // mirrors the .NET (Core) embedded-resource layout observed in a real
        // WPF build: ReaderName ASCIIZ '#' SetName raw, v2 counts, PAD padding,
        // djb2 hash, zero position, u32 data offset, 7-bit byte length,
        // UTF-16LE name, pad, Stream typecode, u32 length, BAML document.
        let mut blob = Vec::new();
        blob.extend_from_slice(
            b"System.Resources.ResourceReader, mscorlib, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089\0#System.Resources.RuntimeResourceSet",
        );
        blob.extend_from_slice(&2u32.to_le_bytes());
        blob.extend_from_slice(&1u32.to_le_bytes());
        blob.extend_from_slice(&0u32.to_le_bytes());
        while blob.len() % 8 != 0 {
            blob.push(b'P');
        }
        blob.extend_from_slice(&0x2b82c60eu32.to_le_bytes()); // djb2("mainwindow.baml")
        blob.extend_from_slice(&0u32.to_le_bytes()); // position
        blob.extend_from_slice(&0xdfu32.to_le_bytes()); // data offset (unused by the scanner)
        // minimal BAML document
        let mut baml = Vec::new();
        baml.extend_from_slice(&12u32.to_le_bytes());
        for c in "MSBAML".encode_utf16() {
            baml.extend_from_slice(&c.to_le_bytes());
        }
        for _ in 0..3 {
            baml.extend_from_slice(&0x0060u16.to_le_bytes());
            baml.extend_from_slice(&0x0000u16.to_le_bytes());
        }
        baml.extend_from_slice(&[0x01, 0, 10, 0, 0, 0, 0]); // DocumentStart
        // TypeInfo { TypeId=1, AssemblyId=1, "WpfTest.MainWindow" }
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u16.to_le_bytes());
        payload.extend_from_slice(&1u16.to_le_bytes());
        wr_str("WpfTest.MainWindow", &mut payload);
        baml.push(0x1D);
        wr7((payload.len() + 1) as u32, &mut baml);
        baml.extend_from_slice(&payload);
        baml.push(0x02); // DocumentEnd
        // name: 7-bit byte length + UTF-16LE "mainwindow.baml"
        let name16: Vec<u8> = "mainwindow.baml".encode_utf16().flat_map(|c| c.to_le_bytes()).collect();
        wr7(name16.len() as u32, &mut blob);
        blob.extend_from_slice(&name16);
        while blob.len() % 4 != 0 {
            blob.push(0);
        }
        blob.push(0x21); // Stream typecode
        blob.extend_from_slice(&(baml.len() as u32).to_le_bytes());
        let doc_at = blob.len();
        blob.extend_from_slice(&baml);

        let hits = scan_baml_docs(&blob);
        assert_eq!(hits.len(), 1, "scanner should find the document");
        assert_eq!(hits[0].name, "mainwindow.baml");
        assert_eq!(hits[0].doc_off, doc_at);
        assert_eq!(hits[0].doc_len, baml.len());

        // rewrite via a rename map
        // rename maps in this tool are length-preserving, so the new simple name
        // must have exactly the same byte length as the old one
        let map = |s: &str| if s == "MainWindow" { Some("MwinWindoq".to_string()) } else { None };
        let n = rewrite_baml(&mut blob[doc_at..doc_at + baml.len()], &map);
        assert_eq!(n, 1);
        let rewritten = String::from_utf8_lossy(&blob[doc_at..doc_at + baml.len()]).into_owned();
        assert!(rewritten.contains("WpfTest.MwinWindoq"), "rewritten: {rewritten:?}");
    }
}
