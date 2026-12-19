//! Native executable hardening: runtime string encryption, padding-level
//! logic obfuscation, anti-tamper self-hash, and an upgraded anti-debug stub.
//!
//! * `protect_strings` — encrypts *referenced* strings (the ones the program
//!   actually prints/uses, found by disassembling every executable section for
//!   RIP-relative `lea`/`mov` with iced-x86) with a per-string LCG keystream
//!   cipher, and installs an entry stub that decrypts them all in place before
//!   the original entry point runs. This is strictly stronger than the
//!   "unreferenced strings" encryptor, which only hides dead strings. The
//!   hosting sections are marked writable (the loader honours it for natives,
//!   unlike the CLR which rejects writable images).
//!
//! * `obfuscate_padding` — rewrites INT3/NOP padding runs in executable
//!   sections into a mix of multi-byte NOPs, fake instructions, and opaque
//!   always-taken/never-taken predicate fragments. Padding is never executed
//!   (function alignment only), so any bytes are safe — the result is dead
//!   code that defeats linear disassembly and signature scans.
//!
//! * `add_anti_tamper` — FNV-1a-64 self-hash over every executable section,
//!   skipping the offsets the loader patches via base relocations (so ASLR
//!   rebasing does not false-positive). The expected hash and the range table
//!   live in the stub's own section, so the check does not reference itself.
//!   Any post-obfuscation patch to code → deliberate crash at startup.
//!
//! The anti-debug stub itself lives in `advanced_protection.rs` (extended
//! with heap ForceFlags and a second timing check).

use anyhow::{Context, Result};
use rand::Rng;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

// LCG keystream constants (shared with the injected stubs — keep in sync).
const LCG_MUL: u32 = 1664525;
const LCG_ADD: u32 = 1013904223;


/// Random odd multiplier + arbitrary increment for the per-build keystream
/// (--stealth polymorphic stubs).
fn random_lcg() -> (u32, u32) {
    use rand::Rng;
    let mut rng = crate::obf_rng::rng();
    (rng.gen::<u32>() | 1, rng.gen::<u32>())
}

/// Keystream byte for offset `i` given the seed.
fn ks_byte(state: &mut u32, i: u32, mul: u32, add: u32) -> u8 {
    // The stub advances the state once per byte before use; `i` is unused but
    // documents the position-dependence.
    let _ = i;
    *state = state.wrapping_mul(mul).wrapping_add(add);
    (*state >> 16) as u8
}

/// Data-directory base for either optional-header flavor (PE32: +96, PE32+: +112).
fn dd_base_of(data: &[u8], opt: usize) -> usize {
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    opt + if magic == 0x10B { 96 } else { 112 }
}

fn rva_to_file_offset(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let vsize = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + vsize {
            return Some((s.raw_address + (rva - s.virtual_address)) as usize);
        }
    }
    None
}

fn le_u32(data: &[u8], off: usize) -> u32 {
    if off + 4 <= data.len() { u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) } else { 0 }
}

fn le_u64(data: &[u8], off: usize) -> u64 {
    if off + 8 <= data.len() { u64::from_le_bytes(data[off..off + 8].try_into().unwrap()) } else { 0 }
}

fn cstr_len(data: &[u8], off: usize) -> usize {
    let mut n = 0;
    while off + n < data.len() && data[off + n] != 0 { n += 1; }
    n
}

/// RVA ranges of loader-critical import strings (DLL names + import-by-name
/// entries). Mirrors the helper in full_string_encryption.rs — those strings
/// are referenced by the loader, not by code, but must stay plaintext.
fn collect_import_string_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    let import_rva = le_u32(data, dd_base + 8);
    let import_size = le_u32(data, dd_base + 12);
    if import_rva == 0 { return ranges; }
    ranges.push((import_rva, import_rva + import_size.max(1)));
    let import_off = match rva_to_file_offset(pe, import_rva) { Some(o) => o, None => return ranges };
    let thunk_size = if magic == 0x20B { 8usize } else { 4 };
    let ordinal_flag: u64 = if magic == 0x20B { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    let mut d = import_off;
    let mut guard = 0;
    loop {
        guard += 1;
        if d + 20 > data.len() || guard > 4096 { break }
        let original_first_thunk = le_u32(data, d);
        let name_rva = le_u32(data, d + 12);
        let first_thunk = le_u32(data, d + 16);
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 { break }
        if name_rva != 0 {
            if let Some(no) = rva_to_file_offset(pe, name_rva) {
                ranges.push((name_rva, name_rva + cstr_len(data, no) as u32 + 1));
            }
        }
        let thunk_rva = if original_first_thunk != 0 { original_first_thunk } else { first_thunk };
        if thunk_rva != 0 {
            if let Some(mut to) = rva_to_file_offset(pe, thunk_rva) {
                let mut tguard = 0;
                loop {
                    tguard += 1;
                    if to + thunk_size > data.len() || tguard > 100_000 { break }
                    let val = if magic == 0x20B {
                        u64::from_le_bytes(data[to..to + 8].try_into().unwrap())
                    } else { le_u32(data, to) as u64 };
                    if val == 0 { break }
                    if val & ordinal_flag == 0 {
                        let ibn_rva = (val & 0x7FFF_FFFF) as u32;
                        if let Some(io) = rva_to_file_offset(pe, ibn_rva) {
                            let name_len = cstr_len(data, io + 2);
                            ranges.push((ibn_rva, ibn_rva + 2 + name_len as u32 + 1));
                        }
                    }
                    to += thunk_size;
                }
            }
        }
        d += 20;
    }
    ranges
}


/// RVA ranges of the export directory's loader-read strings: the exporting
/// DLL's own name and every exported function name. Like import names these
/// are read by the Windows loader at resolve time — before any decryptor
/// stub runs — so encrypting them breaks every consumer of the DLL
/// (STATUS_ENTRYPOINT_NOT_FOUND at load). The name-pointer array also makes
/// find_data_pointer_refs treat them as "referenced", i.e. selected — which
/// is exactly the corruption this exclusion prevents.
fn collect_export_string_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    let exp_rva = le_u32(data, dd_base); // DataDirectory[0] = Export Table
    let exp_size = le_u32(data, dd_base + 4);
    if exp_rva == 0 { return ranges; }
    ranges.push((exp_rva, exp_rva + exp_size.max(1)));
    let Some(eo) = rva_to_file_offset(pe, exp_rva) else { return ranges };
    // IMAGE_EXPORT_DIRECTORY: Name@0x0C, NumberOfNames@0x18, AddressOfNames@0x20
    let dll_name_rva = le_u32(data, eo + 0x0C);
    let n_names = le_u32(data, eo + 0x18);
    let addr_names_rva = le_u32(data, eo + 0x20);
    if dll_name_rva != 0 {
        if let Some(no) = rva_to_file_offset(pe, dll_name_rva) {
            ranges.push((dll_name_rva, dll_name_rva + cstr_len(data, no) as u32 + 1));
        }
    }
    if addr_names_rva != 0 {
        if let Some(ano) = rva_to_file_offset(pe, addr_names_rva) {
            for i in 0..n_names.min(65536) {
                let p = ano + 4 * i as usize;
                if p + 4 > data.len() { break }
                let nrva = le_u32(data, p);
                if nrva == 0 { continue }
                if let Some(no) = rva_to_file_offset(pe, nrva) {
                    ranges.push((nrva, nrva + cstr_len(data, no) as u32 + 1));
                }
            }
        }
    }
    ranges
}

/// A printable ASCII string candidate in a non-executable section.
struct Candidate {
    rva: u32,
    file_off: usize,
    len: usize,
}

/// Scan non-executable sections for runs of printable ASCII. The run itself
/// defines the candidate — no NUL terminator is required (Rust/Go string
/// literals are not NUL-terminated), and adjacent literals simply merge into
/// a larger candidate, which is still decrypted exactly.
fn collect_string_candidates(pe: &PEFile) -> Vec<Candidate> {
    let mut out = Vec::new();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 != 0 { continue } // executable
        if s.characteristics & 0x4000_0000 == 0 { continue } // must be readable
        let start = s.raw_address as usize;
        let end = (start + s.raw_size as usize).min(pe.data.len());
        let mut i = start;
        while i < end {
            let b = pe.data[i];
            if (0x20..=0x7E).contains(&b) {
                let st = i;
                while i < end && (0x20..=0x7E).contains(&pe.data[i]) { i += 1 }
                let len = i - st;
                if (8..=4096).contains(&len) {
                    let rva = s.virtual_address + (st - start) as u32;
                    out.push(Candidate { rva, file_off: st, len });
                }
            } else {
                i += 1;
            }
        }
        // UTF-16LE wide strings (L"..."): the dominant user-facing string
        // format on Windows (MessageBoxW, registry, COM, NT paths). Detected
        // as runs of (printable, 0x00) pairs; the byte-wise in-place LCG
        // cipher handles them exactly like ASCII strings (NUL high bytes are
        // restored by the same XOR pass). DWORD arrays of small ints break
        // the run (00 00 pair), and per the decrypt-everything model a false
        // positive is still restored before any code runs.
        let mut i = start;
        while i + 1 < end {
            if (0x20..=0x7E).contains(&pe.data[i]) && pe.data[i + 1] == 0
                && i + 3 < end && (0x20..=0x7E).contains(&pe.data[i + 2]) && pe.data[i + 3] == 0
            {
                let st = i;
                i += 2;
                while i + 1 < end && (0x20..=0x7E).contains(&pe.data[i]) && pe.data[i + 1] == 0 { i += 2 }
                let len = i - st;
                if (8..=4096).contains(&len) {
                    let rva = s.virtual_address + (st - start) as u32;
                    out.push(Candidate { rva, file_off: st, len });
                }
            } else {
                i += 1;
            }
        }
    }
    out
}

/// Image base from the optional header (PE32+ u64, PE32 u32).
fn image_base(pe: &PEFile) -> u64 {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return 0 }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    if magic == 0x20B && opt + 32 <= data.len() {
        u64::from_le_bytes(data[opt + 24..opt + 32].try_into().unwrap())
    } else if opt + 32 <= data.len() {
        le_u32(data, opt + 28) as u64
    } else { 0 }
}

/// Mark candidates referenced via absolute pointers stored in data sections
/// (`static char *p = "str";` initializers). In the file those cells hold
/// `image_base + string_rva` and appear in the base-relocation directory.
fn find_data_pointer_refs(pe: &PEFile, candidates: &[Candidate], hits: &mut std::collections::HashSet<usize>) {
    let base = image_base(pe);
    if base == 0 { return }
    let mut starts: Vec<(u32, usize)> = candidates.iter().enumerate().map(|(i, c)| (c.rva, i)).collect();
    starts.sort_unstable();
    let rva_only: Vec<u32> = starts.iter().map(|&(r, _)| r).collect();
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= pe.data.len() { u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]) } else { 0 };
    let wide = magic == 0x20B;
    let step = if wide { 8 } else { 4 };
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 != 0 { continue } // data sections only
        let start = s.raw_address as usize;
        let end = (start + s.raw_size as usize).min(pe.data.len());
        let mut i = start;
        while i + step <= end {
            let v = if wide {
                u64::from_le_bytes(pe.data[i..i + 8].try_into().unwrap())
            } else {
                le_u32(&pe.data, i) as u64
            };
            if v >= base {
                let rva = (v - base) as u32;
                let idx = rva_only.partition_point(|&r| r <= rva);
                for j in idx.saturating_sub(1)..(idx + 1).min(starts.len()) {
                    let c = &candidates[starts[j].1];
                    if rva >= c.rva && rva < c.rva + c.len as u32 {
                        hits.insert(starts[j].1);
                    }
                }
            }
            i += step;
        }
    }
}

/// Find code references to the candidate strings. Instead of fragile linear
/// disassembly (jump tables in code desync any decoder), scan for the exact
/// RIP-relative encodings directly: REX.W (`48`/`4C`) + `8D` (lea) or `8B`
/// (mov), ModRM with mod=00 rm=101, then disp32. The target RVA is the address
/// of the next instruction plus the displacement.
///
/// Selection precision is NOT critical for correctness: the stub decrypts
/// every selected string unconditionally before the entry point runs, so both
/// false positives and false negatives are harmless — they only change which
/// strings get hidden.
fn find_referenced_strings(pe: &PEFile, candidates: &[Candidate]) -> std::collections::HashSet<usize> {
    let mut hits = std::collections::HashSet::new();
    // (rva, index) sorted by rva for range membership lookups
    let mut starts: Vec<(u32, usize)> = candidates.iter().enumerate().map(|(i, c)| (c.rva, i)).collect();
    starts.sort_unstable();
    let rva_only: Vec<u32> = starts.iter().map(|&(r, _)| r).collect();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 == 0 { continue }
        let start = s.raw_address as usize;
        let end = (start + s.raw_size as usize).min(pe.data.len());
        if end <= start + 7 { continue }
        let code = &pe.data[start..end];
        for i in 0..code.len() - 7 {
            let b0 = code[i];
            if b0 != 0x48 && b0 != 0x4C { continue }
            let b1 = code[i + 1];
            if b1 != 0x8D && b1 != 0x8B { continue }
            let modrm = code[i + 2];
            if modrm & 0xC7 != 0x05 { continue } // mod=00, rm=101 (RIP-relative)
            let disp = i32::from_le_bytes(code[i + 3..i + 7].try_into().unwrap());
            // next instruction is at code offset i+7
            let target = (s.virtual_address as i64) + (i as i64) + 7 + disp as i64;
            if target < 0 || target > u32::MAX as i64 { continue }
            let target = target as u32;
            let idx = rva_only.partition_point(|&r| r <= target);
            for j in idx.saturating_sub(1)..(idx + 1).min(starts.len()) {
                let c = &candidates[starts[j].1];
                if target >= c.rva && target < c.rva + c.len as u32 {
                    hits.insert(starts[j].1);
                }
            }
        }
    }
    hits
}

/// Content filters — keep genuinely *pre-entry* / loader-read strings plaintext
/// while allowing everything the program only touches AFTER the entry-stub
/// decryptor runs (ordinary paths, URLs, panic text, JSON, UI strings).
///
/// Only these are read before the decryptor and so must stay readable:
///   * import/export DLL + function names — excluded by RVA range at the call site;
///   * the `.rsrc` activation manifest — excluded by section at the call site;
///   * dynamically-loaded module names and the LoadLibrary/GetProcAddress family
///     (incl. TLS-callback reads and wide `L"foo.dll"` forms) — matched here.
///
/// The previous rule rejected ANY string containing '.', '/' or '\\' plus bare
/// "http"/"dll"/"exe"/"kernel"/"msvc" substrings. On a Rust/Tauri image that left
/// every URL, source path and dotted literal in cleartext (≈31k strings). This
/// replaces that blanket ban with precise module/loader detection, so those
/// strings now get encrypted while the loader-critical ones stay intact.
fn content_ok(data: &[u8]) -> bool {
    // Normalise: drop interior NULs so UTF-16LE wide strings (L"kernel32.dll")
    // match like ASCII, and lowercase for case-insensitive tests.
    let norm: Vec<u8> = data.iter().copied().filter(|&b| b != 0).map(|b| b.to_ascii_lowercase()).collect();
    if norm.len() < 2 { return false }
    let has = |needle: &[u8]| norm.len() >= needle.len() && norm.windows(needle.len()).any(|w| w == needle);

    // Reject identifier-shaped ALL-CAPS names ([A-Z0-9_]+) — API names/constants.
    let ident: Vec<u8> = data.iter().copied().filter(|&b| b != 0).collect();
    let looks_like_ident = ident.iter().all(|&b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && ident.iter().any(|b| b.is_ascii_uppercase());
    if looks_like_ident { return false }

    // A loadable-module filename (foo.dll / bar.exe / drv.sys / WebView2Loader.dll).
    const MODULE_EXT: &[&[u8]] = &[b".dll", b".exe", b".sys", b".drv", b".ocx", b".cpl", b".node"];
    if MODULE_EXT.iter().any(|p| has(p)) { return false }

    // Dynamic-loader API names and system-module stems: a TLS callback or a
    // LoadLibrary/GetProcAddress call may read these before the entry stub, and
    // system DLLs are frequently loaded without the ".dll" suffix.
    const LOADER_MARK: &[&[u8]] = &[
        b"api-ms-win", b"ext-ms-win",
        b"getprocaddress", b"loadlibrary", b"getmodulehandle", b"freelibrary",
        b"kernel32", b"kernelbase", b"ntdll", b"msvcrt", b"ucrtbase", b"vcruntime",
        b"advapi32", b"bcrypt", b"crypt32", b"combase", b"ws2_32", b"win32u",
        b"gdi32", b"user32", b"ole32", b"oleaut32", b"shell32", b"shlwapi",
        b"rpcrt4", b"sechost", b"dbghelp", b"winhttp", b"iphlpapi", b"secur32",
        b"userenv", b"powrprof", b"setupapi", b"cfgmgr32", b"profapi",
        b"waitonaddress", b"wakebyaddress",
    ];
    if LOADER_MARK.iter().any(|p| has(p)) { return false }

    true
}

/// Encrypt referenced strings with a per-string LCG keystream and install an
/// entry stub that decrypts them all before the original entry runs.
/// Returns the number of encrypted strings.
pub struct ProtectStringsResult {
    pub count: usize,
    /// (rva, len) ranges the runtime stub decrypts in place - the anti-tamper
    /// hash must skip these (they differ between file and memory at runtime).
    pub ranges: Vec<(u32, u32)>,
}

/// Resource data ranges that MUST stay plaintext under --protect-strings:
/// the activation manifest (the OS loader reads it at create-process time,
/// BEFORE the entry stub runs - encrypting it breaks SxS activation), the
/// version block and icon/cursor images (Explorer and GetFileVersionInfo read
/// these STATICALLY from the file, so encrypting garbles the version info and
/// makes the file icon vanish), and string-named resource types (unknown
/// custom resources). Every OTHER resource - string tables (RT_STRING), dialog
/// templates, message tables and numeric custom resources - is read by the app
/// at runtime, AFTER the entry stub has decrypted the image, so it is safe to
/// encrypt. Returns (rva, size) ranges to keep plaintext. Mirrors the
/// type-exclusion already proven by plan_resource_ranges (--encrypt-resources).
fn plaintext_resource_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    let dd_base = dd_base_of(data, opt);
    if dd_base + 24 > data.len() { return Vec::new(); }
    let rsrc_rva = le_u32(data, dd_base + 2 * 8);
    if rsrc_rva == 0 { return Vec::new(); }
    let mut out: Vec<(u32, u32)> = Vec::new();
    fn walk(pe: &PEFile, base: u32, dir: u32, level: u32, keep: bool,
            out: &mut Vec<(u32, u32)>, depth: u32) {
        if depth > 6 { return; }
        let Some(off) = rva_to_file_offset(pe, dir) else { return; };
        let d = &pe.data;
        if off + 16 > d.len() { return; }
        let named = u16::from_le_bytes([d[off + 12], d[off + 13]]) as usize;
        let ids = u16::from_le_bytes([d[off + 14], d[off + 15]]) as usize;
        for i in 0..named + ids {
            let e = off + 16 + i * 8;
            if e + 8 > d.len() { return; }
            let name = le_u32(d, e);
            let next = le_u32(d, e + 4);
            let is_named = name & 0x8000_0000 != 0;
            let id = name & 0x7FFF_FFFF;
            let is_dir = next & 0x8000_0000 != 0;
            let target = next & 0x7FFF_FFFF;
            let this_keep = if level == 0 {
                // manifest(24), version(16), group_icon(14), icon(3),
                // group_cursor(12), cursor(1), and any string-named type
                is_named || matches!(id, 24 | 16 | 14 | 3 | 12 | 1)
            } else { keep };
            if is_dir {
                walk(pe, base, base + target, level + 1, this_keep, out, depth + 1);
            } else if this_keep {
                let Some(de) = rva_to_file_offset(pe, base + target) else { continue; };
                if de + 8 > d.len() { continue; }
                let drva = le_u32(d, de);
                let sz = le_u32(d, de + 4);
                if sz >= 1 { out.push((drva, sz)); }
            }
        }
    }
    walk(pe, rsrc_rva, rsrc_rva, 0, false, &mut out, 0);
    out
}

pub fn protect_strings(pe: &mut PEFile, stealth: bool, keep_literals: &std::collections::HashSet<String>) -> Result<ProtectStringsResult> {
    resync_sections(pe);
    let mut candidates = collect_string_candidates(pe);
    if !keep_literals.is_empty() {
        // Standard strategy rules: listed literals stay plaintext.
        candidates.retain(|c| {
            let txt = String::from_utf8_lossy(&pe.data[c.file_off..c.file_off + c.len]);
            !keep_literals.contains(txt.as_ref())
        });
    }
    if candidates.is_empty() {
        println!("  [~] No string candidates found");
        return Ok(ProtectStringsResult { count: 0, ranges: Vec::new() });
    }
    let mut referenced = find_referenced_strings(pe, &candidates);
    find_data_pointer_refs(pe, &candidates, &mut referenced);
    let mut loader_ranges = collect_import_string_ranges(pe);
    loader_ranges.extend(collect_export_string_ranges(pe));

    // Selection strategy: referenced strings first (the ones the program
    // provably uses), then — because the stub decrypts EVERYTHING it encrypts
    // unconditionally before the entry point — the remaining candidates too.
    // A "dead" string that is secretly live (analysis miss) is restored like
    // any other, so wider coverage adds hiding without adding breakage risk.
    // Still excluded: import/export names (the loader reads them before
    // entry), .rsrc (the activation manifest is mapped pre-entry), and
    // content that looks like paths/APIs/loader input.
    let plain_res = plaintext_resource_ranges(pe);
    // Qt's QPluginLoader inspects the .qtmetad section ("QTMETADATA !" magic +
    // CBOR/JSON plugin header) statically when probing platform plugins;
    // encrypting any part of it makes QGuiApplication reject the plugin with
    // "no Qt platform plugin could be initialized".
    let qtmeta_ranges: Vec<(u32, u32)> = pe.sections.iter()
        .filter(|s| s.name.trim_end_matches('\0') == ".qtmetad")
        .map(|s| (s.virtual_address, s.virtual_size.max(s.raw_size)))
        .collect();
    let mut selected: Vec<Candidate> = Vec::new();
    let mut n_referenced = 0usize;
    for (i, c) in candidates.iter().enumerate() {
        if loader_ranges.iter().any(|&(a, b)| c.rva >= a && c.rva < b) { continue }
        if qtmeta_ranges.iter().any(|&(a, sz)| c.rva >= a && c.rva < a + sz) { continue }
        let bytes = &pe.data[c.file_off..c.file_off + c.len];
        if !content_ok(bytes) { continue }
        // Keep only the pre-entry / shell-static resources plaintext (manifest,
        // version, icons, cursors, string-named customs). String tables,
        // dialogs, message tables and numeric custom resources are read by the
        // app at runtime AFTER the entry stub decrypts the image, so their
        // strings ARE now encrypted (previously the whole .rsrc was excluded).
        if plain_res.iter().any(|&(a, sz)| c.rva >= a && c.rva < a + sz) { continue }
        if referenced.contains(&i) { n_referenced += 1 }
        selected.push(Candidate { rva: c.rva, file_off: c.file_off, len: c.len });
    }
    if selected.is_empty() {
        println!("  [~] No strings matched the safety filters");
        return Ok(ProtectStringsResult { count: 0, ranges: Vec::new() });
    }
    println!("  [*] {} referenced + {} additional strings selected", n_referenced, selected.len() - n_referenced);
    if std::env::var_os("EXEOBF_DEBUG").is_some() {
        eprintln!("[dbg] strings: {} candidates, {} referenced, {} selected",
                  candidates.len(), referenced.len(), selected.len());
        for (i, c) in candidates.iter().enumerate() {
            let txt: String = pe.data[c.file_off..c.file_off + c.len].iter().map(|&b| b as char).collect();
            if txt.contains("Swordfish") || txt.contains("native shield") {
                let in_import = loader_ranges.iter().any(|&(a, b)| c.rva >= a && c.rva < b);
                eprintln!("[dbg]   cand rva={:#x} referenced={} content_ok={} import={} '{}'",
                          c.rva, referenced.contains(&i), content_ok(&pe.data[c.file_off..c.file_off + c.len]), in_import, txt);
            }
        }
        for c in &selected {
            let txt: String = pe.data[c.file_off..c.file_off + c.len].iter().map(|&b| b as char).collect();
            eprintln!("[dbg]   selected rva={:#x} len={} '{}'", c.rva, c.len, txt);
        }
    }

    let key: u32 = crate::obf_rng::rng().gen();
    // --stealth: try runtime VirtualProtect FIRST so the keystream constants
    // match the stub actually emitted. Random per-build constants make the
    // stub polymorphic (no byte signature across builds).
    if stealth {
        let mut injector = PEInjector::new(pe.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        if let Ok(vp_slot) = injector.ensure_import("kernel32.dll", "VirtualProtect") {
            let (mul, add) = random_lcg();
            {
                use rand::seq::SliceRandom;
                selected.shuffle(&mut crate::obf_rng::rng());
            }
            let (stub, pos_pairs) = build_string_decrypt_stub_vp(&selected, key, mul, add, original_entry, vp_slot);
            let stub_rva = injector.host_append(&stub, true)?;
            injector.set_entry_point(stub_rva)?;
            pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data
            resync_sections(pe);
            // Encrypt in place ONLY AFTER adopting the injector image: the
            // injector was cloned before ensure_import ran, so write() would
            // drop any encryption applied earlier.
            for c in &selected {
                let mut state = key ^ c.rva;
                for i in 0..c.len {
                    let ks = ks_byte(&mut state, i as u32, mul, add);
                    pe.data[c.file_off + i] ^= ks;
                }
            }
            let base_off = rva_to_file_offset(pe, stub_rva)
                .ok_or_else(|| anyhow::anyhow!("stub not mapped: stub_rva={stub_rva:#x} secs={:?}", pe.sections.iter().map(|s| (s.virtual_address, s.virtual_size, s.raw_size)).collect::<Vec<_>>()))?;
            if std::env::var_os("EXEOBF_DEBUG").is_some() { eprintln!("[dbg] stub_rva={stub_rva:#x} base_off={base_off:#x} pairs={pos_pairs:?}"); }
            for pair in pos_pairs.chunks_exact(2) {
                let (imm_pos, call_pos) = (pair[0], pair[1]);
                let imm = stub_rva + call_pos as u32 + 5;
                pe.data[base_off + imm_pos..base_off + imm_pos + 4]
                    .copy_from_slice(&imm.to_le_bytes());
            }
            println!("  [\u{2713}] Runtime string encryption: {} strings (stealth: VirtualProtect stub, no new section, polymorphic constants)", selected.len());
            println!("  [\u{2713}] Decryptor stub at RVA 0x{:08X} (runs before the entry point)", stub_rva);
            return Ok(ProtectStringsResult {
                count: selected.len(),
                ranges: selected.iter().map(|c| (c.rva, c.len as u32)).collect(),
            });
        }
        println!("  [~] --stealth: VirtualProtect import unavailable - falling back to writable headers");
    }

    // Non-stealth path: fixed published LCG constants on x64; a random
    // per-build pair on PE32 (polymorphic decryptor - a signature for one
    // build must not match another), hosting sections made writable in the
    // PE headers, stub in a new executable section.
    let x86_lcg = random_lcg();
    let (mul, add) = if {
        let opt0 = pe.pe_header_offset + 4 + 20;
        pe.data.get(opt0..opt0 + 2).map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x10B).unwrap_or(false)
    } { x86_lcg } else { (LCG_MUL, LCG_ADD) };
    for c in &selected {
        let mut state = key ^ c.rva;
        for i in 0..c.len {
            let ks = ks_byte(&mut state, i as u32, mul, add);
            pe.data[c.file_off + i] ^= ks;
        }
    }


    // PE32: same selection + keystream, x86 VirtualProtect decryptor stub -
    // no writable section bits, no RWX section (runtime unprotect/restore)
    {
        let opt0 = pe.pe_header_offset + 4 + 20;
        let is_pe32 = pe.data.get(opt0..opt0 + 2)
            .map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x10B).unwrap_or(false);
        if is_pe32 {
            let rl: Vec<(u32, u32)> = selected.iter().map(|c| (c.rva, c.len as u32)).collect();
            let stub_rva = crate::native_locks_x86::NativeLocksX86::inject_pstr32(pe, &rl, key, mul, add)?;
            println!("  [ok] Runtime string encryption: {} strings (x86 stub, runtime VirtualProtect; no writable headers)", selected.len());
            println!("  [ok] Decryptor stub at RVA 0x{:08X} (runs before the entry point)", stub_rva);
            return Ok(ProtectStringsResult {
                count: selected.len(),
                ranges: rl,
            });
        }
    }

    // Mark every hosting section writable so the stub can decrypt in place.
    // Overlap test covers the WHOLE string range - a string that crosses a
    // section boundary must mark BOTH sections (the tail write would fault on
    // a read-only page otherwise). Layout-sensitive: any transform that adds
    // sections can push a string across a boundary.
    let mut touched_sections = std::collections::HashSet::new();
    for c in &selected {
        let end = c.rva + c.len as u32;
        for (si, s) in pe.sections.iter().enumerate() {
            let vsize = s.virtual_size.max(s.raw_size);
            if c.rva < s.virtual_address + vsize && end > s.virtual_address {
                if s.characteristics & 0x8000_0000 == 0 {
                    touched_sections.insert(si);
                }
            }
        }
    }
    for &si in &touched_sections {
        let h = pe.sections[si].header_offset;
        pe.sections[si].characteristics |= 0x8000_0000;
        let ch = pe.sections[si].characteristics;
        pe.data[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
    }

    // Build the entry stub with the (rva, len) table appended after the code.
    let predicted = predict_next_section_rva(pe)
        .ok_or_else(|| anyhow::anyhow!("cannot predict stub section RVA"))?;
    let mut injector = PEInjector::new(pe.data.clone())?;
    let original_entry = injector.get_entry_point()?;
    let stub = build_string_decrypt_stub(&selected, key, original_entry, predicted);
    let stub_rva = injector.add_section(".nspx", stub, 0xE000_0020)?; // CODE|EXECUTE|READ|WRITE (WRITE for the re-entry flag)
    anyhow::ensure!(stub_rva == predicted, "stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
    injector.set_entry_point(stub_rva)?;
    pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data

    println!("  [✓] Runtime string encryption: {} strings (host sections made writable: {})",
             selected.len(), touched_sections.len());
    println!("  [✓] Decryptor stub at RVA 0x{:08X} (runs before the entry point)", stub_rva);
    Ok(ProtectStringsResult {
        count: selected.len(),
        ranges: selected.iter().map(|c| (c.rva, c.len as u32)).collect(),
    })
}

/// Predict the RVA the next PEInjector::add_section() will assign, mirroring
/// its placement exactly (align_up(last_table_section.va + virtual_size,
/// SectionAlignment)). Lets a stub bake absolute table addresses in before
/// the section exists. Caller must add the section immediately, with no
/// other section added in between.
fn predict_next_section_rva(pe: &PEFile) -> Option<u32> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return None }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    // SectionAlignment is at offset 32 in BOTH PE32+ and PE32 (offset 36
    // is FileAlignment) - reading 36 for PE32 mis-aligned stub RVAs.
    let _ = magic;
    let sa = le_u32(data, opt + 32) as usize;
    if sa == 0 { return None }
    // Read the LAST section-table row straight from the image bytes:
    // `pe.sections` can be stale after another tool rewrote `pe.data` without
    // refreshing the struct list.
    let pe_off = pe.pe_header_offset;
    if pe_off + 24 > data.len() { return None }
    let nsec = u16::from_le_bytes([data[pe_off + 6], data[pe_off + 7]]) as usize;
    let optsz = u16::from_le_bytes([data[pe_off + 20], data[pe_off + 21]]) as usize;
    let soff = pe_off + 24 + optsz;
    if nsec == 0 || soff + nsec * 40 > data.len() { return None }
    let last = soff + (nsec - 1) * 40;
    let vs = le_u32(data, last + 8) as usize;
    let va = le_u32(data, last + 12) as usize;
    let end = va + vs;
    Some(((end + sa - 1) / sa * sa) as u32)
}

/// --stealth string stub: instead of marking the hosting sections writable in
/// the PE headers (a known packer heuristic), each string's page is made
/// writable at runtime with VirtualProtect (import added by ensure_import),
/// decrypted in place, then restored to its old protection. Registers:
/// rbx = image base, rsi = VP IAT-slot RVA, r14/r15 = table anchor/cursor,
/// rbp = entry rva, r12 = length, r13 = keystream state, rdi = data pointer.
/// All data access is rip-relative or image-base-relative, so only the two
/// self-position immediates (image base at start and tail) need the real
/// stub RVA patched in after host_append.
fn build_string_decrypt_stub_vp(
    strings: &[Candidate], key: u32, mul: u32, add: u32,
    original_entry_rva: u32, vp_slot_rva: u32,
) -> (Vec<u8>, Vec<usize>) {
    let mut c: Vec<u8> = Vec::with_capacity(200 + strings.len() * 8);
    let mut self_pos_patches: Vec<usize> = Vec::new();
    // save every register we touch
    c.extend_from_slice(&[
        0x50, 0x51, 0x52, 0x53, 0x56, 0x57, 0x55,
        0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53, 0x41, 0x54, 0x41, 0x55,
        0x41, 0x56, 0x41, 0x57, // r14, r15
    ]);
    // scratch for VirtualProtect's old-protection out-param lives on the STACK
    // (the stub section is read-only; [rsp..rsp+32) is call shadow space, so
    // reserve 48 and use rsp+32 / rsp+40):
    //   [rsp+32] = old protect, [rsp+40] = range length
    c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x30]);  // sub rsp, 48 (15 pushes keep 16-byte call alignment)
    // rbx = image base
    let base_call = c.len();
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]);       // call +0
    c.push(0x58);                                    // pop rax
    c.extend_from_slice(&[0x48, 0x2D]);              // sub rax, imm32 (patched)
    let base_imm = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    self_pos_patches.push(base_imm);
    self_pos_patches.push(base_call);
    c.extend_from_slice(&[0x48, 0x89, 0xC3]);        // mov rbx, rax
    // rsi = VP IAT slot rva
    c.push(0xBE);
    c.extend_from_slice(&vp_slot_rva.to_le_bytes()); // mov esi, imm32
    // r14 = absolute table anchor, r15 = cursor
    c.extend_from_slice(&[0x4C, 0x8D, 0x35]);        // lea r14, [rip+disp32]
    let anchor_disp = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x4D, 0x89, 0xF7]);        // mov r15, r14
    // Re-entry guard: a DLL's entry runs on EVERY attach (process + threads),
    // and re-XORing would re-encrypt the strings. Flag byte lives after the
    // table terminator; checked here, set (via VirtualProtect) at done.
    let flag_off = (strings.len() * 8 + 8) as u32;
    c.extend_from_slice(&[0x41, 0x80, 0xBE]);        // cmp byte [r14+flag_off], 0
    c.extend_from_slice(&flag_off.to_le_bytes());
    c.push(0x00);
    c.extend_from_slice(&[0x0F, 0x85]);              // jne done (rel32, patched)
    let jne_done = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);

    let entry = c.len();
    c.extend_from_slice(&[0x41, 0x8B, 0x07]);        // mov eax, [r15]
    c.extend_from_slice(&[0x85, 0xC0]);              // test eax, eax
    c.push(0x74); let jz_done = c.len(); c.push(0);  // jz done
    c.extend_from_slice(&[0x45, 0x8B, 0x67, 0x04]);  // mov r12d, [r15+4]
    c.extend_from_slice(&[0x49, 0x83, 0xC7, 0x08]);  // add r15, 8
    c.extend_from_slice(&[0x89, 0xC5]);              // mov ebp, eax
    // save len at [rsp+40]
    c.extend_from_slice(&[0x44, 0x89, 0x64, 0x24, 0x28]); // mov [rsp+40], r12d
    // VirtualProtect(base+rva, len, PAGE_READWRITE, rsp+32)
    c.extend_from_slice(&[0x48, 0x8D, 0x0C, 0x03]);  // lea rcx, [rbx+rax]
    c.extend_from_slice(&[0x44, 0x89, 0xE2]);        // mov edx, r12d
    c.extend_from_slice(&[0x41, 0xB8, 0x04, 0x00, 0x00, 0x00]); // mov r8d, 4
    c.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x20]); // lea r9, [rsp+32]
    c.extend_from_slice(&[0x4C, 0x8D, 0x14, 0x33]);  // lea r10, [rbx+rsi]
    c.extend_from_slice(&[0x41, 0xFF, 0x12]);        // call [r10] (REX.B: rm=r10)
    // decrypt in place: rdi = base + entry rva
    c.extend_from_slice(&[0x48, 0x8D, 0x3C, 0x2B]);  // lea rdi, [rbx+rbp]
    c.extend_from_slice(&[0x41, 0x89, 0xED]);        // mov r13d, ebp
    c.extend_from_slice(&[0x41, 0x81, 0xF5]);        // xor r13d, key
    c.extend_from_slice(&key.to_le_bytes());
    let inner = c.len();
    c.extend_from_slice(&[0x44, 0x89, 0xE8]);        // mov eax, r13d
    c.extend_from_slice(&[0x69, 0xC0]); c.extend_from_slice(&mul.to_le_bytes());
    c.extend_from_slice(&[0x05]); c.extend_from_slice(&add.to_le_bytes());
    c.extend_from_slice(&[0x41, 0x89, 0xC5]);        // mov r13d, eax
    c.extend_from_slice(&[0xC1, 0xE8, 0x10]);        // shr eax, 16
    c.extend_from_slice(&[0x30, 0x07]);              // xor [rdi], al
    c.extend_from_slice(&[0x48, 0xFF, 0xC7]);        // inc rdi
    c.extend_from_slice(&[0x41, 0xFF, 0xCC]);        // dec r12d
    // disp computed BEFORE pushing: c.push above would shift c.len() by one
    let jne_disp = (inner as i64 - (c.len() as i64 + 2)) as u8;
    c.push(0x75); c.push(jne_disp);
    // NOTE: the old protection is intentionally NOT restored. A restore-VP
    // call reliably crashed deep inside NtProtectVirtualMemory's syscall path
    // on recent Windows 11 builds (execute fault at the int-2e return site),
    // and leaving pages writable matches the non-stealth path, which marks
    // hosting sections writable in the PE headers anyway.
    // disp computed BEFORE pushing (see jne_disp above)
    let jmp_disp = (entry as i64 - (c.len() as i64 + 2)) as u8;
    c.push(0xEB); c.push(jmp_disp); // jmp entry

    let done = c.len();
    c[jz_done] = (done as i64 - (jz_done as i64 + 1)) as u8;
    { let rel = (done as i64) - (jne_done as i64 + 4); c[jne_done..jne_done + 4].copy_from_slice(&(rel as i32).to_le_bytes()); }
    // Mark decrypted: the stub's host section stays read-only (--stealth), so
    // VirtualProtect the flag's page writable first, then set the byte. On a
    // re-entry the jne above lands here too - VP + store are idempotent.
    c.extend_from_slice(&[0x49, 0x8D, 0x8E]);        // lea rcx, [r14+flag_off]
    c.extend_from_slice(&flag_off.to_le_bytes());
    c.extend_from_slice(&[0xBA, 0x01, 0x00, 0x00, 0x00]); // mov edx, 1
    c.extend_from_slice(&[0x41, 0xB8, 0x40, 0x00, 0x00, 0x00]); // mov r8d, 0x40 (PAGE_EXECUTE_READWRITE - the flag shares the stub's own page; plain READWRITE would strip execute and fault the next fetch)
    c.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x20]); // lea r9, [rsp+32]
    c.extend_from_slice(&[0x4C, 0x8D, 0x14, 0x33]);  // lea r10, [rbx+rsi]
    c.extend_from_slice(&[0x41, 0xFF, 0x12]);        // call [r10]
    c.extend_from_slice(&[0x41, 0xC6, 0x86]);        // mov byte [r14+flag_off], 1
    c.extend_from_slice(&flag_off.to_le_bytes());
    c.push(0x01);
    c.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30]);  // add rsp, 48
    c.extend_from_slice(&[
        0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58,
        0x5D, 0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58,
    ]);
    let tail_call = c.len();
    c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]);
    c.extend_from_slice(&[0x41, 0x5A]);                     // pop r10
    c.extend_from_slice(&[0x49, 0x81, 0xEA]);               // sub r10, imm32 (patched)
    let tail_imm = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    self_pos_patches.push(tail_imm);
    self_pos_patches.push(tail_call);
    c.extend_from_slice(&[0x49, 0x81, 0xC2]);               // add r10, original_entry
    c.extend_from_slice(&original_entry_rva.to_le_bytes());
    c.extend_from_slice(&[0x41, 0xFF, 0xE2]);               // jmp r10

    while c.len() % 8 != 0 { c.push(0x90) }
    let table_at = c.len();
    for st in strings {
        c.extend_from_slice(&st.rva.to_le_bytes());
        c.extend_from_slice(&(st.len as u32).to_le_bytes());
    }
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    c.push(0); // re-entry flag (0 = not yet decrypted)

    let a = (table_at as i64 - (anchor_disp as i64 + 4)) as i32;
    c[anchor_disp..anchor_disp + 4].copy_from_slice(&a.to_le_bytes());
    (c, self_pos_patches)
}

/// Entry stub: for each (rva, len) in the appended table, decrypt in place
/// with the LCG keystream (seed = key ^ rva), then jump to the original entry.
/// `stub_rva` is the section RVA the stub will be placed at (predicted): the
/// table cursor is absolute (rip-relative lea), so each target is reached as
/// [rsi + rva - (stub_rva + table_pos)].
fn build_string_decrypt_stub(strings: &[Candidate], key: u32, original_entry_rva: u32, stub_rva: u32) -> Vec<u8> {
    // Re-entry guard flag: a byte after the table+terminator, set to 1 once the
    // strings are decrypted. A DLL's entry (DllMain) runs on EVERY attach -
    // process AND thread - so without this the stub would re-XOR (re-encrypt)
    // the strings on the second call, corrupting them (observed: winmm.dll
    // built with --protect-strings crashes on the first thread attach).
    let flag_off = (strings.len() * 8 + 8) as u32;
    let mut c: Vec<u8> = Vec::with_capacity(96 + strings.len() * 8);
    // Save all volatile + commonly-used registers.
    c.extend_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53]);
    // lea rsi, [rip + table] — an ABSOLUTE self pointer, copied to rbx as the
    // FIXED table anchor (rsi advances per entry; rbx must not). Every target
    // is reached as [rbx + rva - table_pos], so no image base is needed (PEB.
    // ImageBase would be the host EXE for a DLL, not this image).
    c.push(0x48); c.push(0x8D); c.push(0x35);
    // disp32 patched after we know the distance to the table.
    let lea_disp_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x89, 0xF3]);       // mov rbx, rsi (table anchor)
    // re-entry guard: cmp byte [rbx + flag_off], 0; jne done (skip if decrypted)
    c.extend_from_slice(&[0x80, 0xBB]);
    c.extend_from_slice(&flag_off.to_le_bytes());
    c.push(0x00);
    c.extend_from_slice(&[0x0F, 0x85]);             // jne rel32 -> done
    let jne_done_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);

    // entry loop
    let loop_top = c.len();
    c.extend_from_slice(&[0x8B, 0x3E]);             // mov edi, [rsi]
    c.extend_from_slice(&[0x85, 0xFF]);             // test edi, edi
    c.push(0x74); let jz_done_at = c.len(); c.push(0); // jz done (patched)
    c.extend_from_slice(&[0x8B, 0x4E, 0x04]);       // mov ecx, [rsi+4]
    c.extend_from_slice(&[0x89, 0xFA]);             // mov edx, edi (seed = rva)
    c.extend_from_slice(&[0x81, 0xF2]);             // xor edx, key
    c.extend_from_slice(&key.to_le_bytes());
    c.push(0x48); c.push(0x8D); c.push(0xBC); c.push(0x3B); // lea rdi, [rbx+rdi+disp32]
    let ptr_lea_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x83, 0xC6, 0x08]); // add rsi, 8
    let inner = c.len();
    c.extend_from_slice(&[0x69, 0xD2]);             // imul edx, edx, 1664525
    c.extend_from_slice(&LCG_MUL.to_le_bytes());
    c.extend_from_slice(&[0x81, 0xC2]);             // add edx, 1013904223
    c.extend_from_slice(&LCG_ADD.to_le_bytes());
    c.extend_from_slice(&[0x89, 0xD0]);             // mov eax, edx
    c.extend_from_slice(&[0xC1, 0xE8, 0x10]);       // shr eax, 16
    c.extend_from_slice(&[0x30, 0x07]);             // xor [rdi], al
    c.extend_from_slice(&[0x48, 0xFF, 0xC7]);       // inc rdi
    c.extend_from_slice(&[0xFF, 0xC9]);             // dec ecx
    let back = (inner as i64) - (c.len() as i64 + 2);
    c.push(0x75); c.push(back as u8);               // jnz inner
    let fwd = (loop_top as i64) - (c.len() as i64 + 2);
    c.push(0xEB); c.push(fwd as u8);                // jmp entry loop

    // done: mark decrypted, restore registers, jump to the original entry.
    let done = c.len();
    c[jz_done_at] = (done as i64 - (jz_done_at as i64 + 1)) as u8;
    { let rel = (done as i64) - (jne_done_at as i64 + 4); c[jne_done_at..jne_done_at + 4].copy_from_slice(&(rel as i32).to_le_bytes()); }
    // mov byte [rbx + flag_off], 1  (mark strings decrypted)
    c.extend_from_slice(&[0xC6, 0x83]);
    c.extend_from_slice(&flag_off.to_le_bytes());
    c.push(0x01);
    c.extend_from_slice(&[0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58, 0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58]);
    // jump to the original entry, RIP-relative (image base is never needed):
    //   call +0; pop r10; sub r10, <pos+5>; add r10, original_entry; jmp r10
    let tail_call = c.len();
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]);       // call +0
    c.extend_from_slice(&[0x41, 0x5A]);             // pop r10
    c.extend_from_slice(&[0x49, 0x81, 0xEA]);       // sub r10, stub_rva+tail_call+5
    c.extend_from_slice(&(stub_rva + tail_call as u32 + 5).to_le_bytes());
    c.extend_from_slice(&[0x49, 0x81, 0xC2]);       // add r10, original_entry
    c.extend_from_slice(&original_entry_rva.to_le_bytes());
    c.extend_from_slice(&[0x41, 0xFF, 0xE2]);       // jmp r10

    // table: (rva, len) pairs, zero-rva terminated.
    let table_at = c.len();
    let disp = (table_at as i64) - (lea_disp_at as i64 + 4);
    c[lea_disp_at..lea_disp_at + 4].copy_from_slice(&(disp as i32).to_le_bytes());
    let pdisp = -((stub_rva + table_at as u32) as i32);
    c[ptr_lea_at..ptr_lea_at + 4].copy_from_slice(&pdisp.to_le_bytes());
    for s in strings {
        c.extend_from_slice(&s.rva.to_le_bytes());
        c.extend_from_slice(&(s.len as u32).to_le_bytes());
    }
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    c.push(0); // re-entry flag (0 = not yet decrypted)
    c
}

// ---------------------------------------------------------------------------
// Padding logic obfuscation
// ---------------------------------------------------------------------------

/// Benign-looking single instructions (with their encodings) used to build
/// fake basic blocks in padding. Never executed — cosmetic only.
const FAKE_INSTRS: &[&[u8]] = &[
    &[0x48, 0x31, 0xC0],                 // xor rax, rax
    &[0x48, 0x31, 0xC9],                 // xor rcx, rcx
    &[0x48, 0x31, 0xD2],                 // xor rdx, rdx
    &[0x48, 0x85, 0xC0],                 // test rax, rax
    &[0x48, 0x3B, 0xC1],                 // cmp rax, rcx
    &[0x48, 0x8D, 0x40, 0x00],           // lea rax, [rax]
    &[0x48, 0x8D, 0x49, 0x00],           // lea rcx, [rcx]
    &[0x53, 0x5B],                       // push rbx / pop rbx
    &[0x51, 0x59],                       // push rcx / pop rcx
];

const MULTI_NOPS: &[&[u8]] = &[
    &[0x66, 0x90],                       // 2-byte nop
    &[0x0F, 0x1F, 0x00],                 // 3-byte nop
    &[0x0F, 0x1F, 0x40, 0x00],           // 4-byte nop
    &[0x0F, 0x1F, 0x44, 0x00, 0x00],     // 5-byte nop
];

/// Collect the targets of every direct branch (jcc/jmp/call, short or near)
/// in executable sections. Alignment padding can be a BRANCH TARGET part-way
/// through the run: gcc/clang place aligned labels inside their own NOP
/// padding, and a jump may land mid-run. Rewriting such a run with fake code
/// would start decoding mid-instruction and corrupt execution, so those runs
/// are left untouched.
fn collect_branch_targets(pe: &PEFile, bitness: u32) -> std::collections::BTreeSet<u32> {
    let mut targets = std::collections::BTreeSet::new();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 == 0 { continue }
        let start = s.raw_address as usize;
        let end = (start + s.raw_size as usize).min(pe.data.len());
        if end <= start { continue }
        let code = &pe.data[start..end];
        let mut decoder = iced_x86::Decoder::with_ip(
            bitness, code, s.virtual_address as u64, iced_x86::DecoderOptions::NONE);
        while decoder.can_decode() {
            let ins = decoder.decode();
            if ins.is_invalid() { continue }
            let fc = ins.flow_control();
            let is_branch = matches!(fc,
                iced_x86::FlowControl::UnconditionalBranch
                | iced_x86::FlowControl::ConditionalBranch
                | iced_x86::FlowControl::Call)
                || matches!(ins.mnemonic(),
                    iced_x86::Mnemonic::Loop | iced_x86::Mnemonic::Loope | iced_x86::Mnemonic::Loopne);
            if is_branch {
                targets.insert(ins.near_branch_target() as u32);
            }
        }
    }
    targets
}

/// Rewrite INT3/NOP padding in executable sections with fake code, opaque
/// predicates, and NOP variety. Padding is detected INSTRUCTION-ALIGNED:
/// consecutive decoded `nop`/`int3` instructions are padding; raw byte runs
/// are NOT (immediates like the 0xCCCCCCCCCCCCCCCD division-magic constant
/// contain long 0xCC runs and must never be touched). Streaks a branch
/// target lands inside are skipped (mid-run entry would decode our fake
/// instructions from the middle). Returns bytes rewritten.
pub fn obfuscate_padding(pe: &mut PEFile, min_run: usize) -> usize {
    let mut rng = crate::obf_rng::rng();
    let mut total = 0usize;
    // EXEOBF_PAD_RANGE=hex-hex: diagnostic - only rewrite streaks whose RVA
    // falls inside the given range (used to bisect a bad rewrite).
    let pad_range = std::env::var_os("EXEOBF_PAD_RANGE").map(|v| v.to_string_lossy().to_string());
    // iced_x86 must decode in the IMAGE's bitness: decoding 32-bit code as
    // 64-bit mis-slices streaks (0x40-0x4F are REX prefixes in 64-bit but
    // INC/DEC in 32-bit) and the padding rewrite then lands on live code -
    // observed as intermittent cpp_exceptions32 crashes.
    let opt = pe.pe_header_offset + 4 + 20;
    let bitness = if opt + 2 <= pe.data.len()
        && u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]) == 0x20B { 64 } else { 32 };
    let targets = collect_branch_targets(pe, bitness);
    // SOUNDNESS GUARD (gcc/MSYS2 and any non-MSVC toolchain): linear iced_x86
    // decoding of arbitrary x64 code desyncs on in-text data (jump tables,
    // cold blocks) and then reports LIVE instructions as INT3/NOP streaks.
    // Rewriting those crashes the binary (deterministic ffmpeg.exe death with
    // ~740 KB "padding" rewritten). Only a streak that lies ENTIRELY in a gap
    // between two consecutive .pdata function ranges is alignment padding by
    // construction - a mis-sliced streak inside a function still falls within
    // that function's [begin,end) and is skipped.
    let funcs: Vec<(u32, u32)> = if bitness == 64 {
        plan_function_ranges(pe).map(|(_, v)| v).unwrap_or_default()
    } else {
        Vec::new()
    };
    let section_list: Vec<(u32, u32, u32)> = pe.sections.iter()
        .filter(|s| s.characteristics & 0x2000_0000 != 0)
        .map(|s| (s.raw_address, s.raw_size, s.virtual_address))
        .collect();
    for (raw_address, raw_size, sec_va) in section_list {
        let start = raw_address as usize;
        let end = (start + raw_size as usize).min(pe.data.len());
        if end <= start { continue }
        let sec_va = sec_va;
        let code = &pe.data[start..end];
        fn do_rewrite(pe: &mut PEFile, start: usize, pad_off: usize, pad_len: usize,
                      any_nop: bool, any_cc: bool, min_run: usize,
                      targets: &std::collections::BTreeSet<u32>, sec_va: u32,
                      total: &mut usize, rng: &mut impl rand::Rng, bitness: u32,
                      funcs: &[(u32, u32)]) {
            if pad_len == 0 { return }
            // x64: only rewrite streaks in inter-function gaps (see above).
            if bitness == 64 {
                let run_rva0 = sec_va + pad_off as u32;
                let run_end0 = run_rva0 + pad_len as u32;
                // find the last function beginning at/before the streak start
                let prev = funcs.partition_point(|&(b, _)| b <= run_rva0);
                let in_gap = prev > 0 && prev < funcs.len()
                    && funcs[prev - 1].1 <= run_rva0 && run_end0 <= funcs[prev].0;
                if !in_gap { return }
            }
            // 32-bit images: only unambiguous alignment padding (16+ byte INT3
            // runs at 16-byte-aligned offsets). Shorter 32-bit runs decode
            // unreliably around C++ EH / CRT stubs and intermittently corrupt
            // live code (observed: ~30% cpp_exceptions32 startup crashes at
            // the default threshold of 4).
            // INT3-only streaks: 0xCC is the MSVC alignment-padding
            // convention, and MSVC keeps switch jump tables in .rdata - so an
            // inter-function CC run is dead space with no reachable labels.
            // gcc/LLVM (ffmpeg, Rust, MSYS2) align with multi-byte NOPs and
            // ALSO emit basic-block/switch labels next to (or inside, per a
            // desynced decode) those NOP runs; collect_branch_targets only
            // sees DIRECT branches, so switch-table targets there are missed
            // and the rewrite breaks the binary (deterministic ffmpeg.exe
            // death). Rewriting NOP-padded binaries is therefore disabled
            // entirely - coverage on non-MSVC toolchains is not worth an
            // unsound transform.
            let ok = if bitness == 32 {
                any_cc && !any_nop && pad_len >= 16 && (sec_va + pad_off as u32) % 16 == 0
            } else {
                any_cc && !any_nop && pad_len >= min_run
            };
            if !ok { return }
            let run_rva = sec_va + pad_off as u32;
            // Skip the run when ANY branch target falls inside it - INCLUDING
            // its first byte: a jump straight at run_rva landing on a rewritten
            // fake instruction is the intermittent cpp_exceptions32 crash
            // (targets at the end boundary, i.e. the next real instruction,
            // remain allowed - that is the aligned function entry).
            if targets.range(run_rva..(run_rva + pad_len as u32)).next().is_some() {
                return;
            }
            *total += fill_fake_code(&mut pe.data[start + pad_off..start + pad_off + pad_len], rng);
        }

        // Phase 1: decode and collect nop/int3 streaks (instruction-aligned).
        let mut streaks: Vec<(usize, usize, bool, bool)> = Vec::new();
        {
            let mut decoder = iced_x86::Decoder::with_ip(
                bitness, code, sec_va as u64, iced_x86::DecoderOptions::NONE);
            let mut pad_off: Option<usize> = None;
            let mut pad_len = 0usize;
            let mut any_nop = false;
            let mut any_cc = false;
            while decoder.can_decode() {
                let ins = decoder.decode();
                let ip_off = ins.ip() as usize - sec_va as usize;
                let is_pad = !ins.is_invalid()
                    && matches!(ins.mnemonic(), iced_x86::Mnemonic::Nop | iced_x86::Mnemonic::Int3);
                if is_pad {
                    if pad_off.is_none() {
                        pad_off = Some(ip_off);
                        pad_len = 0;
                        any_nop = false;
                        any_cc = false;
                    }
                    pad_len += ins.len();
                    if ins.mnemonic() == iced_x86::Mnemonic::Nop { any_nop = true; } else { any_cc = true; }
                } else if let Some(po) = pad_off.take() {
                    streaks.push((po, pad_len, any_nop, any_cc));
                }
            }
            if let Some(po) = pad_off.take() {
                streaks.push((po, pad_len, any_nop, any_cc));
            }
        }

        // Phase 2: apply the rewrites (decoder/borrow finished).
        for (po, pl, an, ac) in streaks {
            if let Some(pr) = &pad_range {
                let rva = sec_va + po as u32;
                let mut parts = pr.split('-');
                let lo = u32::from_str_radix(parts.next().unwrap_or("0"), 16).unwrap_or(0);
                let hi = u32::from_str_radix(parts.next().unwrap_or("ffffffff"), 16).unwrap_or(u32::MAX);
                if rva < lo || rva >= hi { continue }
            }
            do_rewrite(pe, start, po, pl, an, ac, min_run, &targets, sec_va, &mut total, &mut rng, bitness, &funcs);
        }
    }
    total
}

/// Fill a padding buffer with fake code / opaque predicates / NOPs.
fn fill_fake_code(buf: &mut [u8], rng: &mut impl Rng) -> usize {
    // EXEOBF_PAD_NOP: diagnostic - fill with plain NOPs instead of fake code.
    // If a NOP-filled build RUNS while the fake-code build crashes, the
    // streaks are sound padding and the generator is at fault; if both
    // crash, the "padding" is live code misdetected by the decoder.
    if std::env::var_os("EXEOBF_PAD_NOP").is_some() {
        for b in buf.iter_mut() { *b = 0x90; }
        return buf.len();
    }
    let mut i = 0;
    let n = buf.len();
    while i < n {
        let room = n - i;
        let roll = rng.gen::<f64>();
        if roll < 0.30 && room >= 6 {
            // Opaque always-taken predicate: xor eax,eax; jz +4+jz; junk
            // Consumes exactly 4 + jz bytes, so jz <= room - 4.
            let jz_max = room - 4;
            let jz = rng.gen_range(1..=jz_max);
            let junk = rng.gen_range(1..=jz);
            buf[i] = 0x31; buf[i + 1] = 0xC0;   // xor eax, eax
            buf[i + 2] = 0x74;                   // jz +jz
            buf[i + 3] = jz as u8;
            for k in 0..junk { buf[i + 4 + k] = rng.gen_range(0x40..=0x7E); }
            // bytes skipped by the taken branch: fake instruction or nops
            let mut j = i + 4 + junk;
            let skip_end = i + 4 + jz;
            while j < skip_end {
                let instr = FAKE_INSTRS[rng.gen_range(0..FAKE_INSTRS.len())];
                if j + instr.len() <= skip_end {
                    buf[j..j + instr.len()].copy_from_slice(instr);
                    j += instr.len();
                } else if j + 2 <= skip_end {
                    buf[j] = 0x66; buf[j + 1] = 0x90; j += 2;
                } else {
                    buf[j] = 0x90; j += 1;
                }
            }
            i = i + 4 + jz;
        } else if roll < 0.60 {
            let instr = FAKE_INSTRS[rng.gen_range(0..FAKE_INSTRS.len())];
            if instr.len() <= room {
                buf[i..i + instr.len()].copy_from_slice(instr);
                i += instr.len();
            } else if room >= 2 {
                buf[i] = 0x66; buf[i + 1] = 0x90; i += 2;
            } else {
                buf[i] = 0x90; i += 1;
            }
        } else {
            // multi-byte NOP variety
            let nop = MULTI_NOPS[rng.gen_range(0..MULTI_NOPS.len())];
            if nop.len() <= room {
                buf[i..i + nop.len()].copy_from_slice(nop);
                i += nop.len();
            } else if room >= 2 {
                buf[i] = 0x66; buf[i + 1] = 0x90; i += 2;
            } else {
                buf[i] = 0x90; i += 1;
            }
        }
    }
    n
}


// ---------------------------------------------------------------------------
// Instruction mutation engine (v1)
// ---------------------------------------------------------------------------
//
// Exact-size, semantics- and flags-preserving rewrites of REAL instructions in
// executable sections (the padding obfuscator above only rewrites dead
// alignment bytes). Every rewrite keeps the instruction's byte length, so all
// branch targets, relocations, and EH boundaries stay valid - no code motion,
// no size change. Register-only patterns, chosen for exact-size flag
// compatibility:
//   xor r,r   <-> sub r,r        (zeroing idiom; identical flags for result 0)
//   add r,0   <-> sub r,0        (identical flags for +-0)
//   shl r,1   <-> add r,r        (x2; CF/OF/SF/ZF/PF identical, AF undefined
//                                 after SHL and never consumed in practice)
//   mov r,r   <-> lea r,[r]      (both flag-free; REX.R/REX.B swap; only when
//                                 the LEA needs no SIB/disp, i.e. base not
//                                 rsp/rbp/r12/r13)
//   jmp short +0 -> 66 90        (EB 00 is a skip-ahead nop)
//
// Instructions that intersect a base-reloc entry are skipped (conservative -
// the reloc points at operand bytes this engine never modifies), as is
// anything the decoder marks invalid.

fn reg_code3(r: iced_x86::Register) -> Option<u32> {
    use iced_x86::Register::*;
    let v: u32 = match r {
        RAX | EAX | AX | AL => 0, RCX | ECX | CX | CL => 1,
        RDX | EDX | DX | DL => 2, RBX | EBX | BX | BL => 3,
        RSP | ESP | SP | AH => 4, RBP | EBP | BP | CH => 5,
        RSI | ESI | SI | DH => 6, RDI | EDI | DI | BH => 7,
        R8 | R8D | R8W | R8L => 8, R9 | R9D | R9W | R9L => 9,
        R10 | R10D | R10W | R10L => 10, R11 | R11D | R11W | R11L => 11,
        R12 | R12D | R12W | R12L => 12, R13 | R13D | R13W | R13L => 13,
        R14 | R14D | R14W | R14L => 14, R15 | R15D | R15W | R15L => 15,
        _ => return std::option::Option::None,
    };
    Some(v)
}

/// XOR/SUB and the immediate group: locate the opcode byte (after any REX).
fn op_index(b: &[u8], bitness: u32) -> usize {
    if bitness == 64 && b[0] & 0xF0 == 0x40 { 1 } else { 0 }
}

/// Swap REX.R and REX.B (the MOV r,r and LEA r,[r] forms put the two
/// register fields in opposite extension slots). Keep W and X.
fn swap_rex_rb(v: &mut [u8]) {
    let rex = v[0];
    let w = rex & 8;
    let r = rex & 4;
    let x = rex & 2;
    let b = rex & 1;
    v[0] = 0x40 | w | (b << 2) | x | (r >> 2);
}


/// Try to rewrite one decoded instruction with an exact-size equivalent.
/// Shared by the full-scan (32-bit) and reachable-code (x64) mutation paths.
fn try_mutate_insn(
    ins: &iced_x86::Instruction,
    b: &[u8],
    bitness: u32,
    rng: &mut impl rand::Rng,
) -> Option<Vec<u8>> {
    let ins = *ins;
    let off = |name: &str| std::env::var_os(name).is_some();
    let no_xorsub = off("EXEOBF_MUT_NO_XORSUB");
    let no_addsub0 = off("EXEOBF_MUT_NO_ADDSUB0");
    let no_shladd = off("EXEOBF_MUT_NO_SHLADD");
    let no_movlea = off("EXEOBF_MUT_NO_MOVLEA");
    let no_jmp0 = off("EXEOBF_MUT_NO_JMP0");
    let mut v: Option<Vec<u8>> = None;

match ins.mnemonic() {
    // xor r,r <-> sub r,r (register zeroing idiom only)
    iced_x86::Mnemonic::Xor | iced_x86::Mnemonic::Sub
        if !no_xorsub && ins.op_count() == 2
            && ins.op0_kind() == iced_x86::OpKind::Register
            && ins.op1_kind() == iced_x86::OpKind::Register
            && ins.op0_register() == ins.op1_register() =>
    {
        let oi = op_index(b, bitness);
        let alt = match b[oi] {
            0x30 => 0x28, 0x31 => 0x29, 0x32 => 0x2A, 0x33 => 0x2B,
            0x28 => 0x30, 0x29 => 0x31, 0x2A => 0x32, 0x2B => 0x33,
            _ => 0,
        };
        if alt != 0 && rng.gen_bool(0.5) {
            let mut nv = b.to_vec();
            nv[oi] = alt;
            v = Some(nv);
        }
    }
    // add r,0 <-> sub r,0 (83 /0 ib <-> 83 /5 ib, 81 forms too)
    iced_x86::Mnemonic::Add | iced_x86::Mnemonic::Sub
        if !no_addsub0 && ins.op_count() == 2
            && ins.op0_kind() == iced_x86::OpKind::Register
            && ins.op1_kind() == iced_x86::OpKind::Immediate32
            && ins.immediate(1) == 0 =>
    {
        let oi = op_index(b, bitness);
        if b[oi] == 0x83 || b[oi] == 0x81 {
            let mi = oi + 1;
            let field = (b[mi] >> 3) & 7;
            let nf = match (ins.mnemonic(), field) {
                (iced_x86::Mnemonic::Add, 0) => 5,
                (iced_x86::Mnemonic::Sub, 5) => 0,
                _ => 8,
            };
            if nf != 8 && rng.gen_bool(0.5) {
                let mut nv = b.to_vec();
                nv[mi] = (nv[mi] & 0xC7) | (nf << 3);
                v = Some(nv);
            }
        }
    }
    // shl r,1 -> add r,r (D1 /4 register form, same length)
    iced_x86::Mnemonic::Shl
        if !no_shladd && ins.op_count() == 2
            && ins.op0_kind() == iced_x86::OpKind::Register
            && ins.op1_kind() == iced_x86::OpKind::Immediate8
            && ins.immediate(1) == 1 =>
    {
        let oi = op_index(b, bitness);
        let mi = oi + 1;
        if b[oi] == 0xD1 && b[mi] & 0xC0 == 0xC0 && rng.gen_bool(0.5) {
            let s = b[mi] & 7;
            let mut nv = b.to_vec();
            nv[oi] = 0x01;
            nv[mi] = 0xC0 | (s << 3) | s;
// add r,r needs REX.R to match REX.B for r8-r15 (the original shl
            // could not use REX.R: it would select the undefined /12 group)
            if bitness == 64 && b[0] & 0xF0 == 0x40 && b[0] & 0x01 != 0 {
                nv[0] |= 0x04;
            }
            v = Some(nv);
        }
    }
    // mov r,r -> lea r,[r] (89 /r -> 8D modrm(00,d,s); no
    // SIB/disp allowed, so base not rsp/rbp/r12/r13)
    iced_x86::Mnemonic::Mov
        if !no_movlea && ins.op_count() == 2
            && ins.op0_kind() == iced_x86::OpKind::Register
            && ins.op1_kind() == iced_x86::OpKind::Register =>
    {
        if let (Some(d), Some(s)) =
            (reg_code3(ins.op0_register()), reg_code3(ins.op1_register()))
        {
            let (d3, s3) = (d & 7, s & 7);
            let oi = op_index(b, bitness);
            if s3 != 4 && s3 != 5 && b[oi] == 0x89 && rng.gen_bool(0.5) {
                let mut nv = b.to_vec();
                if bitness == 64 && b[0] & 0xF0 == 0x40 { swap_rex_rb(&mut nv); }
                nv[oi] = 0x8D;
                nv[oi + 1] = ((d3 << 3) | s3) as u8;
                v = Some(nv);
            }
        }
    }
    // lea r,[r] -> mov r,r (reverse; exact byte pattern check)
    iced_x86::Mnemonic::Lea
        if !no_movlea && ins.op_count() == 2
            && ins.op0_kind() == iced_x86::OpKind::Register
            && ins.op1_kind() == iced_x86::OpKind::Memory
            && ins.memory_base() == ins.op0_register()
            && ins.memory_index() == iced_x86::Register::None
            && ins.memory_displacement64() == 0 =>
    {
        if let (Some(d), Some(s)) =
            (reg_code3(ins.op0_register()), reg_code3(ins.memory_base()))
        {
            let (d3, s3) = (d & 7, s & 7);
            let oi = op_index(b, bitness);
            if b[oi] == 0x8D && b[oi + 1] == (((d3 << 3) | s3) as u8)
                && rng.gen_bool(0.5)
            {
                let mut nv = b.to_vec();
                if bitness == 64 && b[0] & 0xF0 == 0x40 { swap_rex_rb(&mut nv); }
                nv[oi] = 0x89;
                nv[oi + 1] = (0xC0u32 | (s3 << 3) | d3) as u8;
                v = Some(nv);
            }
        }
    }
    // jmp short +0 -> 66 90 (skip-ahead nop)
    iced_x86::Mnemonic::Jmp
        if !no_jmp0 && ins.op_count() == 1
            && (ins.op0_kind() == iced_x86::OpKind::NearBranch16
                || ins.op0_kind() == iced_x86::OpKind::NearBranch32)
            && ins.near_branch_target() == ins.next_ip() =>
    {
        if b == [0xEB, 0x00] && rng.gen_bool(0.5) {
            v = Some(vec![0x66, 0x90]);
        }
    }
    _ => {}
}

    v
}

/// x64 mutation path: only instructions reachable by control-flow from a
/// .pdata function entry are candidates. Rust/LLVM and other toolchains embed
/// jump tables and other data inside executable sections; a whole-section
/// linear decode mutates those bytes and corrupts the binary (observed: the
/// Tauri pdfmaker app exited silently after --obfuscate-code). BFS from each
/// function's entry, following only direct branches within the function,
/// guarantees data islands are never touched.
fn mutate_reachable(pe: &mut PEFile, reloc_conflict: &dyn Fn(u32, u32) -> bool) -> usize {
    let mut rng = crate::obf_rng::rng();
    let mut total = 0usize;
    let opt = pe.pe_header_offset + 4 + 20;
    let dd_base = pe.pe_header_offset + 24 + 112; // PE32+
    let mut pdata: Vec<(u32, u32)> = Vec::new();
    if dd_base + 8 <= pe.data.len() {
        let prva = u32::from_le_bytes(pe.data[dd_base + 3 * 8..dd_base + 3 * 8 + 4].try_into().unwrap());
        let psz = u32::from_le_bytes(pe.data[dd_base + 3 * 8 + 4..dd_base + 3 * 8 + 8].try_into().unwrap());
        if prva != 0 && psz >= 12 && psz % 12 == 0 {
            if let Some(poff) = rva_to_file_offset(pe, prva) {
                let n = (psz / 12) as usize;
                for i in 0..n {
                    let e = poff + i * 12;
                    if e + 12 > pe.data.len() { break }
                    let begin = u32::from_le_bytes(pe.data[e..e + 4].try_into().unwrap());
                    let end = u32::from_le_bytes(pe.data[e + 4..e + 8].try_into().unwrap());
                    if end > begin && end - begin <= 0x200000 {
                        pdata.push((begin, end));
                    }
                }
            }
        }
    }
    if pdata.is_empty() { return usize::MAX } // signal: fall back to full scan

    for &(begin, end) in &pdata {
        let Some(mut fo) = rva_to_file_offset(pe, begin) else { continue };
        let mut visited: std::collections::HashSet<u32> = std::collections::HashSet::new();
        let mut work: Vec<u64> = vec![begin as u64];
        while let Some(va) = work.pop() {
            let va32 = va as u32;
            if va32 < begin || va32 >= end { continue }
            if !visited.insert(va32) { continue }
            let Some(off) = rva_to_file_offset(pe, va32) else { continue };
            fo = off;
            // decode one instruction from a private 16-byte window (max x64
            // instruction length is 15) so the &mut data borrow stays clean
            if fo + 16 > pe.data.len() { break }
            let window: [u8; 16] = pe.data[fo..fo + 16].try_into().unwrap();
            let mut decoder = iced_x86::Decoder::with_ip(64, &window, va, iced_x86::DecoderOptions::NONE);
            let ins = decoder.decode();
            if ins.is_invalid() { continue }
            let len = ins.len() as usize;
            if len == 0 || len > 15 || va32 + len as u32 > end { continue }
            if reloc_conflict(va32, len as u32) { continue }
            if let Some(nv) = try_mutate_insn(&ins, &window[..len], 64, &mut rng) {
                if nv.len() == len {
                    pe.data[fo..fo + len].copy_from_slice(&nv);
                    total += 1;
                }
            }
            // follow control flow
            match ins.flow_control() {
                iced_x86::FlowControl::Next => { work.push(va + len as u64); }
                iced_x86::FlowControl::ConditionalBranch => {
                    work.push(va + len as u64);
                    if ins.op0_kind() == iced_x86::OpKind::NearBranch32
                        || ins.op0_kind() == iced_x86::OpKind::NearBranch16 {
                        let t = ins.near_branch_target() as u32;
                        if t >= begin && t < end { work.push(t as u64); }
                    }
                }
                iced_x86::FlowControl::UnconditionalBranch => {
                    if ins.op0_kind() == iced_x86::OpKind::NearBranch32
                        || ins.op0_kind() == iced_x86::OpKind::NearBranch16 {
                        let t = ins.near_branch_target() as u32;
                        if t >= begin && t < end { work.push(t as u64); }
                    }
                }
                _ => {}
            }
        }
    }
    total
}

/// Mutation entry: reachable-code (pdata) on x64, whole-section scan on x86.
pub fn mutate_instructions(pe: &mut PEFile) -> usize {
    let opt = pe.pe_header_offset + 4 + 20;
    let bitness = if opt + 2 <= pe.data.len()
        && u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]) == 0x20B { 64 } else { 32 };
    if bitness == 64 {
        let mut reloc_ranges = collect_reloc_skip_ranges(pe);
        reloc_ranges.sort_unstable();
        let reloc_conflict = move |rva: u32, len: u32| -> bool {
            let i = reloc_ranges.partition_point(|&(s, _)| s < rva);
            if i < reloc_ranges.len() {
                let (s, l) = reloc_ranges[i];
                if rva < s + l && s < rva + len { return true }
            }
            if i > 0 {
                let (s, l) = reloc_ranges[i - 1];
                if rva < s + l && s < rva + len { return true }
            }
            false
        };
        let n = mutate_reachable(pe, &reloc_conflict);
        if n != usize::MAX { return n }
    }
    mutate_full_scan(pe)
}

fn mutate_full_scan(pe: &mut PEFile) -> usize {
    let mut rng = crate::obf_rng::rng();
    let mut total = 0usize;
    let off = |name: &str| std::env::var_os(name).is_some();
    let no_xorsub = off("EXEOBF_MUT_NO_XORSUB");
    let no_addsub0 = off("EXEOBF_MUT_NO_ADDSUB0");
    let no_shladd = off("EXEOBF_MUT_NO_SHLADD");
    let no_movlea = off("EXEOBF_MUT_NO_MOVLEA");
    let no_jmp0 = off("EXEOBF_MUT_NO_JMP0");
    let opt = pe.pe_header_offset + 4 + 20;
    let bitness = if opt + 2 <= pe.data.len()
        && u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]) == 0x20B { 64 } else { 32 };
    let mut reloc_ranges = collect_reloc_skip_ranges(pe);
    reloc_ranges.sort_unstable();
    // sorted-range overlap test (binary search): the linear scan made large
    // binaries quadratic - thousands of reloc ranges x millions of
    // instructions never finished on a 128 MB image
    let reloc_conflict = |rva: u32, len: u32| -> bool {
        let i = reloc_ranges.partition_point(|&(s, _)| s < rva);
        if i < reloc_ranges.len() {
            let (s, l) = reloc_ranges[i];
            if rva < s + l && s < rva + len { return true }
        }
        if i > 0 {
            let (s, l) = reloc_ranges[i - 1];
            if rva < s + l && s < rva + len { return true }
        }
        false
    };
    // Only scan RX code sections: injected protection stubs (.aphx / .psx32 /
    // .gad32 / .at32) are RWX and carry encrypted data tables after their code;
    // a blind linear sweep decodes those table bytes as instructions and
    // corrupts the stub (observed: ~15% of x86 PyInstaller max-protection runs).
    let section_list: Vec<(u32, u32, u32)> = pe.sections.iter()
        .filter(|s| s.characteristics & 0x2000_0000 != 0 && s.characteristics & 0x8000_0000 == 0)
        .map(|s| (s.raw_address, s.raw_size, s.virtual_address))
        .collect();
    for (raw_address, raw_size, sec_va) in section_list {
        let start = raw_address as usize;
        let end = (start + raw_size as usize).min(pe.data.len());
        if end <= start { continue }
        struct Site { off: usize, len: usize, rewrite: Vec<u8> }
        let mut sites: Vec<Site> = Vec::new();
        {
            let code = &pe.data[start..end];
            let mut decoder = iced_x86::Decoder::with_ip(
                bitness, code, sec_va as u64, iced_x86::DecoderOptions::NONE);
            while decoder.can_decode() {
                let ins = decoder.decode();
                if ins.is_invalid() { continue }
                let ip_off = ins.ip() as usize - sec_va as usize;
                let len = ins.len();
                if len == 0 || ip_off + len > code.len() { continue }
                if reloc_conflict(sec_va + ip_off as u32, len as u32) { continue }
                let b = &code[ip_off..ip_off + len];
                let mut v: Option<Vec<u8>> = None;

                match ins.mnemonic() {
                    // xor r,r <-> sub r,r (register zeroing idiom only)
                    iced_x86::Mnemonic::Xor | iced_x86::Mnemonic::Sub
                        if !no_xorsub && ins.op_count() == 2
                            && ins.op0_kind() == iced_x86::OpKind::Register
                            && ins.op1_kind() == iced_x86::OpKind::Register
                            && ins.op0_register() == ins.op1_register() =>
                    {
                        let oi = op_index(b, bitness);
                        let alt = match b[oi] {
                            0x30 => 0x28, 0x31 => 0x29, 0x32 => 0x2A, 0x33 => 0x2B,
                            0x28 => 0x30, 0x29 => 0x31, 0x2A => 0x32, 0x2B => 0x33,
                            _ => 0,
                        };
                        if alt != 0 && rng.gen_bool(0.5) {
                            let mut nv = b.to_vec();
                            nv[oi] = alt;
                            v = Some(nv);
                        }
                    }
                    // add r,0 <-> sub r,0 (83 /0 ib <-> 83 /5 ib, 81 forms too)
                    iced_x86::Mnemonic::Add | iced_x86::Mnemonic::Sub
                        if !no_addsub0 && ins.op_count() == 2
                            && ins.op0_kind() == iced_x86::OpKind::Register
                            && ins.op1_kind() == iced_x86::OpKind::Immediate32
                            && ins.immediate(1) == 0 =>
                    {
                        let oi = op_index(b, bitness);
                        if b[oi] == 0x83 || b[oi] == 0x81 {
                            let mi = oi + 1;
                            let field = (b[mi] >> 3) & 7;
                            let nf = match (ins.mnemonic(), field) {
                                (iced_x86::Mnemonic::Add, 0) => 5,
                                (iced_x86::Mnemonic::Sub, 5) => 0,
                                _ => 8,
                            };
                            if nf != 8 && rng.gen_bool(0.5) {
                                let mut nv = b.to_vec();
                                nv[mi] = (nv[mi] & 0xC7) | (nf << 3);
                                v = Some(nv);
                            }
                        }
                    }
                    // shl r,1 -> add r,r (D1 /4 register form, same length)
                    iced_x86::Mnemonic::Shl
                        if !no_shladd && ins.op_count() == 2
                            && ins.op0_kind() == iced_x86::OpKind::Register
                            && ins.op1_kind() == iced_x86::OpKind::Immediate8
                            && ins.immediate(1) == 1 =>
                    {
                        let oi = op_index(b, bitness);
                        let mi = oi + 1;
                        if b[oi] == 0xD1 && b[mi] & 0xC0 == 0xC0 && rng.gen_bool(0.5) {
                            // D1 /4 is a group encoding: the modrm REG field
                            // holds the /4 opcode extension, and the TARGET
                            // register is the RM field (bits 0-2, REX.B).
                            // (The first revision read the reg field, turning
                            // every shl r,1 into add rsp,rsp.)
                            let s = b[mi] & 7;
                            let mut nv = b.to_vec();
                            nv[oi] = 0x01;
                            nv[mi] = 0xC0 | (s << 3) | s;
                            // add r,r needs REX.R to match REX.B for r8-r15
                            // (the original shl could not use REX.R: it would
                            // select the undefined /12 group extension)
                            if bitness == 64 && b[0] & 0xF0 == 0x40 && b[0] & 0x01 != 0 {
                                nv[0] |= 0x04;
                            }
                            v = Some(nv);
                        }
                    }
                    // mov r,r -> lea r,[r] (89 /r -> 8D modrm(00,d,s); no
                    // SIB/disp allowed, so base not rsp/rbp/r12/r13)
                    iced_x86::Mnemonic::Mov
                        if !no_movlea && ins.op_count() == 2
                            && ins.op0_kind() == iced_x86::OpKind::Register
                            && ins.op1_kind() == iced_x86::OpKind::Register =>
                    {
                        if let (Some(d), Some(s)) =
                            (reg_code3(ins.op0_register()), reg_code3(ins.op1_register()))
                        {
                            let (d3, s3) = (d & 7, s & 7);
                            let oi = op_index(b, bitness);
                            if s3 != 4 && s3 != 5 && b[oi] == 0x89 && rng.gen_bool(0.5) {
                                let mut nv = b.to_vec();
                                if bitness == 64 && b[0] & 0xF0 == 0x40 { swap_rex_rb(&mut nv); }
                                nv[oi] = 0x8D;
                                nv[oi + 1] = ((d3 << 3) | s3) as u8;
                                v = Some(nv);
                            }
                        }
                    }
                    // lea r,[r] -> mov r,r (reverse; exact byte pattern check)
                    iced_x86::Mnemonic::Lea
                        if !no_movlea && ins.op_count() == 2
                            && ins.op0_kind() == iced_x86::OpKind::Register
                            && ins.op1_kind() == iced_x86::OpKind::Memory
                            && ins.memory_base() == ins.op0_register()
                            && ins.memory_index() == iced_x86::Register::None
                            && ins.memory_displacement64() == 0 =>
                    {
                        if let (Some(d), Some(s)) =
                            (reg_code3(ins.op0_register()), reg_code3(ins.memory_base()))
                        {
                            let (d3, s3) = (d & 7, s & 7);
                            let oi = op_index(b, bitness);
                            if b[oi] == 0x8D && b[oi + 1] == (((d3 << 3) | s3) as u8)
                                && rng.gen_bool(0.5)
                            {
                                let mut nv = b.to_vec();
                                if bitness == 64 && b[0] & 0xF0 == 0x40 { swap_rex_rb(&mut nv); }
                                nv[oi] = 0x89;
                                nv[oi + 1] = (0xC0u32 | (s3 << 3) | d3) as u8;
                                v = Some(nv);
                            }
                        }
                    }
                    // jmp short +0 -> 66 90 (skip-ahead nop)
                    iced_x86::Mnemonic::Jmp
                        if !no_jmp0 && ins.op_count() == 1
                            && (ins.op0_kind() == iced_x86::OpKind::NearBranch16
                                || ins.op0_kind() == iced_x86::OpKind::NearBranch32)
                            && ins.near_branch_target() == ins.next_ip() =>
                    {
                        if b == [0xEB, 0x00] && rng.gen_bool(0.5) {
                            v = Some(vec![0x66, 0x90]);
                        }
                    }
                    _ => {}
                }

                if let Some(nv) = v {
                    if nv.len() == len {
                        sites.push(Site { off: ip_off, len, rewrite: nv });
                    }
                }
            }
        }
        for s in &sites {
            let at = start + s.off;
            pe.data[at..at + s.len].copy_from_slice(&s.rewrite);
            total += 1;
        }
    }
    total
}

// ---------------------------------------------------------------------------
// Anti-tamper self-hash
// ---------------------------------------------------------------------------

/// Parse the base-relocation directory and return the (rva, len) ranges the
/// loader patches at load time (DIR64 = 8 bytes, HIGHLOW = 4, others = 2).
/// The loader also snaps DELAY-load import IAT slots; walk the delay-import
/// directory (data dir 13) and collect its slots.
fn collect_delay_iat_skip_ranges(pe: &PEFile, out: &mut Vec<(u32, u32)>) {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let is64 = magic == 0x20B;
    let tsz = if is64 { 8u32 } else { 4 };
    let dd_base = opt + if is64 { 112 } else { 96 };
    let dir_rva = le_u32(data, dd_base + 13 * 8);
    if dir_rva == 0 { return }
    let Some(mut d0) = rva_to_file_offset(pe, dir_rva) else { return };
    loop {
        if d0 + 32 > data.len() { break }
        let name_rva = le_u32(data, d0 + 4);
        let diat = le_u32(data, d0 + 12);
        let dint = le_u32(data, d0 + 16);
        if name_rva == 0 && diat == 0 { break }
        if diat != 0 {
            let lookup = if dint != 0 { dint } else { diat };
            if let Some(mut l) = rva_to_file_offset(pe, lookup) {
                let mut n = 0u32;
                loop {
                    if l + tsz as usize > data.len() { break }
                    let v = if is64 {
                        u64::from_le_bytes(data[l..l + 8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(data[l..l + 4].try_into().unwrap()) as u64
                    };
                    if v == 0 { break }
                    n += 1;
                    l += tsz as usize;
                    if n > 16384 { break }
                }
                for k in 0..n {
                    out.push((diat + k * tsz, tsz));
                }
            }
        }
        d0 += 32;
    }
}

/// (rva, 4) of the TLS directory's AddressOfIndex field, when the field is
/// not inside an executable stub section (the loader overwrites it at startup).
fn collect_tls_index_skip(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return Vec::new() }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    let tls_rva = le_u32(data, dd_base + 9 * 8);
    if tls_rva == 0 { return Vec::new() }
    let exec = |rva: u32| -> bool {
        pe.sections.iter().any(|s| {
            s.characteristics & 0x2000_0000 != 0
                && rva >= s.virtual_address
                && rva < s.virtual_address + s.virtual_size.max(s.raw_size)
        })
    };
    if exec(tls_rva) { return Vec::new() }
    let mut out = vec![(tls_rva + 16, 4)];
    // The field above is the POINTER; the loader also writes the process TLS
    // index VALUE into the location it points at (typically a u32 in .data),
    // which is hashed by data coverage - skip it too.
    let index_va = if magic == 0x20B {
        le_u64(data, dd_base + 9 * 8 + 16)
    } else {
        le_u32(data, dd_base + 9 * 8 + 16) as u64
    };
    let image_base = if magic == 0x20B {
        le_u64(data, opt + 24)
    } else {
        le_u32(data, opt + 28) as u64
    };
    if index_va != 0 && index_va >= image_base {
        let index_rva = (index_va - image_base) as u32;
        if !exec(index_rva) {
            out.push((index_rva, 4));
        }
    }
    out
}

/// (rva, size) of the load-configuration directory when it is not inside an
/// executable stub section. The Windows 11 loader writes into late
/// load-config fields at startup (observed: GuardXFGTableDispatchFunction
/// Pointer on XFG-enabled MSVC binaries, 8 bytes at cfg+0x170, mismatching
/// the anti-tamper hash on every legitimate launch), so the whole directory
/// is excluded from the hashed set. Trade-off: tampering with the CFG policy
/// itself (GuardFlags/CF tables) is no longer detected by the self-hash.
fn collect_load_config_skip(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return Vec::new() }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    if dd_base + 11 * 8 > data.len() { return Vec::new() }
    let cfg_rva = le_u32(data, dd_base + 10 * 8);
    let cfg_size = le_u32(data, dd_base + 10 * 8 + 4);
    if cfg_rva == 0 || cfg_size == 0 { return Vec::new() }
    let exec = |rva: u32| -> bool {
        pe.sections.iter().any(|s| {
            s.characteristics & 0x2000_0000 != 0
                && rva >= s.virtual_address
                && rva < s.virtual_address + s.virtual_size.max(s.raw_size)
        })
    };
    if exec(cfg_rva) { return Vec::new() }
    vec![(cfg_rva, cfg_size)]
}

fn collect_reloc_skip_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let mut ranges = Vec::new();
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    ranges.extend(collect_iat_skip_ranges(pe));
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    let reloc_rva = le_u32(data, dd_base + 5 * 8);
    let reloc_size = le_u32(data, dd_base + 5 * 8 + 4);
    if reloc_rva == 0 || reloc_size == 0 { return ranges }
    let Some(mut off) = rva_to_file_offset(pe, reloc_rva) else { return ranges };
    let end = off + reloc_size as usize;
    // generous block bound: truncating the walk would drop relocation skips
    // from the anti-tamper hash exclusion and every unskipped loader-patched
    // page would fail the runtime self-check (a 44 MB binary already has
    // ~750 blocks; the old 4096 cap was a latent crash for big images)
    let max_blocks = reloc_size / 8 + 16;
    let mut guard = 0usize;
    while off + 8 <= data.len() && off + 8 <= end && guard < max_blocks as usize {
        guard += 1;
        let page_rva = le_u32(data, off);
        let block_size = le_u32(data, off + 4) as usize;
        if block_size < 8 || off + block_size > data.len() { break }
        if page_rva == 0 { break }
        let count = (block_size - 8) / 2;
        for k in 0..count {
            let e = u16::from_le_bytes([data[off + 8 + k * 2], data[off + 9 + k * 2]]);
            let ty = e >> 12;
            if ty == 0 { continue }
            let sz = match ty { 0xA => 8u32, 0x3 => 4, _ => 2 };
            let rva = page_rva + (e & 0x0FFF) as u32;
            ranges.push((rva, sz));
        }
        off += block_size;
    }
    ranges
}


/// The loader snaps every import IAT slot (writes the resolved address over
/// the on-disk thunk) BEFORE the entry chain runs, but the anti-tamper
/// expected hash is computed over the FILE bytes. IAT slots land in
/// non-executable data sections as often as at the end of .text, and both
/// are hashed now - any unskipped slot would mismatch on every legitimate
/// launch. Skip every FirstThunk slot regardless of section characteristics
/// (subtract_skips drops the ones outside the hashed sections).
fn collect_iat_skip_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    collect_delay_iat_skip_ranges(pe, &mut out);
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    if opt + 2 > data.len() { return out }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let is64 = magic == 0x20B;
    let tsz = if is64 { 8u32 } else { 4 };
    let dd_base = opt + if is64 { 112 } else { 96 };
    let imp_rva = le_u32(data, dd_base + 8);
    if imp_rva == 0 { return out }
    let Some(mut d0) = rva_to_file_offset(pe, imp_rva) else { return out };
    loop {
        if d0 + 20 > data.len() { break }
        let oft = le_u32(data, d0);
        let ft = le_u32(data, d0 + 16);
        let name_rva = le_u32(data, d0 + 12);
        if oft == 0 && name_rva == 0 && ft == 0 { break }
        if ft != 0 {
            // walk the parallel lookup table to count the slots
            let lookup = if oft != 0 { oft } else { ft };
            if let Some(mut l) = rva_to_file_offset(pe, lookup) {
                let mut n = 0u32;
                loop {
                    if l + tsz as usize > data.len() { break }
                    let v = if is64 {
                        u64::from_le_bytes(data[l..l + 8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(data[l..l + 4].try_into().unwrap()) as u64
                    };
                    if v == 0 { break }
                    n += 1;
                    l += tsz as usize;
                    if n > 16384 { break }
                }
                for i in 0..n {
                    out.push((ft + i * tsz, tsz));
                }
            }
        }
        d0 += 20;
    }
    out
}

/// Subtract skip ranges from a section range, returning sorted hash ranges.
fn subtract_skips(va: u32, size: u32, skips: &[(u32, u32)]) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let mut cursor = va;
    let end = va + size;
    let mut ordered: Vec<(u32, u32)> = skips.iter()
        .filter(|&&(r, _)| r >= va && r < end)
        .copied().collect();
    ordered.sort_unstable();
    for (r, l) in ordered {
        let r_end = (r + l).min(end);
        if r > cursor { out.push((cursor, r - cursor)); }
        cursor = cursor.max(r_end);
    }
    if cursor < end { out.push((cursor, end - cursor)); }
    out
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Add a startup self-hash over all executable sections (skipping base-reloc
/// patched offsets so ASLR rebasing does not false-positive). On mismatch the
/// process crashes deliberately. The stub and its data live outside the hashed
/// sections, so the check never references itself.
pub fn add_anti_tamper(pe: &mut PEFile) -> Result<()> {
    add_anti_tamper_skips(pe, &[])
}

/// `extra_skips`: (rva, len) ranges other transforms mutate at runtime
/// (protect-strings decrypts strings in place) - excluded from the hash.
/// Range selection shared by the x64 and x86 anti-tamper stubs: every
/// executable section plus read-only initialized-data sections, minus the
/// runtime-mutated skip ranges (relocs, IATs, TLS index, load-config late
/// fields, protect-string ranges, the .fcry/.aphx stub sections).
pub fn collect_hash_ranges(pe: &mut PEFile, extra_skips: &[(u32, u32)]) -> Result<(Vec<(u32, u32)>, usize)> {
    resync_sections(pe);
    let mut skips = collect_reloc_skip_ranges(pe);
    skips.extend(extra_skips.iter().copied());
    // the loader writes the process TLS index into the TLS directory's
    // AddressOfIndex field at startup
    skips.extend(collect_tls_index_skip(pe));
    // the loader writes late load-config fields (XFG dispatch pointers) at
    // startup on CFG-enabled binaries
    skips.extend(collect_load_config_skip(pe));
    let mut hash_ranges: Vec<(u32, u32)> = Vec::new();
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 == 0 { continue }
        // The .fcry stub section is mutated at runtime when the function
        // decryptor is a TLS callback: the stub sets its once-flag and the
        // loader writes the TLS slot index into the rebuilt TLS directory's
        // AddressOfIndex - both live inside this section. Hashing it would
        // mismatch on every legitimate launch, so it is excluded.
        if s.name.trim_end_matches('\x00') == crate::pe_injector::protection_section_name(".fcry") { continue }
        // Same for the api-hash resolver stub (.aphx): the TLS/entry resolver
        // mutates it at runtime (state cell, decrypted-then-zeroed names), so
        // hashing that section would mismatch on every legitimate launch.
        if s.name.trim_end_matches('\x00') == crate::pe_injector::protection_section_name(".aphx") { continue }
        let raw_size = s.raw_size;
        if raw_size == 0 { continue }
        hash_ranges.extend(subtract_skips(s.virtual_address, raw_size, &skips));
    }
    // data coverage: initialized-data sections without EXECUTE, WRITE, or
    // DISCARDABLE (.reloc is loader-rewritten under ASLR; writable .data is
    // legitimately mutated at runtime by TLS callbacks / loader quirks and
    // therefore cannot be hashed without false positives).
    // AT_EXTRA_SKIPS_FILE: debug knob - text file, one "hexrva hexlen" per
    // line, merged into the skip set (runtime-bisect helper).
    if let Some(p) = std::env::var_os("AT_EXTRA_SKIPS_FILE") {
        if let Ok(txt) = std::fs::read_to_string(&p) {
            for line in txt.lines() {
                let mut it = line.split_whitespace();
                if let (Some(a), Some(l)) = (it.next(), it.next()) {
                    if let (Ok(a), Ok(l)) = (u32::from_str_radix(a, 16), u32::from_str_radix(l, 16)) {
                        skips.push((a, l));
                    }
                }
            }
        }
    }
    let data_only: Option<String> = std::env::var("AT_DATA_ONLY").ok().filter(|s| !s.is_empty());
    for s in &pe.sections {
        if std::env::var_os("AT_NO_DATA").is_some() { break; }
        if s.characteristics & 0x2000_0000 != 0 { continue }
        if s.characteristics & 0x40 == 0 { continue }
        if s.characteristics & 0x8000_0000 != 0 { continue }
        if s.characteristics & 0x0200_0000 != 0 { continue }
        if s.raw_size == 0 { continue }
        if let Some(only) = &data_only {
            if s.name.trim_end_matches('\x00') != only.trim() { continue; }
        }
        hash_ranges.extend(subtract_skips(s.virtual_address, s.raw_size, &skips));
    }
    if hash_ranges.is_empty() {
        anyhow::bail!("no executable section to hash");
    }
    Ok((hash_ranges, skips.len()))
}

pub fn add_anti_tamper_skips(pe: &mut PEFile, extra_skips: &[(u32, u32)]) -> Result<()> {
    let (hash_ranges, n_skips) = collect_hash_ranges(pe, extra_skips)?;    let mut rng_v = crate::obf_rng::rng();
    let variant = match rng_v.gen_range(0..3u8) {
        0 => TamperHash::Fnv1a,
        1 => TamperHash::Fnv1,
        _ => TamperHash::Djb2a,
    };
    if std::env::var_os("AT_RANGE_HASHES").is_some() {
        let mut hh = variant.seed();
        for &(rva, len) in &hash_ranges {
            let Some(off) = rva_to_file_offset(pe, rva) else { continue; };
            if off + len as usize > pe.data.len() { continue; }
            let h0 = hh;
            hh = variant.fold(h0, &pe.data[off..off + len as usize]);
            eprintln!("[ath] {rva:#x} {len:#x} {h0:#018x}->{hh:#018x}");
        }
    }
    let predicted = predict_next_section_rva(pe)
        .ok_or_else(|| anyhow::anyhow!("cannot predict stub section RVA"))?;
    let mut injector = PEInjector::new(pe.data.clone())?;
    let original_entry = injector.get_entry_point()?;
    anyhow::ensure!(original_entry != 0,
        "anti-tamper requires a non-zero entry point (image chains the self-check stub to RVA 0 otherwise)");
    // placeholder expected: the real value is computed over the SERIALIZED
    // image below and patched in - the injector's writer (and the later
    // PEFile::write) may normalize section bytes, so hashing the pre-inject
    // pe.data baked a stale constant (observed: MSVC/CFG binaries with api-
    // hash mismatched on every legitimate launch).
    let (stub, expected_off) = build_anti_tamper_stub(&hash_ranges, 0, original_entry, predicted, variant);
    let stub_rva = injector.add_section(".atp", stub, 0x6000_0020)?;
    anyhow::ensure!(stub_rva == predicted, "stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
    injector.set_entry_point(stub_rva)?;
    pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data

    // compute the expected hash over the bytes that actually ship: serialize
    // once with the placeholder and fold the hash ranges over that layout
    let check = pe.write();
    let mut expected = variant.seed();
    for &(rva, len) in &hash_ranges {
        let Some(off) = rva_to_file_offset(pe, rva) else { continue; };
        if off + len as usize > check.len() { continue; }
        expected = variant.fold(expected, &check[off..off + len as usize]);
    }
    // patch the placeholder inside the .atp stub (in place in pe.data)
    let Some(stub_patch_off) = rva_to_file_offset(pe, stub_rva + expected_off as u32) else {
        anyhow::bail!("cannot map stub expected-hash offset");
    };
    pe.data[stub_patch_off..stub_patch_off + 8].copy_from_slice(&expected.to_le_bytes());
    if std::env::var_os("AT_RANGES").is_some() { eprintln!("[at] expected(written)={expected:#018x}"); }

    println!("  [✓] Anti-tamper: {} over {} ranges ({} reloc-patched offsets skipped)",
             match variant { TamperHash::Fnv1a => "FNV-1a-64", TamperHash::Fnv1 => "FNV-1-64", TamperHash::Djb2a => "djb2a-64" },
             hash_ranges.len(), n_skips);
    println!("  [✓] Self-check stub at RVA 0x{:08X} (any code patch → crash at startup)", stub_rva);
    Ok(())
}

/// Stub: hash the range table (FNV-1a-64) and compare against the expected
/// value appended after the table; mismatch → stack corruption + int3.
/// Per-build hash-variant selection: same loop shape, different
/// seed/prime/order - a signature for one variant does not match another.
#[derive(Clone, Copy, PartialEq)]
pub enum TamperHash {
    Fnv1a, // h ^= b; h *= 0x100000001b3
    Fnv1,  // h *= 0x100000001b3; h ^= b
    Djb2a, // h *= 33; h ^= b
}

impl TamperHash {
    fn seed(self) -> u64 {
        match self { TamperHash::Fnv1a | TamperHash::Fnv1 => 0xcbf29ce484222325, TamperHash::Djb2a => 5381 }
    }
    fn prime(self) -> u64 {
        match self { TamperHash::Fnv1a | TamperHash::Fnv1 => 0x100000001b3, TamperHash::Djb2a => 33 }
    }
    fn xor_first(self) -> bool {
        matches!(self, TamperHash::Fnv1a)
    }
    /// fold bytes into a running hash (the stub chains ranges without reseeding)
    pub fn fold(self, mut h: u64, bytes: &[u8]) -> u64 {
        for &b in bytes {
            if self.xor_first() {
                h ^= b as u64;
                h = h.wrapping_mul(self.prime());
            } else {
                h = h.wrapping_mul(self.prime());
                h ^= b as u64;
            }
        }
        h
    }
}

fn build_anti_tamper_stub(ranges: &[(u32, u32)], expected: u64, original_entry_rva: u32, stub_rva: u32, variant: TamperHash) -> (Vec<u8>, usize) {
    let mut c: Vec<u8> = Vec::with_capacity(64 + ranges.len() * 8 + 16);
    c.extend_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x56, 0x57]); // push rax rcx rdx rbx rsi rdi
    // rsi = rip-relative lea of the table, copied to rbx as the FIXED anchor
    // (rsi advances per entry); each range is hashed at
    // [rbx + rva - table_pos] — no image base (PEB.ImageBase is the host
    // EXE's base for a DLL, not this image's).
    // rdi = hash accumulator
    c.push(0x48); c.push(0x8D); c.push(0x35);
    let lea_disp_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x89, 0xF3]);       // mov rbx, rsi (table anchor)
    // mov rdi, seed (per-variant)
    c.extend_from_slice(&[0x48, 0xBF]);
    c.extend_from_slice(&variant.seed().to_le_bytes());

    // outer loop over (rva,len) entries; rva==0 terminates
    let outer = c.len();
    c.extend_from_slice(&[0x8B, 0x06]);             // mov eax, [rsi]
    c.extend_from_slice(&[0x85, 0xC0]);             // test eax, eax
    c.push(0x74); let jz_done = c.len(); c.push(0); // jz done
    // ptr = rbx + rva - table_pos (anchor-relative); len = [rsi+4]
    c.push(0x48); c.push(0x8D); c.push(0x94); c.push(0x03); // lea rdx, [rbx+rax+disp32]
    let ptr_lea_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x8B, 0x4E, 0x04]);       // mov ecx, [rsi+4]
    c.extend_from_slice(&[0x48, 0x83, 0xC6, 0x08]); // add rsi, 8
    // inner: hash byte
    let inner = c.len();
    c.extend_from_slice(&[0x0F, 0xB6, 0x02]);       // movzx eax, byte [rdx]
    if variant.xor_first() {
        // FNV-1a: xor with the byte, then multiply (rax reused for the prime)
        c.extend_from_slice(&[0x48, 0x31, 0xC7]);   // xor rdi, rax
        c.extend_from_slice(&[0x48, 0xB8]);         // mov rax, prime
        c.extend_from_slice(&variant.prime().to_le_bytes());
        c.extend_from_slice(&[0x48, 0x0F, 0xAF, 0xF8]); // imul rdi, rax
    } else {
        // mul-first: keep the byte in rax, prime in r8, then xor the byte
        c.extend_from_slice(&[0x49, 0xB8]);         // mov r8, prime
        c.extend_from_slice(&variant.prime().to_le_bytes());
        c.extend_from_slice(&[0x49, 0x0F, 0xAF, 0xF8]); // imul rdi, r8
        c.extend_from_slice(&[0x48, 0x31, 0xC7]);   // xor rdi, rax
    }
    c.extend_from_slice(&[0x48, 0xFF, 0xC2]);       // inc rdx
    c.extend_from_slice(&[0xFF, 0xC9]);             // dec ecx
    let back = (inner as i64) - (c.len() as i64 + 2);
    c.push(0x75); c.push(back as u8);               // jnz inner
    let fwd = (outer as i64) - (c.len() as i64 + 2);
    c.push(0xEB); c.push(fwd as u8);                // jmp outer

    // done: compare with expected (appended after the table)
    let done = c.len();
    c[jz_done] = (done as i64 - (jz_done as i64 + 1)) as u8;
    c.push(0x48); c.push(0x81); c.push(0xFF);       // cmp rdi, imm32?? need imm64:
    // cmp rdi, imm64 has no encoding — load expected via rax:
    // (rewrite the last 3 bytes: pop them)
    c.truncate(c.len() - 3);
    c.extend_from_slice(&[0x48, 0xB8]);             // mov rax, expected
    let expected_off = c.len();
    c.extend_from_slice(&expected.to_le_bytes());
    c.extend_from_slice(&[0x48, 0x39, 0xC7]);       // cmp rdi, rax
    c.push(0x75); let jne_bad = c.len(); c.push(0); // jne bad (patched)
    // hash OK: restore regs and jump to the original entry
    c.extend_from_slice(&[0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58]);
    // jump to the original entry, RIP-relative (see the string stub)
    let tail_call = c.len();
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]);       // call +0
    c.extend_from_slice(&[0x41, 0x5A]);             // pop r10
    c.extend_from_slice(&[0x49, 0x81, 0xEA]);       // sub r10, stub_rva+tail_call+5
    c.extend_from_slice(&(stub_rva + tail_call as u32 + 5).to_le_bytes());
    c.extend_from_slice(&[0x49, 0x81, 0xC2]);       // add r10, original_entry
    c.extend_from_slice(&original_entry_rva.to_le_bytes());
    c.extend_from_slice(&[0x41, 0xFF, 0xE2]);       // jmp r10
    // bad: corrupt the stack and crash
    let bad = c.len();
    c[jne_bad] = (bad as i64 - (jne_bad as i64 + 1)) as u8;
    c.extend_from_slice(&[0x48, 0x31, 0xE4, 0xCC]); // xor rsp, rsp; int3

    // table + expected
    let table_at = c.len();
    let disp = (table_at as i64) - (lea_disp_at as i64 + 4);
    c[lea_disp_at..lea_disp_at + 4].copy_from_slice(&(disp as i32).to_le_bytes());
    let pdisp = -((stub_rva + table_at as u32) as i32);
    c[ptr_lea_at..ptr_lea_at + 4].copy_from_slice(&pdisp.to_le_bytes());
    for &(rva, len) in ranges {
        c.extend_from_slice(&rva.to_le_bytes());
        c.extend_from_slice(&len.to_le_bytes());
    }
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    (c, expected_off)
}

// ---------------------------------------------------------------------------
// Function + resource encryption (real code/IP protection)
// ---------------------------------------------------------------------------
//
// `--encrypt-functions` encrypts ENTIRE FUNCTIONS — located exactly via the
// exception directory (.pdata / data directory 3, an array of RUNTIME_FUNCTION
// begin/end pairs) — with the per-range LCG keystream. `--encrypt-resources`
// encrypts RT_RCDATA resource payloads (.rsrc type 10 — the custom data blobs
// where keys/config/templates live; manifest/icons/version are left alone
// because the loader and the shell read them from the file).
//
// Decryption runs BEFORE any application (and before CRT) code:
//   - when the image has no TLS callbacks, a plain entry stub decrypts
//     everything and jumps to the original entry (the protect-strings model);
//   - when TLS callbacks exist (MSVC CRT registers __dyn_tls_init), a TLS
//     callback of ours is registered FIRST in the callback array, so the
//     whole image is decrypted before the CRT's own callbacks execute. This
//     requires rebuilding the base-relocation directory (new VA fields: TLS
//     directory pointers + our callback-array slots) — .reloc is extended in
//     place, which is why it must be the last section by raw file offset.
//
// Bytes the loader patches via base relocations are skipped during both
// encryption and decryption, so ASLR rebasing stays consistent.

/// Re-parse the section table from the image bytes and replace `pe.sections`.
/// Every injector write invalidates the parsed list; callers that run after
/// another transform added sections MUST resync before using section info.
pub fn resync_sections(pe: &mut PEFile) {
    use crate::advanced_obfuscator::SectionInfo;
    let coff = pe.pe_header_offset + 4;
    if coff + 20 > pe.data.len() { return }
    let nsec = u16::from_le_bytes([pe.data[coff + 2], pe.data[coff + 3]]) as usize;
    let optsz = u16::from_le_bytes([pe.data[coff + 16], pe.data[coff + 17]]) as usize;
    let so = pe.pe_header_offset + 24 + optsz;
    let mut out = Vec::with_capacity(nsec);
    for k in 0..nsec {
        let o = so + k * 40;
        if o + 40 > pe.data.len() { break }
        let name_bytes = &pe.data[o..o + 8];
        let name = String::from_utf8_lossy(name_bytes).trim_end_matches('\0').to_string();
        out.push(SectionInfo {
            name,
            virtual_size: u32::from_le_bytes(pe.data[o + 8..o + 12].try_into().unwrap()),
            virtual_address: u32::from_le_bytes(pe.data[o + 12..o + 16].try_into().unwrap()),
            raw_size: u32::from_le_bytes(pe.data[o + 16..o + 20].try_into().unwrap()),
            raw_address: u32::from_le_bytes(pe.data[o + 20..o + 24].try_into().unwrap()),
            characteristics: u32::from_le_bytes(pe.data[o + 36..o + 40].try_into().unwrap()),
            header_offset: o,
        });
    }
    pe.sections = out;
}

/// Parse the exception directory (.pdata) into sorted, reloc-aware function
/// ranges. Returns (function_count, merged_ranges).
pub fn plan_function_ranges(pe: &PEFile) -> Result<(usize, Vec<(u32, u32)>)> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    let machine = u16::from_le_bytes([pe.data[pe.pe_header_offset + 4], pe.data[pe.pe_header_offset + 5]]);
    if magic != 0x20B || machine != 0x8664 {
        anyhow::bail!("function encryption requires an x86-64 image (PE32+ with Machine=AMD64)");
    }
    let dd_base = opt + 112;
    let pdata_rva = le_u32(data, dd_base + 3 * 8);
    let pdata_size = le_u32(data, dd_base + 3 * 8 + 4);
    if pdata_rva == 0 || pdata_size == 0 {
        anyhow::bail!("no exception directory (.pdata) — cannot locate functions");
    }
    let Some(pdata_off) = rva_to_file_offset(pe, pdata_rva) else {
        anyhow::bail!("exception directory outside image")
    };
    let count = (pdata_size / 12) as usize;
    let skips = collect_reloc_skip_ranges(pe);

    let exec_span = |rva: u32| -> Option<(u32, u32)> {
        for s in &pe.sections {
            if s.characteristics & 0x2000_0000 == 0 { continue }
            let span = s.raw_size;
            if rva >= s.virtual_address && rva < s.virtual_address + span {
                return Some((s.virtual_address, span));
            }
        }
        None
    };

    let mut raw_ranges: Vec<(u32, u32)> = Vec::new();
    let mut nfuncs = 0usize;
    for i in 0..count {
        let e = pdata_off + i * 12;
        if e + 12 > data.len() { break }
        let begin = le_u32(data, e);
        let end = le_u32(data, e + 4);
        if begin == 0 || end <= begin || end - begin > 0x100_000 { continue }
        if exec_span(begin).is_none() { continue }
        nfuncs += 1;
        raw_ranges.extend(subtract_skips(begin, end - begin, &skips));
    }
    // merge overlaps (adjacent pdata entries may share tail/head padding)
    raw_ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(raw_ranges.len());
    for &(r, l) in &raw_ranges {
        if let Some(last) = merged.last_mut() {
            if r <= last.0 + last.1 {
                let new_end = (r + l).max(last.0 + last.1);
                last.1 = new_end - last.0;
                continue;
            }
        }
        merged.push((r, l));
    }
    Ok((nfuncs, merged))
}

/// Walk .rsrc and collect the (data_rva, size) of every RT_RCDATA (type 10)
/// resource. Manifest (24)/icon/version/etc. are untouched.
fn plan_resource_ranges(pe: &PEFile) -> Result<Vec<(u32, u32)>> {
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    let dd_base = dd_base_of(data, opt);
    let rsrc_rva = le_u32(data, dd_base + 2 * 8);
    if rsrc_rva == 0 { return Ok(Vec::new()) }

    let mut out = Vec::new();
    // recursive walk: level 0 = type, 1 = name, 2 = language, 3 = data entry
    fn walk(pe: &PEFile, dir_rva: u32, level: u32, type_id: u32, out: &mut Vec<(u32, u32)>, depth: u32) {
        if depth > 4 { return }
        let Some(off) = rva_to_file_offset(pe, dir_rva) else { return };
        let d = &pe.data;
        if off + 16 > d.len() { return }
        let named = u16::from_le_bytes([d[off + 12], d[off + 13]]) as usize;
        let ids = u16::from_le_bytes([d[off + 14], d[off + 15]]) as usize;
        for i in 0..named + ids {
            let e = off + 16 + i * 8;
            if e + 8 > d.len() { return }
            let name = le_u32(d, e);
            let next = le_u32(d, e + 4);
            let is_name_string = name & 0x8000_0000 != 0;
            let id = name & 0x7FFF_FFFF;
            let is_dir = next & 0x8000_0000 != 0;
            let target = next & 0x7FFF_FFFF;
            if level == 0 {
                if is_name_string { continue }        // string-named types: skip
                // keep structural/shell-visible types plaintext: the manifest
                // (loader reads it at create-process time - encrypting breaks
                // SxS activation), the version block (embedded separately),
                // and ICON/CURSOR data - Explorer renders the file icon from
                // RT_ICON/RT_GROUP_ICON statically, so encrypting them makes
                // the app's icon disappear (the window icon still works since
                // the runtime decryptor restores the data before use)
                if matches!(id, 24 | 16 | 14 | 3 | 12 | 1) { continue }
            }
            if level < 2 {
                if is_dir { walk(pe, rsrc_base(pe) + target, level + 1, id, out, depth + 1); }
            } else if is_dir {
                walk(pe, rsrc_base(pe) + target, level + 1, id, out, depth + 1);
            } else {
                // data entry
                let Some(de) = rva_to_file_offset(pe, rsrc_base(pe) + target) else { continue };
                if de + 8 > d.len() { continue }
                let data_rva = le_u32(d, de);
                let size = le_u32(d, de + 4);
                if size >= 8 { out.push((data_rva, size)); }
            }
        }
    }
    fn rsrc_base(pe: &PEFile) -> u32 {
        let data = &pe.data;
        let opt = pe.pe_header_offset + 4 + 20;
        let dd_base = dd_base_of(data, opt);
        le_u32(data, dd_base + 2 * 8)
    }
    walk(pe, rsrc_rva, 0, 0, &mut out, 0);
    out.sort_unstable();
    out.dedup();
    Ok(out)
}

/// Encrypt functions and/or RT_RCDATA resources with the per-range LCG
/// keystream and install the pre-entry decryption stub (TLS callback when the
/// image has TLS callbacks, entry stub otherwise).
/// Result of whole-function/resource encryption, needed by the anti-tamper
/// step: which (rva, len) ranges were encrypted, the keystream parameters, and
/// whether decryption happens via a TLS callback (i.e. BEFORE the entry chain
/// reaches the anti-tamper stub).
pub struct FcryptResult {
    pub ranges: Vec<(u32, u32)>,
    pub key: u32,
    pub mul: u32,
    pub add: u32,
    pub tls_decryptor: bool,
}

/// Re-apply (or un-apply - XOR is symmetric) the fcrypt keystream to the
/// encrypted ranges. Used to hash the anti-tamper preimage when the decryptor
/// is a TLS callback: the runtime stub will see the ranges already decrypted.
pub fn fcrypt_apply(pe: &mut PEFile, fc: &FcryptResult) {
    for &(rva, len) in &fc.ranges {
        let Some(off) = rva_to_file_offset(pe, rva) else { continue };
        if off + len as usize > pe.data.len() { continue }
        let mut state = fc.key ^ rva;
        for i in 0..len as usize {
            let ks = ks_byte(&mut state, i as u32, fc.mul, fc.add);
            pe.data[off + i] ^= ks;
        }
    }
}

/// PE32 function-range planner: PE32 has no .pdata, so functions are
/// harvested as direct-call targets of a linear iced-x86 sweep over the
/// executable sections (the same discovery --hide-calls uses). Ranges are
/// [target, next_target) clipped to the section - with ENTRY-stub decryption
/// every encrypted byte is restored before any code runs, so approximate
/// ends are safe; the caller still subtracts relocation targets and gates on
/// the absence of TLS callbacks (those run before the entry chain).
fn plan_function_ranges_x86(pe: &PEFile) -> Result<(usize, Vec<(u32, u32)>)> {
    let mut exec: Vec<(usize, usize, usize)> = Vec::new(); // (va, end_va, raw)
    for s in &pe.sections {
        if s.characteristics & 0x2000_0000 == 0 { continue }
        exec.push((s.virtual_address as usize,
                   s.virtual_address as usize + s.virtual_size.max(s.raw_size) as usize,
                   s.raw_address as usize));
    }
    let mut targets: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
    for &(va, end_va, raw) in &exec {
        let end = end_va.min(pe.data.len() + (va - va)); // raw bounds below
        let raw_end = (raw + (end_va - va)).min(pe.data.len());
        if raw_end <= raw { continue }
        let code = &pe.data[raw..raw_end];
        let mut dec = iced_x86::Decoder::with_ip(32, code, va as u64, iced_x86::DecoderOptions::NONE);
        while dec.can_decode() {
            let ins = dec.decode();
            if ins.is_invalid() { continue }
            if (ins.mnemonic() == iced_x86::Mnemonic::Call || ins.mnemonic() == iced_x86::Mnemonic::Jmp)
                && ins.op0_kind() == iced_x86::OpKind::NearBranch32
            {
                let t = ins.near_branch_target() as usize;
                if exec.iter().any(|&(a, b, _)| t >= a && t < b) {
                    targets.insert(t);
                }
            }
        }
        let _ = end;
    }
    if targets.is_empty() { return Ok((0, Vec::new())) }
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let tv: Vec<usize> = targets.into_iter().collect();
    for (i, &t) in tv.iter().enumerate() {
        // end = next target in the same section, else the section end
        let sec_end = exec.iter().find(|&&(a, b, _)| t >= a && t < b).map(|&(_, b, _)| b).unwrap_or(t);
        let next = tv.get(i + 1).copied().filter(|&n| n <= sec_end).unwrap_or(sec_end);
        if next > t {
            ranges.push((t as u32, (next - t) as u32));
        }
    }
    Ok((ranges.len(), ranges))
}

pub fn encrypt_code_and_resources(pe: &mut PEFile, functions: bool, resources: bool) -> Result<FcryptResult> {
    let is_pe32 = {
        let opt = pe.pe_header_offset + 4 + 20;
        pe.data.get(opt..opt + 2).map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x10B).unwrap_or(false)
    };
    if !is_pe32 {
        let opt = pe.pe_header_offset + 4 + 20;
        let machine_ok = pe.pe_header_offset + 8 <= pe.data.len()
            && u16::from_le_bytes([pe.data[pe.pe_header_offset + 4], pe.data[pe.pe_header_offset + 5]]) == 0x8664;
        anyhow::ensure!(
            opt + 2 <= pe.data.len() && u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]) == 0x20B && machine_ok,
            "code/resource encryption requires an x86 or x86-64 image"
        );
    }
    resync_sections(pe);
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let mut nfuncs = 0usize;
    if functions {
        if is_pe32 {
            // PE32 has no .pdata: functions are call-target-derived and the
            // entry stub restores everything before any code runs - EXCEPT
            // TLS callbacks, which execute before the entry chain. With a
            // non-empty TLS callback array the layer stays off (x64 solves
            // this with a TLS-callback decryptor, an x64-only vehicle).
            let tls = TlsState::read(pe)?;
            if !tls.callback_vas.is_empty() {
                println!("  [i] --encrypt-functions/--encrypt-code: this 32-bit image has TLS callbacks (they run before an entry-stub decryptor could restore the code) - function encryption skipped");
            } else {
                let (nf, mut fr) = plan_function_ranges_x86(pe)?;
                nfuncs = nf;
                ranges.append(&mut fr);
            }
        } else {
            let (nf, mut fr) = plan_function_ranges(pe)?;
            nfuncs = nf;
            ranges.append(&mut fr);
        }
    }
    let res_ranges = if resources { plan_resource_ranges(pe)? } else { Vec::new() };
    ranges.extend(res_ranges.iter().copied());
    if ranges.is_empty() {
        println!("  [~] Nothing to encrypt (no functions/resources selected)");
        return Ok(FcryptResult { ranges: Vec::new(), key: 0, mul: 0, add: 0, tls_decryptor: false });
    }

    let key: u32 = crate::obf_rng::rng().gen();
    let (mul, add) = random_lcg();
    // Relocation targets must stay plaintext: the loader applies base
    // relocations BEFORE the TLS decryptor runs, so a slot inside an
    // encrypted range would be patched in ciphertext form and decrypting it
    // afterwards corrupts the relocated value (addition and XOR do not
    // commute - the app then crashes the moment it follows such a pointer).
    // Split every range around the reloc targets; the same sub-ranges go
    // into the runtime decryption table, so only bytes that are never
    // relocation-patched are ever encrypted/decrypted.
    let skips = collect_reloc_skip_ranges(pe);
    let ranges: Vec<(u32, u32)> = ranges.iter()
        .flat_map(|&(rva, len)| subtract_skips(rva, len, &skips))
        .collect();
    let mut total = 0usize;
    let mut host_sections = std::collections::HashSet::new();
    for &(rva, len) in &ranges {
        let Some(off) = rva_to_file_offset(pe, rva) else { continue };
        if off + len as usize > pe.data.len() { continue }
        let mut state = key ^ rva;
        for i in 0..len as usize {
            let ks = ks_byte(&mut state, i as u32, mul, add);
            pe.data[off + i] ^= ks;
        }
        total += len as usize;
        for (si, s) in pe.sections.iter().enumerate() {
            let span = s.virtual_size.max(s.raw_size);
            if rva >= s.virtual_address && rva < s.virtual_address + span {
                host_sections.insert(si);
            }
        }
    }
    // PE32: decrypt via the shared x86 entry stub (runtime VirtualProtect -
    // no writable headers). Resources are read by application code AFTER the
    // entry chain, so no TLS vehicle is needed even when TLS callbacks exist.
    if is_pe32 {
        let stub_rva = crate::native_locks_x86::NativeLocksX86::inject_pstr32(pe, &ranges, key, mul, add)?;
        println!("  [✓] Decryptor: entry stub (x86, runtime VirtualProtect) at RVA 0x{stub_rva:08X}");
        println!("  [✓] Encrypted {} functions + {} resource blobs ({} bytes)", nfuncs, res_ranges.len(), total);
        return Ok(FcryptResult { ranges, key, mul, add, tls_decryptor: false });
    }

    // writable host sections so the stub can decrypt in place
    for &si in &host_sections {
        let h = pe.sections[si].header_offset;
        pe.sections[si].characteristics |= 0x8000_0000;
        let ch = pe.sections[si].characteristics;
        pe.data[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
    }

    // Decide the decryption vehicle.
    let tls = TlsState::read(pe)?;
    let use_tls = !tls.callback_vas.is_empty();
    if use_tls {
        install_tls_decryptor(pe, &ranges, key, mul, add, &tls)?;
        println!("  [✓] Decryptor: TLS callback (runs before CRT TLS callbacks)");
    } else {
        install_entry_decryptor(pe, &ranges, key, mul, add)?;
        println!("  [✓] Decryptor: entry stub (no TLS callbacks present)");
    }
    println!("  [✓] Encrypted {} functions + {} resource blobs ({} bytes)",
             nfuncs, res_ranges.len(), total);
    Ok(FcryptResult { ranges, key, mul, add, tls_decryptor: use_tls })
}

// ---- decryption stub builders ----

/// Emit the LCG decrypt loop body shared by both stub variants.
/// In: rbx = ABSOLUTE address of the table start (the caller lea's it
/// rip-relatively and copies it to rbx, so it is correct wherever this image
/// is loaded — PEB.ImageBase is deliberately NOT used: for a DLL it is the
/// host process's base, not this image's). rsi = advancing table cursor.
/// Each (rva, len) entry is addressed as [rbx + rva - table_pos], a constant
/// offset, so every entry decodes to image_base + rva exactly.
/// Table of (rva, len) pairs terminated by rva == 0. Uses rax rcx rdx rdi rsi.
/// Returns (jz_done patch offset, lea disp32 patch offset).
fn emit_decrypt_loop(c: &mut Vec<u8>, key: u32, mul: u32, add: u32) -> (usize, usize) {
    let outer = c.len();
    c.extend_from_slice(&[0x8B, 0x06]);             // mov eax, [rsi]
    c.extend_from_slice(&[0x85, 0xC0]);             // test eax, eax
    c.push(0x74); let jz_done = c.len(); c.push(0); // jz done (patched by caller)
    c.extend_from_slice(&[0x89, 0xC2]);             // mov edx, eax (seed = rva)
    c.extend_from_slice(&[0x81, 0xF2]);             // xor edx, key
    c.extend_from_slice(&key.to_le_bytes());
    c.push(0x48); c.push(0x8D); c.push(0xBC); c.push(0x03); // lea rdi, [rbx+rax+disp32]
    let lea_disp_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x8B, 0x4E, 0x04]);       // mov ecx, [rsi+4]
    c.extend_from_slice(&[0x48, 0x83, 0xC6, 0x08]); // add rsi, 8
    let inner = c.len();
    c.extend_from_slice(&[0x69, 0xD2]);             // imul edx, edx, LCG_MUL
    c.extend_from_slice(&mul.to_le_bytes());
    c.extend_from_slice(&[0x81, 0xC2]);             // add edx, LCG_ADD
    c.extend_from_slice(&add.to_le_bytes());
    c.extend_from_slice(&[0x89, 0xD0]);             // mov eax, edx
    c.extend_from_slice(&[0xC1, 0xE8, 0x10]);       // shr eax, 16
    c.extend_from_slice(&[0x30, 0x07]);             // xor [rdi], al
    c.extend_from_slice(&[0x48, 0xFF, 0xC7]);       // inc rdi
    c.extend_from_slice(&[0xFF, 0xC9]);             // dec ecx
    let back = (inner as i64) - (c.len() as i64 + 2);
    c.push(0x75); c.push(back as u8);               // jnz inner
    let fwd = (outer as i64) - (c.len() as i64 + 2);
    c.push(0xEB); c.push(fwd as u8);                // jmp outer
    (jz_done, lea_disp_at)
}

/// Entry-stub variant: decrypt the table, then jump to the original entry.
fn install_entry_decryptor(pe: &mut PEFile, ranges: &[(u32, u32)], key: u32, mul: u32, add: u32) -> Result<()> {
    let predicted = predict_next_section_rva(pe)
        .ok_or_else(|| anyhow::anyhow!("cannot predict stub section RVA"))?;
    let mut injector = PEInjector::new(pe.data.clone())?;
    let original_entry = injector.get_entry_point()?;
    let image_base = injector.get_image_base()?;
    let _ = image_base;

    let mut c: Vec<u8> = Vec::with_capacity(64 + ranges.len() * 8);
    // One-shot guard: the DLL loader re-calls the entry at PROCESS_DETACH;
    // re-running the decryptor would re-XOR plaintext bodies into garbage
    // that the CRT then executes during detach cleanup. The .fcry section is
    // writable, so an in-section flag persists across calls.
    c.push(0x48); c.push(0x8D); c.push(0x05);         // lea rax, [rip+flag]
    let guard_lea = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x83, 0x38, 0x00]);   // cmp qword [rax], 0
    c.push(0x0F); c.push(0x85);                       // jne done (patched)
    let guard_jne = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]); // mov qword [rax], 1
    c.extend_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x56, 0x57]); // rax rcx rdx rbx rsi rdi
    c.push(0x48); c.push(0x8D); c.push(0x35);         // lea rsi, [rip+table] (absolute)
    let lea_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x89, 0xF3]);         // mov rbx, rsi (table anchor)
    let (jz_done, loop_lea_at) = emit_decrypt_loop(&mut c, key, mul, add);
    let done = c.len();
    c[jz_done] = (done as i64 - (jz_done as i64 + 1)) as u8;
    c.extend_from_slice(&[0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58]);
    // jump to the original entry, RIP-relative (no PEB: for a DLL the PEB
    // ImageBase is the host process, not this image)
    let tail_call = c.len();
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]);       // call +0
    c.extend_from_slice(&[0x41, 0x5A]);             // pop r10
    c.extend_from_slice(&[0x49, 0x81, 0xEA]);       // sub r10, stub_rva+tail_call+5
    c.extend_from_slice(&(predicted + tail_call as u32 + 5).to_le_bytes());
    c.extend_from_slice(&[0x49, 0x81, 0xC2]);       // add r10, original_entry
    c.extend_from_slice(&original_entry.to_le_bytes());
    c.extend_from_slice(&[0x41, 0xFF, 0xE2]);       // jmp r10
    let table_at = c.len();
    let disp = (table_at as i64) - (lea_at as i64 + 4);
    c[lea_at..lea_at + 4].copy_from_slice(&(disp as i32).to_le_bytes());
    let pdisp = -((predicted + table_at as u32) as i32);
    c[loop_lea_at..loop_lea_at + 4].copy_from_slice(&pdisp.to_le_bytes());
    for &(rva, len) in ranges {
        c.extend_from_slice(&rva.to_le_bytes());
        c.extend_from_slice(&len.to_le_bytes());
    }
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    while c.len() % 8 != 0 { c.push(0) }
    let flag_at = c.len();
    c.extend_from_slice(&[0u8; 8]);
    // patch guard displacements now that flag_at is known
    let gdisp = (flag_at as i64) - (guard_lea as i64 + 4);
    c[guard_lea..guard_lea + 4].copy_from_slice(&(gdisp as i32).to_le_bytes());
    c[guard_jne..guard_jne + 4].copy_from_slice(&((tail_call as i64 - (guard_jne as i64 + 4)) as i32).to_le_bytes());

    let stub_rva = injector.add_section(".fcry", c, 0xE000_0020)?; // CODE|EXEC|READ|WRITE
    anyhow::ensure!(stub_rva == predicted, "stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
    injector.set_entry_point(stub_rva)?;
    pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data
    println!("  [✓] Entry decryptor at RVA 0x{:08X} (image base 0x{:x})", stub_rva, image_base);
    Ok(())
}

/// Snapshot of the image's existing TLS state.
struct TlsState {
    /// Existing callback VAs (empty when none).
    callback_vas: Vec<u64>,
    /// Original TLS directory fields (when a directory exists).
    orig_dir_rva: u32,
    orig_raw_start_va: u64,
    orig_raw_end_va: u64,
    orig_index_va: u64,
}

impl TlsState {
    fn read(pe: &PEFile) -> Result<Self> {
        let data = &pe.data;
        let opt = pe.pe_header_offset + 4 + 20;
        let dd_base = dd_base_of(data, opt);
        let pe32 = data.get(opt..opt + 2).map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x10B).unwrap_or(false);
        let tls_rva = le_u32(data, dd_base + 9 * 8);
        if tls_rva == 0 {
            return Ok(TlsState { callback_vas: Vec::new(), orig_dir_rva: 0,
                                 orig_raw_start_va: 0, orig_raw_end_va: 0, orig_index_va: 0 });
        }
        let Some(off) = rva_to_file_offset(pe, tls_rva) else {
            anyhow::bail!("TLS directory outside image")
        };
        if off + 40 > data.len() { anyhow::bail!("truncated TLS directory") }
        let base = image_base(pe);
        // PE32 directory fields are 4 bytes each; PE32+ are 8
        let (raw_start, raw_end, index_va, cb_va) = if pe32 {
            (le_u32(data, off) as u64, le_u32(data, off + 4) as u64,
             le_u32(data, off + 8) as u64, le_u32(data, off + 12) as u64)
        } else {
            (u64::from_le_bytes(data[off..off + 8].try_into().unwrap()),
             u64::from_le_bytes(data[off + 8..off + 16].try_into().unwrap()),
             u64::from_le_bytes(data[off + 16..off + 24].try_into().unwrap()),
             u64::from_le_bytes(data[off + 24..off + 32].try_into().unwrap()))
        };
        let mut callback_vas = Vec::new();
        if cb_va != 0 && cb_va >= base {
            let arr_rva = (cb_va - base) as u32;
            let Some(mut aoff) = rva_to_file_offset(pe, arr_rva) else {
                anyhow::bail!("TLS callback array outside image")
            };
            let mut guard = 0;
            let step = if pe32 { 4 } else { 8 };
            loop {
                guard += 1;
                if aoff + step > data.len() || guard > 4096 { anyhow::bail!("unterminated TLS callback array") }
                let v = if pe32 { le_u32(data, aoff) as u64 }
                        else { u64::from_le_bytes(data[aoff..aoff + 8].try_into().unwrap()) };
                if v == 0 { break }
                callback_vas.push(v);
                aoff += step;
            }
        }
        Ok(TlsState { callback_vas, orig_dir_rva: tls_rva, orig_raw_start_va: raw_start,
                      orig_raw_end_va: raw_end, orig_index_va: index_va })
    }
}

/// TLS-callback variant: our callback is placed FIRST in the callback array so
/// the image is fully decrypted before any CRT TLS callback executes. The
/// base-relocation directory is extended with entries for the new VA fields
/// (TLS directory pointers + callback-array slots), which requires .reloc to
/// be the last section by raw file offset.
fn install_tls_decryptor(pe: &mut PEFile, ranges: &[(u32, u32)], key: u32, mul: u32, add: u32, tls: &TlsState) -> Result<()> {
    let base = image_base(pe);
    // The rebuilt relocation directory (original blocks + our new VA slots) is
    // emitted INSIDE the .fcry section and data directory 5 is repointed at
    // it — no in-place .reloc extension needed (which would require .reloc to
    // be the last section by file offset, fragile when other stubs ran first).
    let reloc_src_idx = pe.sections.iter().position(|s| {
        s.name.trim_end_matches('\0').starts_with(".reloc")
    });
    let reloc_src_idx = match reloc_src_idx {
        Some(i) => i,
        None => anyhow::bail!("no .reloc section"),
    };

    // Build the .fcry section content: callback code + data + TLS directory.
    let mut c: Vec<u8> = Vec::with_capacity(256 + ranges.len() * 8 + tls.callback_vas.len() * 8 + 64);
    // --- callback code ---
    // TLS ABI: rcx = DllHandle, edx = Reason, r8 = Reserved. Decrypt only on
    // process attach (Reason 1) and only once (flag). Register discipline:
    // rbx/rsi/rdi are callee-saved and restored on every exit path; rax/rcx/
    // rdx/r8-r11 are caller-saved and may be clobbered by callbacks.
    c.extend_from_slice(&[
        0x83, 0xFA, 0x01,                   // cmp edx, 1 (DLL_PROCESS_ATTACH)
        0x75, 0x00,                         // jne ret_plain (patched)
    ]);
    let jne_ret_plain = c.len() - 1;
    c.push(0x53);                          // push rbx (callee-saved)
    c.push(0x48); c.push(0x8D); c.push(0x05); // lea rax, [rip+flag]
    let lea_flag_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x83, 0x38, 0x00]);  // cmp qword [rax], 0
    c.push(0x75); let jne_ret_pops = c.len(); c.push(0); // jne ret_pops
    c.extend_from_slice(&[0x48, 0xC7, 0x00, 0x01, 0x00, 0x00, 0x00]); // mov qword [rax], 1
    c.extend_from_slice(&[0x56, 0x57]);    // push rsi; push rdi
    c.push(0x48); c.push(0x8D); c.push(0x35);         // lea rsi, [rip+table] (absolute)
    let lea_table_at = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);
    c.extend_from_slice(&[0x48, 0x89, 0xF3]);         // mov rbx, rsi (table anchor)
    let (jz_done, loop_lea_at) = emit_decrypt_loop(&mut c, key, mul, add);
    let done = c.len();
    c[jz_done] = (done as i64 - (jz_done as i64 + 1)) as u8;
    c.extend_from_slice(&[0x5F, 0x5E]);    // pop rdi; pop rsi
    let ret_pops = c.len();
    c[jne_ret_pops] = (ret_pops as i64 - (jne_ret_pops as i64 + 1)) as u8;
    c.push(0x5B);                          // pop rbx
    let ret_plain = c.len();
    c[jne_ret_plain] = (ret_plain as i64 - (jne_ret_plain as i64 + 1)) as u8;
    c.push(0xC3);                          // ret

    // --- data ---
    while c.len() % 8 != 0 { c.push(0x90) }
    let flag_off = c.len();
    c.extend_from_slice(&[0u8; 8]);        // done flag
    let tls_raw_off = c.len();
    c.extend_from_slice(&[0u8; 8]);        // TLS raw data slot (Start..End)
    let tls_index_off = c.len();
    c.extend_from_slice(&[0u8; 8]);        // TLS index slot
    while c.len() % 8 != 0 { c.push(0) }
    let cb_array_off = c.len();
    let n_cb = tls.callback_vas.len() + 1;
    c.resize(c.len() + 8 * (n_cb + 1), 0); // slots patched with VAs below
    let table_off = c.len();
    for &(rva, len) in ranges {
        c.extend_from_slice(&rva.to_le_bytes());
        c.extend_from_slice(&len.to_le_bytes());
    }
    c.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    while c.len() % 8 != 0 { c.push(0) }
    let tls_dir_off = c.len();
    c.extend_from_slice(&[0u8; 40]);       // IMAGE_TLS_DIRECTORY64
    // placeholder for the rebuilt base-relocation directory (original blocks
    // + our new VA slots); sized from the current directory plus slack
    while c.len() % 4 != 0 { c.push(0) }
    let reloc_off = c.len();
    let orig_reloc_size = le_u32(&pe.data, pe.pe_header_offset + 4 + 20 + 112 + 5 * 8 + 4) as usize;
    let reloc_reserve = orig_reloc_size + 0x400;
    c.resize(c.len() + reloc_reserve, 0);

    // Add the section, then patch all VA fields now that its RVA is known.
    let mut injector = PEInjector::new(pe.data.clone())?;
    let sec_rva = injector.add_section(".fcry", c, 0xE000_0020)?; // R|W|E|CODE
    // the decryptor is a TLS callback (indirect loader call): keep it a
    // valid CFG target on Guard-CF images (queued; applied in write())
    injector.request_cfg_target(sec_rva);
    let va_of = |off: usize| -> u64 { base + sec_rva as u64 + off as u64 };
    // locate the section's raw bytes for in-place patching
    let patch = |data: &mut Vec<u8>, raw: usize, off: usize, v: u64| {
        data[raw + off..raw + off + 8].copy_from_slice(&v.to_le_bytes());
    };
    // We need .fcry's raw address: parse the fresh section table from the
    // injector-written data (pe.sections still holds the pre-injection list).
    pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data
    let sec_raw = {
        // Locate the .fcry section BY RVA, not by name: the injector
        // camouflages the name (e.g. ".data"), and an existing section may
        // already carry that camouflaged name - a name scan grabbed the
        // FIRST match (the original section), so every file-offset patch
        // landed in the wrong section (zero TLS dir / garbage reloc dir).
        let coff = pe.pe_header_offset + 4;
        let nsec = u16::from_le_bytes([pe.data[coff + 2], pe.data[coff + 3]]) as usize;
        let optsz = u16::from_le_bytes([pe.data[coff + 16], pe.data[coff + 17]]) as usize;
        let so = pe.pe_header_offset + 24 + optsz;
        let mut found = None;
        for k in 0..nsec {
            let o = so + k * 40;
            if o + 40 > pe.data.len() { break }
            let va = u32::from_le_bytes([pe.data[o + 12], pe.data[o + 13], pe.data[o + 14], pe.data[o + 15]]);
            if va == sec_rva {
                found = Some(u32::from_le_bytes([pe.data[o + 20], pe.data[o + 21], pe.data[o + 22], pe.data[o + 23]]) as usize);
                break;
            }
        }
        found.context("missing .fcry section")?
    };

    let cb_va = va_of(0); // callback code starts at section RVA
    // flag lea displacement
    let flag_disp = (flag_off as i64) - (lea_flag_at as i64 + 4);
    pe.data[sec_raw + lea_flag_at..sec_raw + lea_flag_at + 4]
        .copy_from_slice(&(flag_disp as i32).to_le_bytes());
    let table_disp = (table_off as i64) - (lea_table_at as i64 + 4);
    pe.data[sec_raw + lea_table_at..sec_raw + lea_table_at + 4]
        .copy_from_slice(&(table_disp as i32).to_le_bytes());
    // loop addressing: targets are [rsi + rva - (sec_rva + table_off)]
    let pdisp = -((sec_rva + table_off as u32) as i32);
    pe.data[sec_raw + loop_lea_at..sec_raw + loop_lea_at + 4]
        .copy_from_slice(&pdisp.to_le_bytes());
    // callback array: [ours, ...existing, 0]
    patch(&mut pe.data, sec_raw, cb_array_off, cb_va);
    for (i, v) in tls.callback_vas.iter().enumerate() {
        patch(&mut pe.data, sec_raw, cb_array_off + 8 * (i + 1), *v);
    }
    // TLS directory
    let raw_start = if tls.orig_raw_start_va != 0 { tls.orig_raw_start_va.min(va_of(tls_raw_off)) } else { va_of(tls_raw_off) };
    let raw_end = if tls.orig_raw_end_va != 0 { tls.orig_raw_end_va.max(va_of(tls_raw_off) + 8) } else { va_of(tls_raw_off) + 8 };
    let index_va = if tls.orig_index_va != 0 { tls.orig_index_va } else { va_of(tls_index_off) };
    let d = sec_raw + tls_dir_off;
    pe.data[d..d + 8].copy_from_slice(&raw_start.to_le_bytes());
    pe.data[d + 8..d + 16].copy_from_slice(&raw_end.to_le_bytes());
    pe.data[d + 16..d + 24].copy_from_slice(&index_va.to_le_bytes());
    pe.data[d + 24..d + 32].copy_from_slice(&va_of(cb_array_off).to_le_bytes());
    // SizeOfZeroFill + Characteristics already zero.

    // Point the TLS directory entry at our directory.
    let mut injector = PEInjector::new(pe.data.clone())?;
    injector.set_tls_directory(sec_rva + tls_dir_off as u32, 40)?;
    pe.set_data(injector.write());
    resync_sections(pe); // injector may have shifted section raw data

    // Rebuild the base-relocation directory (original blocks + entries for our
    // new VA slots) and store it inside .fcry, then repoint data directory 5.
    let new_slots: Vec<u32> = {
        let mut v = vec![
            sec_rva + tls_dir_off as u32,
            sec_rva + tls_dir_off as u32 + 8,
            sec_rva + tls_dir_off as u32 + 16,
            sec_rva + tls_dir_off as u32 + 24,
        ];
        for i in 0..n_cb {
            v.push(sec_rva + cb_array_off as u32 + 8 * i as u32);
        }
        v
    };
    let blocks = rebuild_relocation_blocks(pe, &new_slots)?;
    if blocks.len() > reloc_reserve {
        anyhow::bail!("relocation directory growth {} exceeds reservation {}", blocks.len(), reloc_reserve);
    }
    pe.data[sec_raw + reloc_off..sec_raw + reloc_off + blocks.len()].copy_from_slice(&blocks);
    {
        let opt = pe.pe_header_offset + 4 + 20;
        let dd = opt + 112 + 5 * 8;
        pe.data[dd..dd + 4].copy_from_slice(&(sec_rva + reloc_off as u32).to_le_bytes());
        pe.data[dd + 4..dd + 8].copy_from_slice(&(blocks.len() as u32).to_le_bytes());
    }
    Ok(())
}

/// Parse the existing base-relocation blocks, merge in DIR64 entries for the
/// given RVAs (grouped by page, deduped, sorted), and return the serialized
/// directory image.
fn rebuild_relocation_blocks(pe: &PEFile, new_rvas: &[u32]) -> Result<Vec<u8>> {
    use std::collections::BTreeMap;
    let data = &pe.data;
    let opt = pe.pe_header_offset + 4 + 20;
    let dd_base = opt + 112;
    let reloc_rva = le_u32(data, dd_base + 5 * 8);
    let reloc_size = le_u32(data, dd_base + 5 * 8 + 4);
    if reloc_rva == 0 { anyhow::bail!("no base-relocation directory") }
    let Some(mut off) = rva_to_file_offset(pe, reloc_rva) else { anyhow::bail!(".reloc outside image") };
    let end = off + reloc_size as usize;

    let mut pages: BTreeMap<u32, Vec<(u16, u16)>> = BTreeMap::new(); // page -> (off, type)
    let mut guard = 0;
    while off + 8 <= data.len() && off < end && guard < 100_000 {
        guard += 1;
        let page = le_u32(data, off);
        let bsize = le_u32(data, off + 4) as usize;
        if bsize < 8 || off + bsize > data.len() { break }
        if page == 0 { break }
        let n = (bsize - 8) / 2;
        for k in 0..n {
            let e = u16::from_le_bytes([data[off + 8 + k * 2], data[off + 9 + k * 2]]);
            let (o, t) = (e & 0x0FFF, e >> 12);
            if t != 0 { pages.entry(page).or_default().push((o, t)); }
        }
        off += bsize;
    }
    // drop the old directory's trailing zero padding blocks? keep as-is.
    for &rva in new_rvas {
        pages.entry(rva & !0xFFF).or_default().push((rva as u16 & 0x0FFF, 0xA));
    }
    // serialize
    let mut out: Vec<u8> = Vec::new();
    for (page, ents) in &mut pages {
        ents.sort_unstable();
        ents.dedup();
        let bsize = ((8 + ents.len() * 2) + 3) & !3;
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&(bsize as u32).to_le_bytes());
        for &(o, t) in ents.iter() {
            out.extend_from_slice(&((t << 12) | o).to_le_bytes());
        }
        while out.len() % 4 != 0 { out.push(0) }
    }
    Ok(out)
}
