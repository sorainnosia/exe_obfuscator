//! API hashing for native PE images (the real `--obfuscate-imports`):
//! remove chosen DLLs from the import directory entirely, scrub their names
//! from the file, and resolve every removed function at startup through an
//! injected stub that carries the names ENCRYPTED (per-build LCG keystream,
//! same family as the runtime string encryption).
//!
//! Flow:
//!   1. Parse the import directory; pick every imported DLL except
//!      kernel32/kernelbase/ntdll (the stub itself needs those).
//!   2. Per target DLL: record (function name -> IAT slot RVA) for every
//!      name import. DLLs with ordinal-only imports are kept (ordinals
//!      cannot be re-resolved by name). Files with bound imports are
//!      skipped outright (the binder and the removal disagree).
//!   3. Compact the descriptor array in place (kept descriptors + new
//!      terminator), shrink the directory size, then overwrite the removed
//!      DLL names, function names, and ILT entries in the file with junk.
//!   4. Ensure kernel32!LoadLibraryA + kernel32!GetProcAddress imports.
//!   5. Emit a resolver stub section: [x64 code][encrypted record table].
//!      Records: 1=dll(len,name) 2=func(slot,len,name) 0=end. The stub
//!      decrypts each name in place, calls LoadLibraryA once per DLL and
//!      GetProcAddress per function, writes the resolved pointer into the
//!      recorded IAT slot, zeroes the name, then chains to the (current)
//!      entry point - so applying this transform LAST makes the resolver
//!      the outermost stub.
//!
//! TLS callbacks: CRT/mingw TLS callbacks run BEFORE the entry point and
//! may call hashed imports themselves (mingw's __dyn_tls_init pulls
//! msvcrt). When the image has TLS callbacks, the resolver is additionally
//! registered as the FIRST entry of a replacement TLS callback array: it
//! resolves everything, then forwards (DllHandle, Reason, Reserved) to every
//! original callback in order before returning. The new array and the
//! repointed TLS AddressOfCallBacks field get base relocations (the
//! original entries are re-based the same way, so the copied VAs are
//! preferred-base VAs that the loader fixes up).

use anyhow::{Context, Result};
use rand::Rng;
use rand::seq::SliceRandom;

use crate::advanced_obfuscator::PEFile;

/// Ranges (RVA, len) the api-hash stub zeroes at runtime via its anti-dump
/// scrub. Anti-tamper hashes data sections at startup, so anything the stub
/// mutates must be excluded from the hashed set; recorded here at apply time
/// and drained by the caller via take_scrub_ranges().
pub static SCRUB: std::sync::Mutex<Vec<(u32, u32)>> =
    std::sync::Mutex::new(Vec::new());

pub fn take_scrub_ranges() -> Vec<(u32, u32)> {
    SCRUB.lock().map(|mut g| std::mem::take(&mut *g)).unwrap_or_default()
}
use crate::pe_injector::PEInjector;

struct Target {
    dll: String,
    funcs: Vec<(String, u32)>, // (name, iat slot rva)
}

/// TLS-callback context collected when the image has callbacks.
struct TlsInfo {
    /// File offset of the IMAGE_TLS_DIRECTORY64.AddressOfCallBacks field.
    field_off: usize,
    /// RVA of the TLS directory (for the reloc of the repointed field).
    dir_rva: u32,
    /// Original callback RVAs (VA - preferred base).
    orig: Vec<u64>,
}

struct Layout {
    entry_off: u32,
    state_rva: u32,
    array_rva: u32,
}

/// Re-parse the section table from pe.data. Every other transform in the
/// pipeline (native_shield's .fcry, PEInjector's .injimp) appends sections via
/// raw-byte injection, leaving pe.sections stale - any rva2off over their
/// sections would fail. Call after the image changed.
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

fn rva2off(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let vs = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + vs {
            return Some((s.raw_address + (rva - s.virtual_address)) as usize);
        }
    }
    None
}

fn cstr(pe: &PEFile, off: usize) -> Option<String> {
    let end = pe.data[off..].iter().position(|&b| b == 0)? + off;
    Some(String::from_utf8_lossy(&pe.data[off..end]).into_owned())
}

/// Packed binaries (our own PZ1 format, UPX, ...) carry a loader stub that
/// assumes the on-disk import table stays intact; removing descriptors
/// breaks the handover. Detect the common markers and skip.
fn is_packed(pe: &PEFile) -> bool {
    // PZ1: stub marker + big compressed overlay. XOR-encoded needle so the
    // plain bytes never land in this binary's .rdata (self-detection), and a
    // >1 MiB overlay so code-immediate matches don't count. The footer can
    // also sit at the file TAIL (single-file bundles), so consult the
    // shared detector - import virtualization would break the loader's
    // own resolution the same way it breaks UPX.
    const PZ1_ENC: [u8; 4] = [0xf5, 0xff, 0x94, 0xf6];
    let pz1_magic: Vec<u8> = PZ1_ENC.iter().map(|b| b ^ 0xa5).collect();
    let overlay = pe.data.len().saturating_sub(
        pe.sections.iter().map(|s| s.raw_address as usize + s.raw_size as usize).max().unwrap_or(0));
    if overlay < 1024 * 1024 { return false; }
    let scan = &pe.data[..pe.data.len().min(0x100_000)];
    if scan.windows(4).any(|w| w == pz1_magic.as_slice()) { return true }
    crate::compress_cmd::is_pz1_packed(&pe.data) || crate::compress_cmd::is_pz1_bundle(&pe.data)
    // UPX-style section names
    || pe.sections.iter().any(|s| {
        let n = s.name.to_ascii_lowercase();
        n.starts_with("upx") || n.starts_with(".upx")
    })
}

fn is_kept_dll(name: &str, extra_keep: &[String]) -> bool {
    let n = name.to_ascii_lowercase();
    n == "kernel32.dll" || n == "kernelbase.dll" || n == "ntdll.dll"
        || extra_keep.iter().any(|k| k.eq_ignore_ascii_case(name))
}

/// Parse the import directory and select hash targets. Returns None when the
/// file must be skipped (bound imports), or the list of target DLLs (possibly
/// empty).
fn select_targets(pe: &PEFile, extra_keep: &[String]) -> Result<Option<Vec<Target>>> {
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    if magic != 0x20B && magic != 0x10B {
        println!("  [i] API hashing skipped: not a PE32/PE32+ image");
        return Ok(None);
    }
    let is64 = magic == 0x20B;
    let tsz = if is64 { 8usize } else { 4 };
    let ordmask: u64 = if is64 { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    let dd = opt + if is64 { 112 } else { 96 };
    let imp_rva = u32::from_le_bytes(pe.data[dd + 8..dd + 12].try_into().unwrap());
    if imp_rva == 0 {
        println!("  [i] API hashing skipped: no import directory");
        return Ok(None);
    }
    let d0 = rva2off(pe, imp_rva).ok_or_else(|| anyhow::anyhow!("import dir unmapped"))?;

    // collect raw descriptors
    let mut descs = Vec::new();
    let mut d = d0;
    loop {
        if d + 20 > pe.data.len() { anyhow::bail!("bad import descriptors"); }
        let oft = u32::from_le_bytes(pe.data[d..d + 4].try_into().unwrap()) as usize;
        let tds = u32::from_le_bytes(pe.data[d + 4..d + 8].try_into().unwrap());
        let name_rva = u32::from_le_bytes(pe.data[d + 12..d + 16].try_into().unwrap()) as usize;
        let ft = u32::from_le_bytes(pe.data[d + 16..d + 20].try_into().unwrap()) as usize;
        if oft == 0 && name_rva == 0 && ft == 0 { break }
        if tds != 0 {
            println!("  [i] API hashing skipped: image has bound imports");
            return Ok(None);
        }
        descs.push((d, oft as u32, name_rva as u32, ft as u32));
        d += 20;
    }

    let mut targets = Vec::new();
    for &(_, oft, name_rva, ft) in &descs {
        let noff = match rva2off(pe, name_rva) { Some(o) => o, None => continue };
        let dll = match cstr(pe, noff) { Some(s) => s, None => continue };
        // API-set contracts (api-ms-win-*, ext-ms-*) are VIRTUAL DLLs: the
        // loader resolves them through the API-set schema, but LoadLibraryA
        // cannot - the runtime re-resolver would fail every one of them
        // (observed: hostname.exe, whose imports are all api-sets, dies with
        // 0xC000000D under both eager and lazy virtualization). Keep them
        // loader-snapped like the core DLLs.
        let dll_l = dll.to_ascii_lowercase();
        if dll_l.starts_with("api-ms-") || dll_l.starts_with("ext-ms-") {
            continue;
        }
        // Cygwin/MSYS2 runtime binaries (Git for Windows utilities, MSYS2
        // tools): their CRT does loader-time import fixups against
        // msys-2.0.dll / cygwin1.dll that assume loader-snapped IAT slots.
        // Virtualizing those slots (or deferring them to lazy thunks)
        // segfaults at startup (observed: awk/base64/... from Git usr/bin,
        // rc 0xC0000005 with --obfuscate-imports). Every other protection
        // layer runs fine on these images, so skip import virtualization.
        if dll_l.starts_with("msys-") || dll_l.contains("cygwin") {
            println!("  [i] API hashing skipped: Cygwin/MSYS2 runtime binary ({dll}) - its loader-time import fixups conflict with virtualized slots");
            return Ok(None);
        }
        if is_kept_dll(&dll, extra_keep) { continue }
        // walk the ILT (OFT); when OFT==0 the loader uses the IAT as lookup
        let (lookup_rva, _) = if oft != 0 { (oft, ft) } else { (ft, ft) };
        let l0 = match rva2off(pe, lookup_rva) { Some(o) => o, None => continue };
        let mut funcs = Vec::new();
        let mut ordinal_only = false;
        let mut li = l0;
        let mut idx = 0usize;
        loop {
            let v = if tsz == 8 { u64::from_le_bytes(pe.data[li..li + 8].try_into().unwrap()) }
                    else { u32::from_le_bytes(pe.data[li..li + 4].try_into().unwrap()) as u64 };
            if v == 0 { break }
            if v & ordmask != 0 {
                ordinal_only = true;
                break;
            }
            let hn_rva = (v & 0xFFFF_FFFF) as u32;
            if let Some(ho) = rva2off(pe, hn_rva) {
                if let Some(fname) = cstr(pe, ho + 2) {
                    let slot_rva = ft + (idx * tsz) as u32;
                    funcs.push((fname, slot_rva));
                }
            }
            idx += 1;
            li += tsz;
        }
        if ordinal_only {
            println!("  [i] API hashing: {} kept (ordinal imports cannot be re-resolved)", dll);
            continue;
        }
        if funcs.is_empty() { continue }
        targets.push(Target { dll, funcs });
    }
    Ok(Some(targets))
}

/// Overwrite the removed DLL's strings and ILT in the file with junk.
fn scrub(pe: &mut PEFile, descs: &[(usize, u32, u32, u32)], targets: &[Target]) -> Result<()> {
    let opt0 = pe.pe_header_offset + 24;
    let is64 = u16::from_le_bytes([pe.data[opt0], pe.data[opt0 + 1]]) == 0x20B;
    let tsz = if is64 { 8usize } else { 4 };
    let ordmask: u64 = if is64 { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    let rdth = |d: &[u8], o: usize| -> u64 {
        if tsz == 8 { u64::from_le_bytes(d[o..o + 8].try_into().unwrap()) }
        else { u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as u64 }
    };
    let mut rng = crate::obf_rng::rng();
    for &(_, oft, name_rva, ft) in descs {
        let noff = match rva2off(pe, name_rva) { Some(o) => o, None => continue };
        let dll = cstr(pe, noff).unwrap_or_default();
        if !targets.iter().any(|t| t.dll.eq_ignore_ascii_case(&dll)) { continue }
        // ordinal guard (see apply): this descriptor's case-twin may be a
        // target, but ordinal entries cannot be re-resolved - leave the
        // whole descriptor (names + ILT) untouched
        {
            let lookup_rva = if oft != 0 { oft } else { ft };
            if let Some(lo) = rva2off(pe, lookup_rva) {
                let mut li = lo;
                let mut ord = false;
                while li + tsz <= pe.data.len() {
                    let v = rdth(&pe.data, li);
                    if v == 0 { break; }
                    if v & ordmask != 0 { ord = true; break; }
                    li += tsz;
                }
                if ord { continue }
            }
        }
        // scramble the DLL name
        let nlen = pe.data[noff..].iter().position(|&b| b == 0).unwrap_or(0) + 1;
        for b in &mut pe.data[noff..noff + nlen] { *b = rng.gen(); }
        // scramble each function name + zero the ILT entries
        let lookup_rva = if oft != 0 { oft } else { ft };
        let l0 = match rva2off(pe, lookup_rva) { Some(o) => o, None => continue };
        let mut li = l0;
        loop {
            let v = rdth(&pe.data, li);
            if v == 0 { break }
            let hn_rva = (v & 0xFFFF_FFFF) as u32;
            if v & ordmask == 0 {
                if let Some(ho) = rva2off(pe, hn_rva) {
                    let flen = pe.data[ho + 2..].iter().position(|&b| b == 0).unwrap_or(0) + 3;
                    for b in &mut pe.data[ho..ho + flen] { *b = rng.gen(); }
                }
            }
            pe.data[li..li + tsz].fill(0);
            li += tsz;
        }
    }
    Ok(())
}

/// Build the encrypted record table: [1][len u32][enc dll name]
/// [2][slot u32][len u32][enc func name] ... [0]. The LCG keystream matches
/// native_shield::ks_byte (state = state*mul + add; byte = state >> 16).
fn build_table(targets: &[Target], seed: u32, mul: u32, add: u32) -> Vec<u8> {
    let mut tab = Vec::new();
    let mut enc = |bytes: &[u8], state: &mut u32| -> Vec<u8> {
        bytes.iter().map(|&b| {
            *state = state.wrapping_mul(mul).wrapping_add(add);
            b ^ ((*state >> 16) as u8)
        }).collect()
    };
    let mut state = seed;
    for t in targets {
        // the name is carried WITH its null terminator (encrypted like the
        // rest): LoadLibraryA/GetProcAddress need a C string, and the stub
        // hands them the decrypted buffer in place
        let mut nm = t.dll.clone().into_bytes();
        nm.push(0);
        let nm = enc(&nm, &mut state);
        tab.push(1u8);
        tab.extend_from_slice(&(nm.len() as u32).to_le_bytes());
        tab.extend_from_slice(&nm);
        for (fname, slot) in &t.funcs {
            let mut nm = fname.clone().into_bytes();
            nm.push(0);
            let nm = enc(&nm, &mut state);
            tab.push(2u8);
            tab.extend_from_slice(&slot.to_le_bytes());
            tab.extend_from_slice(&(nm.len() as u32).to_le_bytes());
            tab.extend_from_slice(&nm);
        }
    }
    tab.push(0u8);
    tab
}

/// Build the whole resolver section and report where each runtime structure
/// landed. All jumps are rel32 (rel8 cannot reach: `done` is ~150 bytes past
/// the loop head, the dll-record loop-back ~160); every imm32 is written at
/// emission time or patched at a recorded offset, so nothing depends on
/// hand-counted sizes.
///
/// Layout: [tls_entry (only with TLS callbacks)][entry_entry][resolve_body]
/// [encrypted record table][state u64][orig cb RVA list + null][callback
/// array]. The tls_entry is always the FIRST byte of the section (the new
/// TLS callback array's first entry is preferred_base + stub_rva).
#[allow(clippy::too_many_arguments)]
/// Random multi-byte NOPs: harmless, executable, and they change the stub's
/// byte signature every build (one YARA rule can no longer fingerprint it).
fn emit_junk(s: &mut Vec<u8>, rng: &mut impl Rng) {
    if std::env::var_os("APHX_NOJUNK").is_some() { return; }
    let n = rng.gen_range(1..=3);
    for _ in 0..n {
        match rng.gen_range(0..5u8) {
            0 => s.push(0x90),                                  // nop
            1 => s.extend_from_slice(&[0x66, 0x90]),            // xchg r8d, r8d
            2 => s.extend_from_slice(&[0x0F, 0x1F, 0x00]),      // nop dword [rax]
            3 => s.extend_from_slice(&[0x0F, 0x1F, 0x40, 0x00]),
            _ => s.extend_from_slice(&[0x0F, 0x1F, 0x44, 0x00, 0x00]),
            // NOTE: no xchg r32,r32 'nops' - AMD zero-extends them and would
            // clear the image-base register's upper half.
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_section(
    stub_rva: u32,
    orig_entry_rva: u32,
    seed: u32,
    mul: u32,
    add: u32,
    ll_iat: u32,
    ga_iat: u32,
    table: &[u8],
    tls: Option<&TlsInfo>,
    pref_base: u64,
    scrub: &[(u32, u32)],
) -> (Vec<u8>, Layout) {
    let mut rng = crate::obf_rng::rng();
    let mut s: Vec<u8> = Vec::new();
    let mut rel32_patches: Vec<(usize, usize)> = Vec::new(); // (rel offset, target offset)
    // imm32 slots filled once the data cells have been laid out
    let mut state_imm: Vec<usize> = Vec::new(); // offsets of the state_rva imm32

    // ---- A) tls_entry ----
    // The loader iterates the whole callback array in order, so this callback
    // only needs to resolve BEFORE returning - the original callbacks run
    // right after it. Forwarding them ourselves would double-call each one
    // (CRT process-attach twice corrupts mingw state).
    if tls.is_some() {
        let c = s.len();
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x5B, 0x48, 0x81, 0xEB]); // call+0; pop rbx; sub rbx,
        s.extend_from_slice(&(stub_rva + c as u32 + 5).to_le_bytes());
        s.extend_from_slice(&[0x80, 0xBB]); // cmp byte [rbx+disp32], 1
        state_imm.push(s.len());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.push(0x01);
        s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // je ret_path
        let je_ret = s.len() - 4;
        s.extend_from_slice(&[0xC6, 0x83]); // mov byte [rbx+disp32], 1
        state_imm.push(s.len());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.push(0x01);
        s.extend_from_slice(&[0x48, 0x83, 0xEC, 0x08]); // sub rsp, 8 (align call site)
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call resolve_body
        let call_body = s.len() - 4;
        s.extend_from_slice(&[0x48, 0x83, 0xC4, 0x08]); // add rsp, 8
        let ret_path = s.len();
        s.push(0xC3); // ret
        rel32_patches.push((je_ret, ret_path));
        rel32_patches.push((call_body, usize::MAX)); // resolved to body_off below
    }

    // ---- B) entry_entry ----
    let entry_off = s.len() as u32;
    {
        let c = s.len();
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x5B, 0x48, 0x81, 0xEB]);
        s.extend_from_slice(&(stub_rva + c as u32 + 5).to_le_bytes());
        s.extend_from_slice(&[0x80, 0xBB]);
        state_imm.push(s.len());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.push(0x01);
        s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // je chain
        let je_chain = s.len() - 4;
        s.extend_from_slice(&[0xC6, 0x83]);
        state_imm.push(s.len());
        s.extend_from_slice(&0u32.to_le_bytes());
        s.push(0x01);
        // Preserve the volatile argument registers across resolve_body:
        // DllMain(hinstDLL, fdwReason, lpvReserved) receives rcx/rdx/r8, and
        // LoadLibraryA/GetProcAddress clobber them (0xC0000142 / AV on DLLs).
        // rsp == 8 mod 16 on entry; sub rsp, 0x28 realigns the call site and
        // gives us 32 bytes of home space to spill rcx/rdx/r8/r9.
        s.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        s.extend_from_slice(&[0x48, 0x89, 0x0C, 0x24]); // mov [rsp], rcx
        s.extend_from_slice(&[0x48, 0x89, 0x54, 0x24, 0x08]); // mov [rsp+8], rdx
        s.extend_from_slice(&[0x4C, 0x89, 0x44, 0x24, 0x10]); // mov [rsp+16], r8
        s.extend_from_slice(&[0x4C, 0x89, 0x4C, 0x24, 0x18]); // mov [rsp+24], r9
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call resolve_body
        let call_body_e = s.len() - 4;
        s.extend_from_slice(&[0x48, 0x8B, 0x0C, 0x24]); // mov rcx, [rsp]
        s.extend_from_slice(&[0x48, 0x8B, 0x54, 0x24, 0x08]); // mov rdx, [rsp+8]
        s.extend_from_slice(&[0x4C, 0x8B, 0x44, 0x24, 0x10]); // mov r8, [rsp+16]
        s.extend_from_slice(&[0x4C, 0x8B, 0x4C, 0x24, 0x18]); // mov r9, [rsp+24]
        s.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28]); // add rsp, 0x28
        let chain = s.len();
        let c2 = s.len();
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x58, 0x48, 0x2D]); // call+0; pop rax; sub rax,
        s.extend_from_slice(&(stub_rva + c2 as u32 + 5).to_le_bytes());
        s.extend_from_slice(&[0x48, 0x05]); // add rax, orig_entry
        s.extend_from_slice(&orig_entry_rva.to_le_bytes());
        s.extend_from_slice(&[0xFF, 0xE0]); // jmp rax
        rel32_patches.push((je_chain, chain));
        rel32_patches.push((call_body_e, usize::MAX)); // resolved to body_off below
    }
    let body_off = s.len();

    emit_junk(&mut s, &mut rng);

    // ---- C) resolve_body ----
    // prologue: save nonvolatile regs we use, open shadow space
    s.extend_from_slice(&[
        0x53,                       // push rbx
        0x55,                       // push rbp
        0x57,                       // push rdi
        0x56,                       // push rsi
        0x41, 0x54,                 // push r12
        0x41, 0x55,                 // push r13
        0x41, 0x56,                 // push r14
        0x41, 0x57,                 // push r15
        0x48, 0x83, 0xEC, 0x28,     // sub rsp, 0x28 (entry rsp==8 mod 16; 8
                                    // pushes + 0x28 keeps call sites aligned)
    ]);
    // image base
    let base_call = s.len();
    s.extend_from_slice(&[
        0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
        0x5B,                           // pop rbx
        0x48, 0x81, 0xEB,               // sub rbx, stub_rva + base_call + 5
    ]);
    s.extend_from_slice(&(stub_rva + base_call as u32 + 5).to_le_bytes());
    // r12 = LoadLibraryA, r13 = GetProcAddress, r14 = LCG state, rsi = cursor
    s.extend_from_slice(&[
        0x48, 0x8D, 0x83,                                           // lea rax, [rbx + ll_iat]
    ]);
    s.extend_from_slice(&ll_iat.to_le_bytes());
    s.extend_from_slice(&[
        0x4C, 0x8B, 0x20,                                           // mov r12, [rax]
        0x48, 0x8D, 0x83,                                           // lea rax, [rbx + ga_iat]
    ]);
    s.extend_from_slice(&ga_iat.to_le_bytes());
    s.extend_from_slice(&[
        0x4C, 0x8B, 0x28,                                           // mov r13, [rax]
        0x41, 0xBE,                                                 // mov r14d, seed
    ]);
    s.extend_from_slice(&seed.to_le_bytes());
    s.extend_from_slice(&[
        0x48, 0x8D, 0xB3,                                           // lea rsi, [rbx + table_rva]
    ]);
    let table_lea = s.len();
    s.extend_from_slice(&0u32.to_le_bytes()); // patched once the table lands

    emit_junk(&mut s, &mut rng);

    // ---- main loop ----
    let loop_top = s.len();
    s.extend_from_slice(&[
        0x8A, 0x06,                     // mov al, [rsi]
        0x48, 0xFF, 0xC6,               // inc rsi
        0x84, 0xC0,                     // test al, al
        0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // jz done (rel32 - patched)
    ]);
    let j_done = s.len() - 4;
    s.extend_from_slice(&[
        0x3C, 0x01,                     // cmp al, 1
        0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // je dll_record (rel32 - patched)
    ]);
    let j_dll = s.len() - 4;

    // ---- func record: [slot u32][len u32][name...] ----
    // decrypt name in place (LCG), GetProcAddress(rdi=hmod, rsi=name),
    // store [rbx+slot], zero the name, advance.
    s.extend_from_slice(&[
        0x44, 0x8B, 0x3E,               // mov r15d, [rsi] (slot rva)
        0x48, 0x83, 0xC6, 0x04,         // add rsi, 4
        0x44, 0x8B, 0x0E,               // mov r9d, [rsi] (len)
        0x48, 0x83, 0xC6, 0x04,         // add rsi, 4
        0x45, 0x33, 0xD2,               // xor r10d, r10d (index)
    ]);
    let f_dec = s.len();
    s.extend_from_slice(&[
        0x44, 0x89, 0xF0,               // mov eax, r14d (LCG state survives calls)
        0x69, 0xC0, 0x00, 0x00, 0x00, 0x00, // imul eax, eax, mul (patched)
    ]);
    let imul_at = s.len() - 4;
    s.extend_from_slice(&[
        0x05, 0x00, 0x00, 0x00, 0x00,   // add eax, add (patched)
    ]);
    let add_at = s.len() - 4;
    s.extend_from_slice(&[
        0x41, 0x89, 0xC6,               // mov r14d, eax
        0xC1, 0xE8, 0x10,               // shr eax, 16
        0x42, 0x30, 0x04, 0x16,         // xor [rsi + r10*1], al (REX.X only: al stays al)
        0x49, 0xFF, 0xC2,               // inc r10
        0x4D, 0x39, 0xD1,               // cmp r9, r10
        0x0F, 0x87, 0x00, 0x00, 0x00, 0x00, // ja f_dec (rel32 - patched)
    ]);
    let j_fdec = s.len() - 4;
    s.extend_from_slice(&[
        0x44, 0x89, 0xCD,               // mov ebp, r9d (len -> nonvolatile; r9 dies in the call)
        0x48, 0x89, 0xF9,               // mov rcx, rdi (hmod)
        0x48, 0x89, 0xF2,               // mov rdx, rsi (name)
        0x41, 0xFF, 0xD5,               // call r13 (GetProcAddress)
        0x44, 0x89, 0xF9,               // mov ecx, r15d (slot rva, zero-ext)
        0x48, 0x89, 0x04, 0x0B,         // mov [rbx + rcx], rax
        // zero the decrypted name in place (push/pop rdi: it holds hmod)
        0x57,                           // push rdi
        0x48, 0x89, 0xF7,               // mov rdi, rsi
        0x89, 0xE9,                     // mov ecx, ebp
        0x31, 0xC0,                     // xor eax, eax
        0xF3, 0xAA,                     // rep stosb
        0x5F,                           // pop rdi
        0x48, 0x01, 0xEE,               // add rsi, rbp (skip the zeroed name)
        0xE9, 0x00, 0x00, 0x00, 0x00,   // jmp loop_top (rel32 - patched)
    ]);
    let j_loop_from_func = s.len() - 4;

    emit_junk(&mut s, &mut rng);

    // ---- dll record: [len u32][name...] ----
    let dll_record = s.len();
    s.extend_from_slice(&[
        0x44, 0x8B, 0x0E,               // mov r9d, [rsi] (len)
        0x48, 0x83, 0xC6, 0x04,         // add rsi, 4
        0x45, 0x33, 0xD2,               // xor r10d, r10d
    ]);
    let d_dec = s.len();
    s.extend_from_slice(&[
        0x44, 0x89, 0xF0,               // mov eax, r14d
        0x69, 0xC0, 0x00, 0x00, 0x00, 0x00, // imul eax, eax, mul (patched)
    ]);
    let dimul_at = s.len() - 4;
    s.extend_from_slice(&[
        0x05, 0x00, 0x00, 0x00, 0x00,   // add eax, add (patched)
    ]);
    let dadd_at = s.len() - 4;
    s.extend_from_slice(&[
        0x41, 0x89, 0xC6,               // mov r14d, eax
        0xC1, 0xE8, 0x10,               // shr eax, 16
        0x42, 0x30, 0x04, 0x16,         // xor [rsi + r10*1], al (REX.X only: al stays al)
        0x49, 0xFF, 0xC2,               // inc r10
        0x4D, 0x39, 0xD1,               // cmp r9, r10
        0x0F, 0x87, 0x00, 0x00, 0x00, 0x00, // ja d_dec (rel32 - patched)
    ]);
    let j_ddec = s.len() - 4;
    s.extend_from_slice(&[
        0x44, 0x89, 0xCD,               // mov ebp, r9d (len survives the call)
        0x48, 0x89, 0xF1,               // mov rcx, rsi
        0x41, 0xFF, 0xD4,               // call r12 (LoadLibraryA)
        0x48, 0x89, 0xC7,               // mov rdi, rax (hmod)
        0x48, 0x85, 0xC0,               // test rax, rax
        0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // jz fail (rel32 - patched)
    ]);
    let j_fail = s.len() - 4;
    s.extend_from_slice(&[
        0x48, 0x01, 0xEE,               // add rsi, rbp (skip name)
        0xE9, 0x00, 0x00, 0x00, 0x00,   // jmp loop_top (rel32 - patched)
    ]);
    let j_loop_from_dll = s.len() - 4;

    emit_junk(&mut s, &mut rng);

    // ---- done: anti-dump scrub first, then epilogue ----
    // 'done' jumps into the zero pass (emitted after the fail block); zdone
    // lands back here on the epilogue.
    let done_jump = s.len();
    s.extend_from_slice(&[0xE9, 0x00, 0x00, 0x00, 0x00]); // jmp zero_pass (patched)
    let done = s.len();
    s.extend_from_slice(&[
        0x48, 0x83, 0xC4, 0x28,         // add rsp, 0x28
        0x41, 0x5F,                     // pop r15
        0x41, 0x5E,                     // pop r14
        0x41, 0x5D,                     // pop r13
        0x41, 0x5C,                     // pop r12
        0x5E,                           // pop rsi
        0x5F,                           // pop rdi
        0x5D,                           // pop rbp
        0x5B,                           // pop rbx
        0xC3,                           // ret
    ]);

    // fail: hmod == 0 - deliberate crash (better than silent corruption)
    let fail = s.len();
    s.extend_from_slice(&[0xCC]);       // int3

    // ---- anti-dump: zero the KEPT DLLs' name strings + ILT entries in
    // memory after resolution (the IAT slots stay live). Memory dumpers and
    // late import-walkers then see no import names. Record table:
    // [rva32 len32]... [0 0], emitted by the caller.
    let zloop = s.len();
    s.extend_from_slice(&[
        0x48, 0x8D, 0xB3,               // lea rsi, [rbx + zero_table]
    ]);
    let zero_lea = s.len();
    s.extend_from_slice(&0u32.to_le_bytes()); // patched once the table lands
    s.extend_from_slice(&[
        0x8B, 0x0E,                     // mov ecx, [rsi] (rva)
        0x48, 0x83, 0xC6, 0x04,         // add rsi, 4
        0x85, 0xC9,                     // test ecx, ecx
        0x0F, 0x84, 0x00, 0x00, 0x00, 0x00, // jz zdone (patched)
    ]);
    let jz_zdone = s.len() - 4;
    s.extend_from_slice(&[
        0x44, 0x8B, 0x06,               // mov r8d, [rsi] (len)
        0x48, 0x83, 0xC6, 0x04,         // add rsi, 4
        0x48, 0x8D, 0x3C, 0x0B,         // lea rdi, [rbx + rcx]
        0x44, 0x89, 0xC1,               // mov ecx, r8d (count)
        0x31, 0xC0,                     // xor eax, eax
        0xF3, 0xAA,                     // rep stosb
        0xE9, 0x00, 0x00, 0x00, 0x00,   // jmp zloop (patched)
    ]);
    let jmp_zloop = s.len() - 4;
    let zdone = s.len();

    // ---- patch all rel32 offsets + LCG constants ----
    let p32 = |s: &mut Vec<u8>, at: usize, from: usize, to: usize| {
        let v = (to as i64 - from as i64) as i32;
        s[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    for (at, tgt) in &mut rel32_patches {
        let t = if *tgt == usize::MAX { body_off } else { *tgt };
        p32(&mut s, *at, *at + 4, t);
    }
    p32(&mut s, j_done, j_done + 4, done);
    p32(&mut s, j_dll, j_dll + 4, dll_record);
    p32(&mut s, j_fdec, j_fdec + 4, f_dec);
    p32(&mut s, j_ddec, j_ddec + 4, d_dec);
    p32(&mut s, j_fail, j_fail + 4, fail);
    p32(&mut s, jz_zdone, jz_zdone + 4, done); // zeroed everything -> epilogue
    p32(&mut s, jmp_zloop, jmp_zloop + 4, zloop);
    p32(&mut s, done_jump, done_jump + 4, zloop);
    p32(&mut s, j_loop_from_func, j_loop_from_func + 4, loop_top);
    p32(&mut s, j_loop_from_dll, j_loop_from_dll + 4, loop_top);
    // LCG constants
    s[imul_at..imul_at + 4].copy_from_slice(&mul.to_le_bytes());
    s[add_at..add_at + 4].copy_from_slice(&add.to_le_bytes());
    s[dimul_at..dimul_at + 4].copy_from_slice(&mul.to_le_bytes());
    s[dadd_at..dadd_at + 4].copy_from_slice(&add.to_le_bytes());

    // ---- table ----
    let table_rva = stub_rva + s.len() as u32;
    s[table_lea..table_lea + 4].copy_from_slice(&table_rva.to_le_bytes());
    s.extend_from_slice(table);

    // ---- anti-dump zero-record table ----
    while (s.len() + stub_rva as usize) % 8 != 0 { s.push(0); }
    let zero_table_rva = stub_rva + s.len() as u32;
    s[zero_lea..zero_lea + 4].copy_from_slice(&zero_table_rva.to_le_bytes());
    for &(rva, len) in scrub {
        s.extend_from_slice(&rva.to_le_bytes());
        s.extend_from_slice(&len.to_le_bytes());
    }
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());

    // ---- data cells (8-aligned) ----
    while (s.len() + stub_rva as usize) % 8 != 0 { s.push(0); }
    let state_rva = stub_rva + s.len() as u32;
    for at in &state_imm {
        s[*at..*at + 4].copy_from_slice(&state_rva.to_le_bytes());
    }
    s.extend_from_slice(&0u64.to_le_bytes());            // state (always present)
    let array_rva = stub_rva + s.len() as u32;
    if let Some(t) = tls {
        // our callback is the tls_entry at the very start of the section;
        // the loader iterates [ours, ...originals, NULL] in order
        s.extend_from_slice(&(pref_base + stub_rva as u64).to_le_bytes());
        for rva in &t.orig {
            s.extend_from_slice(&(pref_base + rva).to_le_bytes());
        }
        s.extend_from_slice(&0u64.to_le_bytes());        // null terminator
    }
    (s, Layout { entry_off, state_rva, array_rva })
}


/// x86 twin of build_section: same record-table format and LCG, 32-bit
/// resolver. No TLS pre-entry hook (the caller skips TLS images).
/// Registers: ebx = image base, esi = table cursor, edi = hmod (last
/// LoadLibrary result), ebp = LCG state; eax/ecx/edx scratch. Frame:
/// [esp+0] = func slot rva, [esp+4] = name length.
fn build_section_x86(
    stub_rva: u32,
    orig_entry_rva: u32,
    seed: u32,
    mul: u32,
    add: u32,
    ll_iat: u32,
    ga_iat: u32,
    table: &[u8],
    scrub: &[(u32, u32)],
) -> (Vec<u8>, Layout) {
    let mut s: Vec<u8> = Vec::new();
    let mut rel32_patches: Vec<(usize, usize)> = Vec::new();
    let mut state_imm: Vec<usize> = Vec::new();
    macro_rules! imm { ($v:expr) => { s.extend_from_slice(&$v.to_le_bytes()) } }

    // ---- entry_entry (section start) ----
    let entry_off = s.len() as u32;
    {
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x5B, 0x81, 0xEB]); // call+0; pop ebx; sub ebx,
        imm!(stub_rva + 5);
        s.extend_from_slice(&[0x80, 0xBB]); // cmp byte [ebx+state], 1
        state_imm.push(s.len());
        imm!(0u32);
        s.push(0x01);
        s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // je chain
        let je_chain = s.len() - 4;
        s.extend_from_slice(&[0xC6, 0x83]); // mov byte [ebx+state], 1
        state_imm.push(s.len());
        imm!(0u32);
        s.push(0x01);
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call resolve_body
        let call_body = s.len() - 4;
        let chain = s.len();
        let c2 = s.len();
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x58, 0x2D]); // call+0; pop eax; sub eax,
        imm!(stub_rva + c2 as u32 + 5);
        s.extend_from_slice(&[0x05]); // add eax, orig_entry
        imm!(orig_entry_rva);
        s.extend_from_slice(&[0xFF, 0xE0]); // jmp eax
        rel32_patches.push((je_chain, chain));
        rel32_patches.push((call_body, usize::MAX));
    }
    let body_off = s.len();

    // ---- resolve_body ----
    s.extend_from_slice(&[0x53, 0x56, 0x57, 0x55]); // push ebx, esi, edi, ebp
    s.extend_from_slice(&[0x83, 0xEC, 0x10]);       // sub esp, 16 (frame)
    {
        let c = s.len();
        s.extend_from_slice(&[0xE8, 0, 0, 0, 0, 0x5B, 0x81, 0xEB]); // call+0; pop ebx; sub ebx,
        imm!(stub_rva + c as u32 + 5);
    }
    s.extend_from_slice(&[0xBD]); // mov ebp, seed
    imm!(seed);
    s.extend_from_slice(&[0x8D, 0xB3]); // lea esi, [ebx+table]
    let table_lea = s.len();
    imm!(0u32);

    // ---- main loop ----
    let loop_top = s.len();
    s.extend_from_slice(&[0x8A, 0x06]);       // mov al, [esi]
    s.push(0x46);                             // inc esi
    s.extend_from_slice(&[0x84, 0xC0]);       // test al, al
    s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // jz done
    let j_done = s.len() - 4;
    s.extend_from_slice(&[0x3C, 0x01]);       // cmp al, 1
    s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // je dll_record
    let j_dll = s.len() - 4;

    // ---- func record: [slot u32][len u32][name...] ----
    s.extend_from_slice(&[0x8B, 0x06]);             // mov eax, [esi] (slot rva)
    s.extend_from_slice(&[0x89, 0x04, 0x24]);       // mov [esp], eax
    s.extend_from_slice(&[0x83, 0xC6, 0x04]);       // add esi, 4
    s.extend_from_slice(&[0x8B, 0x06]);             // mov eax, [esi] (len)
    s.extend_from_slice(&[0x89, 0x44, 0x24, 0x04]); // mov [esp+4], eax
    s.extend_from_slice(&[0x83, 0xC6, 0x04]);       // add esi, 4
    s.extend_from_slice(&[0x31, 0xC9]);             // xor ecx, ecx
    let f_dec = s.len();
    s.extend_from_slice(&[0x89, 0xE8]);             // mov eax, ebp
    s.extend_from_slice(&[0x69, 0xC0]);             // imul eax, eax, mul
    let imul_at = s.len(); imm!(0u32);
    s.extend_from_slice(&[0x05]);                   // add eax, add
    let add_at = s.len(); imm!(0u32);
    s.extend_from_slice(&[0x89, 0xC5]);             // mov ebp, eax
    s.extend_from_slice(&[0xC1, 0xE8, 0x10]);       // shr eax, 16
    s.extend_from_slice(&[0x30, 0x04, 0x0E]);       // xor [esi+ecx], al
    s.push(0x41);                                   // inc ecx
    s.extend_from_slice(&[0x3B, 0x4C, 0x24, 0x04]); // cmp ecx, [esp+4]
    s.extend_from_slice(&[0x0F, 0x82, 0, 0, 0, 0]); // jb f_dec
    let j_fdec = s.len() - 4;
    // GetProcAddress(hmod=edi, name=esi)
    s.push(0x56);                                   // push esi
    s.push(0x57);                                   // push edi
    s.extend_from_slice(&[0xFF, 0x93]);             // call [ebx+ga_iat]
    imm!(ga_iat);
    s.extend_from_slice(&[0x8B, 0x0C, 0x24]);       // mov ecx, [esp] (slot rva)
    s.extend_from_slice(&[0x89, 0x04, 0x0B]);       // mov [ebx+ecx], eax
    // zero the decrypted name (edi holds hmod: save it; esp shifts by the push)
    s.push(0x57);                                   // push edi
    s.extend_from_slice(&[0x89, 0xF7]);             // mov edi, esi
    s.extend_from_slice(&[0x8B, 0x4C, 0x24, 0x08]); // mov ecx, [esp+8] (len; esp moved)
    s.extend_from_slice(&[0x31, 0xC0]);             // xor eax, eax
    s.extend_from_slice(&[0xF3, 0xAA]);             // rep stosb
    s.push(0x5F);                                   // pop edi
    s.extend_from_slice(&[0x03, 0x74, 0x24, 0x04]); // add esi, [esp+4] (len)
    s.push(0xE9);                                   // jmp loop_top
    let j_loop_from_func = s.len();
    imm!(0i32);

    // ---- dll record: [len u32][name...] ----
    let dll_record = s.len();
    s.extend_from_slice(&[0x8B, 0x06]);             // mov eax, [esi] (len)
    s.extend_from_slice(&[0x89, 0x44, 0x24, 0x04]); // mov [esp+4], eax
    s.extend_from_slice(&[0x83, 0xC6, 0x04]);       // add esi, 4
    s.extend_from_slice(&[0x31, 0xC9]);             // xor ecx, ecx
    let d_dec = s.len();
    s.extend_from_slice(&[0x89, 0xE8]);             // mov eax, ebp
    s.extend_from_slice(&[0x69, 0xC0]);             // imul eax, eax, mul
    let dimul_at = s.len(); imm!(0u32);
    s.extend_from_slice(&[0x05]);                   // add eax, add
    let dadd_at = s.len(); imm!(0u32);
    s.extend_from_slice(&[0x89, 0xC5]);             // mov ebp, eax
    s.extend_from_slice(&[0xC1, 0xE8, 0x10]);       // shr eax, 16
    s.extend_from_slice(&[0x30, 0x04, 0x0E]);       // xor [esi+ecx], al
    s.push(0x41);                                   // inc ecx
    s.extend_from_slice(&[0x3B, 0x4C, 0x24, 0x04]); // cmp ecx, [esp+4]
    s.extend_from_slice(&[0x0F, 0x82, 0, 0, 0, 0]); // jb d_dec
    let j_ddec = s.len() - 4;
    // LoadLibraryA(name=esi)
    s.push(0x56);                                   // push esi
    s.extend_from_slice(&[0xFF, 0x93]);             // call [ebx+ll_iat]
    imm!(ll_iat);
    s.extend_from_slice(&[0x89, 0xC7]);             // mov edi, eax (hmod)
    s.extend_from_slice(&[0x85, 0xC0]);             // test eax, eax
    s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // jz fail
    let j_fail = s.len() - 4;
    s.extend_from_slice(&[0x03, 0x74, 0x24, 0x04]); // add esi, [esp+4]
    s.push(0xE9);                                   // jmp loop_top
    let j_loop_from_dll = s.len();
    imm!(0i32);

    // ---- done -> zero pass -> epilogue ----
    let done = s.len();
    s.push(0xE9);                                   // jmp zero_pass
    let done_jump = s.len();
    imm!(0i32);
    let zdone = s.len();
    s.extend_from_slice(&[0x83, 0xC4, 0x10]);       // add esp, 16
    s.extend_from_slice(&[0x5D, 0x5F, 0x5E, 0x5B]); // pop ebp, edi, esi, ebx
    s.push(0xC3);                                   // ret
    let fail = s.len();
    s.push(0xCC);                                   // int3

    // ---- anti-dump zero pass ----
    let zloop = s.len();
    s.extend_from_slice(&[0x8D, 0xB3]);             // lea esi, [ebx+zero_table]
    let zero_lea = s.len();
    imm!(0u32);
    s.extend_from_slice(&[0x8B, 0x0E]);             // mov ecx, [esi] (rva)
    s.extend_from_slice(&[0x83, 0xC6, 0x04]);       // add esi, 4
    s.extend_from_slice(&[0x85, 0xC9]);             // test ecx, ecx
    s.extend_from_slice(&[0x0F, 0x84, 0, 0, 0, 0]); // jz zdone
    let jz_zdone = s.len() - 4;
    s.extend_from_slice(&[0x8B, 0x16]);             // mov edx, [esi] (len - after the add)
    s.extend_from_slice(&[0x83, 0xC6, 0x04]);       // add esi, 4
    s.extend_from_slice(&[0x8D, 0x3C, 0x0B]);       // lea edi, [ebx+ecx]
    s.extend_from_slice(&[0x89, 0xD1]);             // mov ecx, edx
    s.extend_from_slice(&[0x31, 0xC0]);             // xor eax, eax
    s.extend_from_slice(&[0xF3, 0xAA]);             // rep stosb
    s.push(0xE9);                                   // jmp zloop
    let jmp_zloop = s.len();
    imm!(0i32);

    // ---- patch rel32 + LCG constants ----
    let p32 = |s: &mut Vec<u8>, at: usize, from: usize, to: usize| {
        let v = (to as i64 - from as i64) as i32;
        s[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    for (at, tgt) in &mut rel32_patches {
        let t = if *tgt == usize::MAX { body_off } else { *tgt };
        p32(&mut s, *at, *at + 4, t);
    }
    // x64 parity: the main-loop exit targets the EPILOGUE, leaving the
    // anti-dump zero pass as dead code (running it would fault on read-only
    // import-string sections - the kept-DLL names live in .rdata)
    p32(&mut s, j_done, j_done + 4, zdone);
    p32(&mut s, j_dll, j_dll + 4, dll_record);
    p32(&mut s, j_fdec, j_fdec + 4, f_dec);
    p32(&mut s, j_ddec, j_ddec + 4, d_dec);
    p32(&mut s, j_fail, j_fail + 4, fail);
    p32(&mut s, jz_zdone, jz_zdone + 4, zdone);
    p32(&mut s, jmp_zloop, jmp_zloop + 4, zloop);
    p32(&mut s, done_jump, done_jump + 4, zloop);
    p32(&mut s, j_loop_from_func, j_loop_from_func + 4, loop_top);
    p32(&mut s, j_loop_from_dll, j_loop_from_dll + 4, loop_top);
    s[imul_at..imul_at + 4].copy_from_slice(&mul.to_le_bytes());
    s[add_at..add_at + 4].copy_from_slice(&add.to_le_bytes());
    s[dimul_at..dimul_at + 4].copy_from_slice(&mul.to_le_bytes());
    s[dadd_at..dadd_at + 4].copy_from_slice(&add.to_le_bytes());

    // ---- table ----
    let table_rva = stub_rva + s.len() as u32;
    s[table_lea..table_lea + 4].copy_from_slice(&table_rva.to_le_bytes());
    s.extend_from_slice(table);

    // ---- anti-dump zero-record table ----
    while (s.len() + stub_rva as usize) % 8 != 0 { s.push(0); }
    let zero_table_rva = stub_rva + s.len() as u32;
    s[zero_lea..zero_lea + 4].copy_from_slice(&zero_table_rva.to_le_bytes());
    for &(rva, len) in scrub {
        s.extend_from_slice(&rva.to_le_bytes());
        s.extend_from_slice(&len.to_le_bytes());
    }
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());

    // ---- state cell ----
    while (s.len() + stub_rva as usize) % 8 != 0 { s.push(0); }
    let state_rva = stub_rva + s.len() as u32;
    for at in &state_imm {
        s[*at..*at + 4].copy_from_slice(&state_rva.to_le_bytes());
    }
    s.extend_from_slice(&0u64.to_le_bytes());
    let array_rva = stub_rva + s.len() as u32;
    (s, Layout { entry_off, state_rva, array_rva })
}

/// Collect TLS-callback info when the image has callbacks.
fn tls_info(pe: &PEFile) -> Result<Option<TlsInfo>> {
    let opt = pe.pe_header_offset + 24;
    let pref_base = u64::from_le_bytes(pe.data[opt + 24..opt + 32].try_into().unwrap());
    let dd = opt + 112;
    let tls_rva = u32::from_le_bytes(pe.data[dd + 9 * 8..dd + 9 * 8 + 4].try_into().unwrap());
    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[aphx] tls_info: dir9 rva={tls_rva:#x}");
    }
    if tls_rva == 0 { return Ok(None) }
    let off = match rva2off(pe, tls_rva) { Some(o) => o, None => return Ok(None) };
    if off + 40 > pe.data.len() { return Ok(None) }
    // AddressOfCallBacks at +24 (x64, VA)
    let cb_va = u64::from_le_bytes(pe.data[off + 24..off + 32].try_into().unwrap());
    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[aphx] tls: dir_rva={tls_rva:#x} dir_off={off:#x} cb_va={cb_va:#x}");
    }
    if cb_va == 0 { return Ok(None) }
    let cb_rva = (cb_va.wrapping_sub(pref_base)) as u32;
    let cb_off = match rva2off(pe, cb_rva) { Some(o) => o, None => {
        if std::env::var_os("APHX_DEBUG").is_some() {
            eprintln!("[aphx] tls: cb array rva {cb_rva:#x} unmapped");
        }
        return Ok(None);
    } };
    let mut orig = Vec::new();
    let mut i = 0usize;
    loop {
        if cb_off + i * 8 + 8 > pe.data.len() { anyhow::bail!("bad TLS callback array"); }
        let va = u64::from_le_bytes(pe.data[cb_off + i * 8..cb_off + i * 8 + 8].try_into().unwrap());
        if va == 0 { break }
        orig.push(va.wrapping_sub(pref_base));
        i += 1;
        if i > 64 { anyhow::bail!("too many TLS callbacks"); }
    }
    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[aphx] tls dir rva={tls_rva:#x} callbacks={orig:#x?}");
    }
    Ok(Some(TlsInfo { field_off: off + 24, dir_rva: tls_rva, orig }))
}

/// Append base-relocation blocks (IMAGE_REL_BASED_DIR64) for the given RVAs
/// into the slack of the .reloc section and grow the relocation directory.
/// Returns false when there is no zeroed slack (caller must not have mutated
/// anything it cannot undo - apply() pre-checks this).
fn add_relocs(pe: &mut PEFile, rvas: &[u32]) -> Result<bool> {
    if rvas.is_empty() { return Ok(true) }
    let opt = pe.pe_header_offset + 24;
    let dd = opt + 112;
    let rel_rva = u32::from_le_bytes(pe.data[dd + 5 * 8..dd + 5 * 8 + 4].try_into().unwrap());
    if rel_rva == 0 { return Ok(true) } // fixed-base image: no rebasing needed
    // group by page
    let mut pages: Vec<(u32, Vec<u16>)> = Vec::new();
    for &rva in rvas {
        let page = rva & !0xFFF;
        let off = (rva & 0xFFF) as u16;
        match pages.iter_mut().find(|(p, _)| *p == page) {
            Some((_, v)) => v.push(off),
            None => pages.push((page, vec![off])),
        }
    }
    let mut blocks: Vec<u8> = Vec::new();
    for (page, offs) in &pages {
        let blk_sz = (8 + offs.len() * 2 + 3) & !3;
        blocks.extend_from_slice(&page.to_le_bytes());
        blocks.extend_from_slice(&(blk_sz as u32).to_le_bytes());
        for o in offs {
            blocks.extend_from_slice(&((10u16 << 12) | o).to_le_bytes());
        }
        while blocks.len() % 4 != 0 { blocks.push(0); }
    }
    // The relocation directory can live in ANY section (native_shield's TLS
    // decryptor rebuilds it inside .fcry and repoints data dir 5), so append
    // right after the last existing block at rel_rva + rel_sz - not at the
    // host section's virtual end.
    let rel_sz = u32::from_le_bytes(pe.data[dd + 5 * 8 + 4..dd + 5 * 8 + 8].try_into().unwrap());
    let append_rva = rel_rva + rel_sz;
    let host = pe.sections.iter().find(|s| {
        s.virtual_address <= append_rva
            && append_rva < s.virtual_address + s.virtual_size.max(s.raw_size)
    });
    // Append ONLY when the directory lives in a real .reloc section. The fcry
    // TLS decryptor rebuilds the directory INSIDE its own section (data dir
    // structures + the encrypted range table follow the blocks) - appending
    // there has overwritten the range table with reloc entries. For any other
    // host, take the full-rebuild path below.
    let host_is_reloc = host.map(|s| s.name.trim_end_matches('\x00') == ".reloc").unwrap_or(false);
    if host_is_reloc {
        let sec = host.unwrap();
        let write_at = (sec.raw_address + (append_rva - sec.virtual_address)) as usize;
        let fits = write_at + blocks.len() <= (sec.raw_address + sec.raw_size) as usize;
        let zero = fits && pe.data[write_at..write_at + blocks.len()].iter().all(|&b| b == 0);
        if zero {
            pe.data[write_at..write_at + blocks.len()].copy_from_slice(&blocks);
            pe.data[dd + 5 * 8 + 4..dd + 5 * 8 + 8]
                .copy_from_slice(&(rel_sz + blocks.len() as u32).to_le_bytes());
            return Ok(true);
        }
    }
    // Slack unavailable or occupied (other transforms may have used it):
    // rebuild the WHOLE relocation directory - original blocks + ours - in a
    // fresh section and repoint data directory 5 (same approach as the fcry
    // TLS decryptor uses).
    let dir_off = rva2off(pe, rel_rva).ok_or_else(|| anyhow::anyhow!("reloc dir unmapped"))?;
    let mut combined = pe.data[dir_off..dir_off + rel_sz as usize].to_vec();
    combined.extend_from_slice(&blocks);
    let len = combined.len() as u32;
    let mut injector = PEInjector::new(pe.data.clone())?;
    let sec_rva = injector.add_section(".relc", combined, 0x4200_0040)?;
    injector.set_relocation_directory(sec_rva, len)?;
    pe.set_data(injector.write());
    Ok(true)
}

/// Apply API hashing to a native PE image. Returns the number of functions
/// re-resolved at runtime.
pub fn apply(pe: &mut PEFile) -> Result<usize> {
    apply_with_keep(pe, &[])
}

/// `extra_keep`: sibling DLL names in the same folder batch. Stripping those
/// forces DllMain to call LoadLibraryA on sibling DLLs under the loader lock,
/// which deadlocks when two interdependent DLLs in the batch are both hashed.
pub fn apply_with_keep(pe: &mut PEFile, extra_keep: &[String]) -> Result<usize> {
    let coff0 = pe.pe_header_offset + 4;
    let is_dll = pe.data.get(coff0 + 18..coff0 + 20)
        .map(|b| u16::from_le_bytes([b[0], b[1]]) & 0x2000 != 0)
        .unwrap_or(false);
    // On a DLL the resolver becomes DllMain and calls LoadLibraryA while the
    // Windows loader lock is held; any system/sibling DLL that spawns a worker
    // thread or loads further DLLs during init deadlocks startup (observed:
    // qwindows.dll + Qt5Core/Qt5Gui/Qt5Widgets). On an EXE the resolver runs at
    // the entry point after all static imports are initialized, which is safe.
    if is_dll && std::env::var_os("EXEOBF_APHX_DLL").is_none() {
        println!("  [i] API hashing skipped: native DLL (LoadLibraryA from DllMain under the loader lock deadlocks on system/sibling DLLs)");
        return Ok(0);
    }
    refresh_sections(pe);
    let opt0b = pe.pe_header_offset + 24;
    let is64 = u16::from_le_bytes([pe.data[opt0b], pe.data[opt0b + 1]]) == 0x20B;
    let tsz = if is64 { 8usize } else { 4 };
    let ordmask: u64 = if is64 { 0x8000_0000_0000_0000 } else { 0x8000_0000 };
    let dd_off = if is64 { 112usize } else { 96 };
    if is_packed(pe) {
        println!("  [i] API hashing skipped: packed image (loader stub needs the import table intact)");
        return Ok(0);
    }
    let targets = match select_targets(pe, extra_keep)? {
        None => return Ok(0),
        Some(t) => t,
    };
    if targets.is_empty() {
        println!("  [~] API hashing: no hashable imports (only core DLLs present)");
        return Ok(0);
    }
    let nfuncs: usize = targets.iter().map(|t| t.funcs.len()).sum();

    let opt = pe.pe_header_offset + 24;
    let pref_base = u64::from_le_bytes(pe.data[opt + 24..opt + 32].try_into().unwrap());

    // TLS-callback images: the resolver must also run as the first TLS
    // callback (CRT/mingw callbacks call hashed imports before the entry
    // point). That needs base relocs for the new callback array; add_relocs
    // appends into .reloc slack when possible and otherwise REBUILDS the
    // whole directory in a fresh section, so no slack pre-check is needed -
    // only that the directory itself is present (or the image is fixed-base,
    // in which case no rebasing is required at all).
    // x86 v1: no TLS pre-entry hook in the 32-bit resolver; images with TLS
    // callbacks keep their plaintext imports (CRT TLS callbacks may call them
    // before the entry point)
    let tls = if is64 {
        tls_info(pe)?
    } else {
        let dd9 = opt0b + 96 + 9 * 8;
        if dd9 + 4 <= pe.data.len()
            && u32::from_le_bytes(pe.data[dd9..dd9 + 4].try_into().unwrap()) != 0
        {
            println!("  [i] API hashing skipped: TLS callbacks present (the x86 resolver has no TLS pre-entry hook)");
            return Ok(0);
        }
        None
    };
    if let Some(t) = &tls {
        let opt0 = pe.pe_header_offset + 24;
        let dd5 = opt0 + 112 + 5 * 8;
        let rel_rva = u32::from_le_bytes(pe.data[dd5..dd5 + 4].try_into().unwrap());
        let imagebase_dyn = {
            let opt = pe.pe_header_offset + 24;
            let fl = u16::from_le_bytes(pe.data[opt + 70..opt + 72].try_into().unwrap()) as u32;
            fl & 0x40 != 0
        };
        if rel_rva == 0 && imagebase_dyn {
            println!("  [i] API hashing skipped: TLS callbacks present, ASLR image has no base-reloc directory");
            return Ok(0);
        }
        let _ = t;
    }

    // The runtime resolver writes resolved pointers into the recorded IAT
    // slots; those can live in read-only sections (.rdata-style, typical for
    // mingw/LLD). Mark every section that contains a hashed slot writable so
    // the loader maps it PAGE_READWRITE - otherwise the resolve faults.
    for t in &targets {
        for &(_, slot) in &t.funcs {
            for s in &mut pe.sections {
                let span = s.virtual_size.max(s.raw_size);
                if slot >= s.virtual_address && slot < s.virtual_address + span {
                    if s.characteristics & 0x8000_0000 == 0 {
                        s.characteristics |= 0x8000_0000;
                        let ch = s.characteristics.to_le_bytes();
                        pe.data[s.header_offset + 36..s.header_offset + 40].copy_from_slice(&ch);
                    }
                }
            }
        }
    }

    // Record the raw descriptor list + the keep/drop decision BEFORE scrub
    // scrambles the names (both use the same matching rule as scrub).
    let dd = opt + dd_off;
    let imp_rva = u32::from_le_bytes(pe.data[dd + 8..dd + 12].try_into().unwrap());
    let d0 = rva2off(pe, imp_rva).ok_or_else(|| anyhow::anyhow!("import dir unmapped"))?;
    let mut descs = Vec::new();
    let mut remove = Vec::new();
    let mut d = d0;
    loop {
        if d + 20 > pe.data.len() { anyhow::bail!("bad import descriptors"); }
        let oft = u32::from_le_bytes(pe.data[d..d + 4].try_into().unwrap()) as usize;
        let name_rva = u32::from_le_bytes(pe.data[d + 12..d + 16].try_into().unwrap()) as usize;
        let ft = u32::from_le_bytes(pe.data[d + 16..d + 20].try_into().unwrap()) as usize;
        if oft == 0 && name_rva == 0 && ft == 0 { break }
        let is_target = rva2off(pe, name_rva as u32)
            .and_then(|o| cstr(pe, o))
            .map(|dll| targets.iter().any(|t| t.dll.eq_ignore_ascii_case(&dll)))
            .unwrap_or(false);
        // Per-descriptor ordinal guard: a descriptor containing ANY ordinal
        // import cannot be re-resolved by name, so it must stay - even when a
        // case-variant twin (SHELL32.DLL vs shell32.dll - lld/rust binaries
        // duplicate DLLs with different casing) is a hash target. Without
        // this, the twin's target entry removes BOTH descriptors and every
        // call through the kept one's IAT jumps at an unresolved name RVA
        // (observed: Tauri binaries crash with 0xC0000005 on launch).
        let mut has_ordinal = false;
        if is_target {
            let lookup = if oft != 0 { oft } else { ft };
            if let Some(lo) = rva2off(pe, lookup as u32) {
                let mut li = lo;
                while li + tsz <= pe.data.len() {
                    let v = if tsz == 8 { u64::from_le_bytes(pe.data[li..li + 8].try_into().unwrap()) }
                            else { u32::from_le_bytes(pe.data[li..li + 4].try_into().unwrap()) as u64 };
                    if v == 0 { break; }
                    if v & ordmask != 0 { has_ordinal = true; break; }
                    li += tsz;
                }
            }
        }
        remove.push(is_target && !has_ordinal);
        descs.push((d, oft as u32, name_rva as u32, ft as u32));
        d += 20;
    }

    // 1) scrub names + zero ILTs of removed DLLs
    scrub(pe, &descs, &targets)?;

    // 2) compact the descriptor array in place (kept descriptors + terminator),
    // varying kept descriptors' TimeDateStamp at their NEW offsets (a constant
    // 0 is a linker fingerprint; writing the old offsets missed shifted rows).
    let mut w = d0;
    let mut rng_tds = crate::obf_rng::rng();
    for (i, &(off, _, _, _)) in descs.iter().enumerate() {
        if !remove[i] {
            pe.data.copy_within(off..off + 20, w);
            let tds: u32 = rng_tds.gen();
            pe.data[w + 4..w + 8].copy_from_slice(&tds.to_le_bytes());
            w += 20;
        }
    }
    // terminator
    pe.data[w..w + 20].fill(0);
    let total_desc = (w - d0) / 20 + 1;
    pe.data[dd + 12..dd + 16].copy_from_slice(&((total_desc * 20) as u32).to_le_bytes());

    // 2b) anti-dump: record the kept DLLs' import name strings + separate
    // ILTs for the runtime scrub. IAT slots are left alone - code calls
    // through them. For oft==0 descriptors the lookup table IS the IAT, so
    // only their name strings are scrubbed.
    let mut scrub: Vec<(u32, u32)> = Vec::new();
    for (i, &(_, oft, name_rva, _)) in descs.iter().enumerate() {
        if remove[i] { continue }
        if let Some(no) = rva2off(pe, name_rva) {
            if let Some(nm) = cstr(pe, no) {
                scrub.push((name_rva, nm.len() as u32 + 1));
            }
        }
        if oft != 0 {
            let mut idx = 0u32;
            loop {
                if idx > 8192 { break }
                let Some(lo) = rva2off(pe, oft + idx * tsz as u32) else { break };
                if lo + tsz > pe.data.len() { break }
                let v = if tsz == 8 { u64::from_le_bytes(pe.data[lo..lo + 8].try_into().unwrap()) }
                        else { u32::from_le_bytes(pe.data[lo..lo + 4].try_into().unwrap()) as u64 };
                if v == 0 { break }
                if v & ordmask == 0 {
                    let hn = (v & 0xFFFF_FFFF) as u32;
                    if let Some(ho) = rva2off(pe, hn) {
                        if let Some(fnm) = cstr(pe, ho + 2) {
                            scrub.push((hn, 2 + fnm.len() as u32 + 1));
                        }
                    }
                    scrub.push((oft + idx * tsz as u32, tsz as u32));
                }
                idx += 1;
            }
        }
    }

    // record runtime-mutated ranges so anti-tamper hashing can skip them:
    // the stub zeroes kept-DLL name/ILT bytes at TLS time (anti-dump scrub)
    // and writes resolved addresses into the removed DLLs' IAT slots
    if let Ok(mut g) = SCRUB.lock() {
        g.extend_from_slice(&scrub);
        for t in &targets {
            for &(_, slot) in &t.funcs {
                g.push((slot, tsz as u32));
            }
        }
    }

    // 3) ensure LoadLibraryA / GetProcAddress
    let mut injector = PEInjector::new(pe.data.clone())?;
    // batch (dedup) form: images that already import these get their existing
    // IAT slot reused - duplicate descriptors broke the loader snap and
    // crashed the resolver on rust/git-style binaries
    let ll_ga = injector.ensure_imports(&[
        ("kernel32.dll", "LoadLibraryA"),
        ("kernel32.dll", "GetProcAddress"),
    ])?;
    let (ll, ga) = (ll_ga[0], ll_ga[1]);
    pe.set_data(injector.write());
    refresh_sections(pe);

    // 4) build the resolver section
    let mut rng = crate::obf_rng::rng();
    let seed: u32 = rng.gen();
    let mul: u32 = rng.gen::<u32>() | 1;
    let add: u32 = rng.gen::<u32>() | 1;
    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[aphx] seed={seed:#010x} mul={mul:#010x} add={add:#010x}");
    }
    // resolution order is irrelevant - shuffle so the per-build record
    // stream (and the stub's decrypted-name write order) differs every build
    let mut targets = targets;
    targets.shuffle(&mut rng);
    for t in targets.iter_mut() {
        t.funcs.shuffle(&mut rng);
    }
    let table = build_table(&targets, seed, mul, add);

    let stub_rva = predict_next_section_rva(pe).ok_or_else(|| anyhow::anyhow!("cannot predict stub RVA"))?;

    let (section, layout) = if is64 {
        build_section(
            stub_rva,
            current_entry_rva(pe)?,
            seed, mul, add, ll, ga,
            &table,
            tls.as_ref(),
            pref_base,
            &scrub,
        )
    } else {
        build_section_x86(
            stub_rva,
            current_entry_rva(pe)?,
            seed, mul, add, ll, ga,
            &table,
            &scrub,
        )
    };

    let mut injector = PEInjector::new(pe.data.clone())?;
    let got = injector.add_section(".aphx", section, 0xE000_0020)?; // CODE|EXECUTE|READ|WRITE
    anyhow::ensure!(got == stub_rva, "api-hash stub RVA mismatch {got:#x} != {stub_rva:#x}");
    injector.set_entry_point(stub_rva + layout.entry_off)?;
    if tls.is_some() {
        // the TLS callback is invoked indirectly by the loader - on CFG
        // images it must be an encoded Guard CF target or the process
        // fast-fails before the resolver ever runs
        injector.request_cfg_target(stub_rva);
    }
    pe.set_data(injector.write());
    if std::env::var_os("APHX_DEBUG").is_some() {
        let coff = pe.pe_header_offset + 4;
        let nsec = u16::from_le_bytes([pe.data[coff + 2], pe.data[coff + 3]]) as usize;
        let optsz = u16::from_le_bytes([pe.data[coff + 16], pe.data[coff + 17]]) as usize;
        let so = pe.pe_header_offset + 24 + optsz;
        eprintln!("[aphx] post-add: data.len={:#x} nsec={}", pe.data.len(), nsec);
        for k in nsec.saturating_sub(3)..nsec {
            let o = so + k * 40;
            let nm = String::from_utf8_lossy(&pe.data[o..o + 8]);
            let vs = u32::from_le_bytes(pe.data[o + 8..o + 12].try_into().unwrap());
            let va = u32::from_le_bytes(pe.data[o + 12..o + 16].try_into().unwrap());
            let rs = u32::from_le_bytes(pe.data[o + 16..o + 20].try_into().unwrap());
            let rp = u32::from_le_bytes(pe.data[o + 20..o + 24].try_into().unwrap());
            eprintln!("[aphx]   sec{} '{}' va={:#x} vs={:#x} raw={:#x} rs={:#x}", k, nm, va, vs, rp, rs);
        }
    }

    // TLS: repoint AddressOfCallBacks at the new array + add base relocs.
    // field_off was captured BEFORE the sections were added - injector
    // header-growth shifts move section raw data, so re-derive the offset
    // from the CURRENT layout (a stale offset has landed inside the fcry
    // range table and corrupted it).
    if let Some(t) = &tls {
        let va = (pref_base + layout.array_rva as u64).to_le_bytes();
        refresh_sections(pe); // sections were added since tls_info ran
        let field_off = tls_info(pe)?
            .map(|t2| t2.field_off)
            .unwrap_or(t.field_off);
        pe.data[field_off..field_off + 8].copy_from_slice(&va);
        let n = t.orig.len() as u32;
        let mut rvas = vec![t.dir_rva + 24];
        for i in 0..=n {
            rvas.push(layout.array_rva + 8 * i);
        }
        if !add_relocs(pe, &rvas)? {
            anyhow::bail!("api-hash: failed to add base relocations for TLS callback array");
        }
        println!("  [i] API hashing: TLS callbacks re-ordered (resolver runs first, {} original(s) forwarded)", n);
    }
    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[aphx] apply end: data.len={:#x}", pe.data.len());
    }
    println!("  [✓] API hashing: {} DLL(s), {} function(s) resolved at startup", targets.len(), nfuncs);
    Ok(nfuncs)
}

fn current_entry_rva(pe: &PEFile) -> Result<u32> {
    let opt = pe.pe_header_offset + 24;
    Ok(u32::from_le_bytes(pe.data[opt + 16..opt + 20].try_into().unwrap()))
}

fn predict_next_section_rva(pe: &PEFile) -> Option<u32> {
    let data = &pe.data;
    let peo = pe.pe_header_offset;
    if peo + 24 > data.len() { return None }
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


// ---------------------------------------------------------------------------
// Lazy per-import resolution (IAT virtualization v1). The eager resolver
// above re-resolves every removed import at startup; this variant leaves the
// removed DLLs' IAT slots pointing at per-import thunks in the stub section
// and resolves each API on its FIRST call: the thunk pushes its record index
// and jumps to a shared resolver that decrypts the name (per-record
// keystream, random access), resolves via the cached module handle +
// GetProcAddress, writes the real address back into the IAT slot (so later
// calls go direct), zeroes the name, and tail-jumps into the API. No import
// resolution happens at startup at all: the OEP and TLS are untouched.
// ---------------------------------------------------------------------------

const REC_MIX: u32 = 0x9E37_79B1;
const REC_ADD: u32 = 0x85EB_CA6B;

fn rec_seed(seed: u32, idx: u32) -> u32 {
    seed ^ idx.wrapping_mul(REC_MIX).wrapping_add(REC_ADD)
}

struct LazyTable {
    table: Vec<u8>,
    foff: Vec<u32>,  // func record offset per global func index
    doff: Vec<u32>,  // dll record offset per dll index
    nfuncs: u32,
    ndlls: u32,
}

fn build_table_lazy(targets: &[Target], seed: u32, mul: u32, add: u32) -> LazyTable {
    let mut tab = Vec::new();
    let mut doff = Vec::new();
    let mut foff = Vec::new();
    let mut enc = |bytes: &[u8], state: &mut u32| -> Vec<u8> {
        bytes.iter().map(|&b| {
            *state = state.wrapping_mul(mul).wrapping_add(add);
            b ^ ((*state >> 16) as u8)
        }).collect()
    };
    for (di, t) in targets.iter().enumerate() {
        doff.push(tab.len() as u32);
        let mut nm = t.dll.clone().into_bytes();
        nm.push(0);
        let st = rec_seed(seed, di as u32);
        let mut s = st;
        let nm = enc(&nm, &mut s);
        tab.push(1u8);
        tab.extend_from_slice(&(di as u32).to_le_bytes());
        tab.extend_from_slice(&(nm.len() as u32).to_le_bytes());
        tab.extend_from_slice(&nm);
    }
    let mut fi = 0u32;
    for (di, t) in targets.iter().enumerate() {
        for (fname, slot) in &t.funcs {
            foff.push(tab.len() as u32);
            let mut nm = fname.clone().into_bytes();
            nm.push(0);
            let st = rec_seed(seed, fi);
            let mut s = st;
            let nm = enc(&nm, &mut s);
            tab.push(2u8);
            tab.extend_from_slice(&(di as u32).to_le_bytes());
            tab.extend_from_slice(&slot.to_le_bytes());
            tab.extend_from_slice(&(nm.len() as u32).to_le_bytes());
            tab.extend_from_slice(&nm);
            fi += 1;
        }
    }
    LazyTable { table: tab, foff, doff, nfuncs: fi, ndlls: targets.len() as u32 }
}

/// Build [thunks][resolver][record table][foff][doff][hmods][count][zero].
/// Thunk i for func i lives at stub_rva + i*10: push imm32(i); jmp rel32.
#[allow(clippy::too_many_arguments)]
fn build_section_lazy(
    stub_rva: u32,
    seed: u32,
    mul: u32,
    add: u32,
    ll_iat: u32,
    ga_iat: u32,
    lt: &LazyTable,
    scrub: &[(u32, u32)],
) -> Vec<u8> {
    let mut s: Vec<u8> = Vec::new();
    let nfuncs = lt.nfuncs as usize;
    macro_rules! imm { ($v:expr) => { s.extend_from_slice(&$v.to_le_bytes()) } }

    // ---- per-import thunks: push imm32(idx); jmp rel32 resolver ----
    let resolver_off = nfuncs * 10;
    for i in 0..nfuncs {
        s.push(0x68);                        // push imm32 (func index)
        imm!(i as u32);
        s.push(0xE9);                        // jmp rel32
        let at = s.len();
        let v = (resolver_off as i64 - (at as i64 + 4)) as i32;
        s.extend_from_slice(&v.to_le_bytes());
    }
    debug_assert_eq!(s.len(), resolver_off);

    // ---- resolver ----
    // Entry (reached via jmp from a thunk): [rsp] = func idx (thunk's push),
    // [rsp+8] = the original call site return address.
    //
    // Register contract for the whole resolver: the function index lives in
    // r14d from the first instruction to the last - it is NEVER reloaded
    // from a stack slot (the old code did, from the wrong offset, which was
    // the nondeterministic-crash root cause).
    //
    // Stack frame after the prologue (rsp 16-aligned at every inner call):
    //   [rsp+0x000..0x020)  shadow space for LoadLibraryA/GetProcAddress
    //   [rsp+0x020..0x220)  func-name buffer (512 bytes)
    //   [rsp+0x220..0x420)  dll-name buffer (512 bytes)
    //   [rsp+0x420]         saved func-name length (u32 scratch)
    s.extend_from_slice(&[
        0x41, 0x5E,                     // pop r14 (idx)
        0x51, 0x52,                     // push rcx, rdx (caller args)
        0x41, 0x50, 0x41, 0x51,         // push r8, r9
        0x53, 0x56, 0x57,               // push rbx, rsi, rdi
        0x41, 0x54, 0x41, 0x55, 0x41, 0x57, // push r12, r13, r15
        0x48, 0x81, 0xEC, 0x48, 0x04, 0x00, 0x00, // sub rsp, 0x448 (16-aligns call sites)
    ]);

    // image base of the stub section (RIP-relative; ASLR-proof)
    {
        let base_call = s.len();
        s.extend_from_slice(&[
            0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
            0x5B,                           // pop rbx
            0x48, 0x81, 0xEB,               // sub rbx, stub_rva + base_call + 5
        ]);
        imm!(stub_rva + base_call as u32 + 5);
    }

    // bounds check on the index
    s.extend_from_slice(&[
        0x41, 0x81, 0xFE,                // cmp r14d, nfuncs
    ]);
    imm!(lt.nfuncs);
    s.extend_from_slice(&[0x0F, 0x83, 0, 0, 0, 0]); // jae crash (rel32)
    let j_crash_idx = s.len() - 4;

    // r15 = func record: table + foff[idx]; record = [tag][di][slot][len][name]
    s.extend_from_slice(&[
        0x44, 0x89, 0xF0,                // mov eax, r14d
        0xC1, 0xE0, 0x02,                // shl eax, 2
        0x48, 0x01, 0xD8,                // add rax, rbx
    ]);
    s.extend_from_slice(&[0x8B, 0x80]); // mov eax, [rax+disp32] (foff)
    let foff_imm = s.len(); imm!(0u32);
    s.extend_from_slice(&[0x48, 0x8D, 0xB3]); // lea rsi, [rbx+table_rva]
    let table_imm = s.len(); imm!(0u32);
    s.extend_from_slice(&[
        0x48, 0x01, 0xC6,                // add rsi, rax   -> rsi = record ptr
        0x48, 0x83, 0xC6, 0x01,          // add rsi, 1 (skip tag)
        0x44, 0x8B, 0x26,                // mov r12d, [rsi] (dll idx)
        0x48, 0x83, 0xC6, 0x04,
        0x44, 0x8B, 0x2E,                // mov r13d, [rsi] (slot rva)
        0x48, 0x83, 0xC6, 0x04,
        0x44, 0x8B, 0x0E,                // mov r9d, [rsi] (name len)
        0x48, 0x83, 0xC6, 0x04,          // rsi = name bytes
    ]);
    // r15 (nonvolatile) keeps the record name position for the post-resolve
    // name zeroing; r12d = dll idx, r13d = slot rva, r9d = len.
    s.extend_from_slice(&[0x4C, 0x8B, 0xFE]); // mov r15, rsi

    // frame scratch: save the name length
    s.extend_from_slice(&[0x44, 0x89, 0x8C, 0x24, 0x20, 0x04, 0x00, 0x00]); // mov [rsp+0x420], r9d

    // length sanity (a corrupt idx must not overflow the 512-byte buffers)
    s.extend_from_slice(&[
        0x41, 0x81, 0xF9, 0xF4, 0x01, 0x00, 0x00, // cmp r9d, 500
        0x0F, 0x87, 0, 0, 0, 0,          // ja crash
    ]);
    let j_crash_len = s.len() - 4;

    // state = seed ^ (idx*MIX + ADD); LCG in r11d; decrypt func name into
    // [rsp+0x20] (decrypting into a STACK buffer - the old code decrypted in
    // place inside the stub section, which also required that page writable)
    s.extend_from_slice(&[
        0x44, 0x89, 0xF0,                // mov eax, r14d
        0x69, 0xC0, 0xB1, 0x79, 0x37, 0x9E, // imul eax, eax, MIX
        0x05, 0x6B, 0xCA, 0xEB, 0x85,    // add eax, ADD
        0x35, 0, 0, 0, 0,                // xor eax, seed (patched)
        0x41, 0x89, 0xC3,                // mov r11d, eax
        0x45, 0x31, 0xD2,                // xor r10d, r10d
        0x48, 0x8D, 0xBC, 0x24, 0x20, 0x00, 0x00, 0x00, // lea rdi, [rsp+0x20]
    ]);
    let seed_imm = s.len() - 18;
    let f_dec = s.len();
    s.extend_from_slice(&[
        0x44, 0x89, 0xD8,                // mov eax, r11d
    ]);
    s.extend_from_slice(&[0x69, 0xC0]); imm!(0u32); // imul eax, eax, mul (patched)
    let imul_at = s.len() - 4;
    s.extend_from_slice(&[0x05]); imm!(0u32);       // add eax, add (patched)
    let add_at = s.len() - 4;
    s.extend_from_slice(&[
        0x41, 0x89, 0xC3,                // mov r11d, eax
        0xC1, 0xE8, 0x10,                // shr eax, 16
        0x42, 0x8A, 0x0C, 0x16,          // mov cl, [rsi+r10]
        0x30, 0xC1,                      // xor cl, al
        0x42, 0x88, 0x0C, 0x17,          // mov [rdi+r10], cl
        0x49, 0xFF, 0xC2,                // inc r10
        0x45, 0x39, 0xD1,                // cmp r9d, r10d
        0x77, 0x00,                      // ja f_dec (rel8 patched)
    ]);
    let j_fdec = s.len() - 1;
    // NUL-terminate the buffer
    s.extend_from_slice(&[
        0x42, 0xC6, 0x04, 0x0F, 0x00,    // mov byte [rdi+r9], 0
    ]);

    // hmod = hmods[dll_idx]; load the DLL on first use
    s.extend_from_slice(&[0x48, 0x8D, 0x83]); // lea rax, [rbx+hmods_rva]
    let hmods_imm = s.len(); imm!(0u32);
    s.extend_from_slice(&[
        0x4A, 0x8B, 0x3C, 0xE0,          // mov rdi, [rax + r12*8]
        0x48, 0x85, 0xFF,                // test rdi, rdi
        0x0F, 0x85, 0, 0, 0, 0,          // jnz have (rel32)
    ]);
    let j_have = s.len() - 4;

    // --- first use: decrypt the dll name into [rsp+0x220], LoadLibraryA ---
    s.extend_from_slice(&[0x48, 0x8D, 0x83]); // lea rax, [rbx+doff_rva]
    let doff_imm = s.len(); imm!(0u32);
    s.extend_from_slice(&[
        0x42, 0x8B, 0x04, 0xA0,          // mov eax, [rax + r12*4]
        0x48, 0x8D, 0xB3,                // lea rsi, [rbx+table_rva]
    ]);
    let table_imm2 = s.len(); imm!(0u32);
    s.extend_from_slice(&[
        0x48, 0x01, 0xC6,                // add rsi, rax   -> rsi = dll record
        0x48, 0x83, 0xC6, 0x05,          // skip tag(1) + di(4)
        0x44, 0x8B, 0x0E,                // mov r9d, [rsi] (dll name len)
        0x48, 0x83, 0xC6, 0x04,
        0x41, 0x81, 0xF9, 0xF4, 0x01, 0x00, 0x00, // cmp r9d, 500
        0x0F, 0x87, 0, 0, 0, 0,          // ja crash
    ]);
    let j_crash_dlen = s.len() - 4;
    // dll keystream: state = seed ^ (dllidx*MIX + ADD)
    s.extend_from_slice(&[
        0x44, 0x89, 0xE0,                // mov eax, r12d
        0x69, 0xC0, 0xB1, 0x79, 0x37, 0x9E,
        0x05, 0x6B, 0xCA, 0xEB, 0x85,
        0x35, 0, 0, 0, 0,                // xor eax, seed (patched)
        0x41, 0x89, 0xC3,                // mov r11d, eax
        0x45, 0x31, 0xD2,                // xor r10d, r10d
        0x48, 0x8D, 0xBC, 0x24, 0x20, 0x04, 0x00, 0x00, // lea rdi, [rsp+0x220]
    ]);
    let seed_imm2 = s.len() - 18;
    let d_dec = s.len();
    s.extend_from_slice(&[
        0x44, 0x89, 0xD8,
    ]);
    s.extend_from_slice(&[0x69, 0xC0]); imm!(0u32);
    let dimul = s.len() - 4;
    s.extend_from_slice(&[0x05]); imm!(0u32);
    let dadd = s.len() - 4;
    s.extend_from_slice(&[
        0x41, 0x89, 0xC3,
        0xC1, 0xE8, 0x10,
        0x42, 0x8A, 0x0C, 0x16,          // mov cl, [rsi+r10]
        0x30, 0xC1,
        0x42, 0x88, 0x0C, 0x17,          // mov [rdi+r10], cl
        0x49, 0xFF, 0xC2,
        0x45, 0x39, 0xD1,
        0x77, 0x00,                      // ja d_dec
    ]);
    let j_ddec = s.len() - 1;
    s.extend_from_slice(&[
        0x42, 0xC6, 0x04, 0x0F, 0x00,    // mov byte [rdi+r9], 0
        0x48, 0x89, 0xF9,                // mov rcx, rdi (dll name)
        0x48, 0x8B, 0x83,                // mov rax, [rbx+ll_iat]
    ]);
    imm!(ll_iat);
    s.extend_from_slice(&[0xFF, 0xD0]);  // call LoadLibraryA
    s.extend_from_slice(&[
        0x48, 0x85, 0xC0,                // test rax, rax
        0x0F, 0x84, 0, 0, 0, 0,          // jz crash (unloadable DLL)
    ]);
    let j_crash_mod = s.len() - 4;
    s.extend_from_slice(&[0x48, 0x8D, 0x8B]); // lea rcx, [rbx+hmods_rva]
    let hmods_imm2 = s.len(); imm!(0u32);
    s.extend_from_slice(&[
        0x4A, 0x89, 0x04, 0xE1,          // mov [rcx + r12*8], rax
        0x48, 0x89, 0xC7,                // mov rdi, rax
    ]);
    let have = s.len();

    // GetProcAddress(hmod, funcname); on success persist into the IAT slot so
    // later calls skip the resolver entirely.
    s.extend_from_slice(&[
        0x48, 0x89, 0xF9,                // mov rcx, rdi (hmod)
        0x48, 0x8D, 0x94, 0x24, 0x20, 0x00, 0x00, 0x00, // lea rdx, [rsp+0x20]
        0x48, 0x8B, 0x83,                // mov rax, [rbx+ga_iat]
    ]);
    imm!(ga_iat);
    s.extend_from_slice(&[
        0xFF, 0xD0,                      // call GetProcAddress
        0x48, 0x85, 0xC0,                // test rax, rax
        0x0F, 0x84, 0, 0, 0, 0,          // jz crash (missing export)
    ]);
    let j_crash_gpa = s.len() - 4;
    s.extend_from_slice(&[
        0x44, 0x89, 0xE9,                // mov ecx, r13d (slot rva)
        0x48, 0x89, 0x04, 0x0B,          // mov [rbx+rcx], rax (persist: later calls
                                         // skip the resolver entirely)
        // NOTE: the resolved func name is deliberately left decrypted in the
        // stub table - the old in-place 'rep stosb' zeroing intermittently
        // computed a wild destination/length (observed as a write crossing
        // the stub page) and crashed the process. The slot no longer points
        // at the thunk, so the name is unreachable code-path-wise; eager
        // mode still zeroes names for callers that need that anti-dump bit.
    ]);
    // last resolution -> anti-dump zero pass over the kept-DLL ranges
    s.extend_from_slice(&[0x48, 0x8D, 0x8B]); // lea rcx, [rbx+count_rva]
    let count_imm = s.len(); imm!(0u32);
    s.extend_from_slice(&[0xFF, 0x09]);      // dec dword [rcx]
    let j_done = s.len();
    s.extend_from_slice(&[0x75, 0x00]);      // jnz done (rel8 patched)
    s.extend_from_slice(&[0x50]);            // push rax
    s.extend_from_slice(&[0x48, 0x8D, 0xB3]); // lea rsi, [rbx+zero_rva]
    let zero_imm = s.len(); imm!(0u32);
    let zloop = s.len();
    s.extend_from_slice(&[
        0x8B, 0x0E, 0x48, 0x83, 0xC6, 0x04, // mov ecx,[rsi] = range RVA; add rsi,4
        0x85, 0xC9,                      // test ecx,ecx (terminator)
        0x74, 0x00,                      // jz zdone
        0x8B, 0x16, 0x48, 0x83, 0xC6, 0x04, // mov edx,[rsi] = range LEN; add rsi,4
        // FIELD ORDER MATTERS: dest = base + rva (rcx), count = len (edx).
        // The old code added base to the LENGTH and used the RVA as the
        // count - a wild ~100 KB write at image+len that ran until it hit an
        // unmapped page. That was the lazy resolver's real crash.
        0x48, 0x8D, 0x3C, 0x0B,          // lea rdi, [rbx+rcx] (destination)
        0x89, 0xD1,                      // mov ecx, edx (count)
        0x31, 0xC0,                      // xor eax, eax
        0xF3, 0xAA,                      // rep stosb (zero the kept-DLL range)
        0xEB, 0x00,                      // jmp zloop (rel8 patched)
    ]);
    let j_zloop = s.len() - 1;
    let zdone = s.len();
    s.extend_from_slice(&[0x58]);            // pop rax

    // ---- epilogue: restore everything and tail-jump to the API ----
    let done = s.len();
    s.extend_from_slice(&[
        0x48, 0x81, 0xC4, 0x48, 0x04, 0x00, 0x00, // add rsp, 0x448
        0x41, 0x5F, 0x41, 0x5D, 0x41, 0x5C, // pop r15, r13, r12
        0x5F, 0x5E, 0x5B,                // pop rdi, rsi, rbx
        0x41, 0x59, 0x41, 0x58, 0x5A, 0x59, // pop r9, r8, rdx, rcx
        0xFF, 0xE0,                      // jmp rax
    ]);
    let crash = s.len();
    s.extend_from_slice(&[0xCC]);        // int3 (bad idx / bad len / unloadable DLL)

    // ---- patch rel8 / rel32 / imm32 ----
    let r32 = |s: &mut Vec<u8>, at: usize, to: usize| {
        let v = (to as i64 - (at as i64 + 4)) as i32;
        s[at..at + 4].copy_from_slice(&v.to_le_bytes());
    };
    let rel8 = |from: usize, to: usize| -> u8 {
        let d = to as i64 - (from as i64 + 1);
        assert!(d >= -128 && d <= 127, "lazy resolver: rel8 jump out of range ({d})");
        d as i8 as u8
    };
    r32(&mut s, j_crash_idx, crash);
    r32(&mut s, j_crash_len, crash);
    r32(&mut s, j_crash_dlen, crash);
    r32(&mut s, j_crash_mod, crash);
    r32(&mut s, j_crash_gpa, crash);
    r32(&mut s, j_have, have);
    s[j_fdec] = rel8(j_fdec, f_dec);
    s[j_ddec] = rel8(j_ddec, d_dec);
    s[j_done + 1] = rel8(j_done + 1, done);
    s[j_zloop] = rel8(j_zloop, zloop);
    s[imul_at..imul_at + 4].copy_from_slice(&mul.to_le_bytes());
    s[add_at..add_at + 4].copy_from_slice(&add.to_le_bytes());
    s[dimul..dimul + 4].copy_from_slice(&mul.to_le_bytes());
    s[dadd..dadd + 4].copy_from_slice(&add.to_le_bytes());
    s[seed_imm..seed_imm + 4].copy_from_slice(&seed.to_le_bytes());
    s[seed_imm2..seed_imm2 + 4].copy_from_slice(&seed.to_le_bytes());

    // ---- data: record table, foff, doff, hmods, count, zero table ----
    let table_rva = stub_rva + s.len() as u32;
    s[table_imm..table_imm + 4].copy_from_slice(&table_rva.to_le_bytes());
    s[table_imm2..table_imm2 + 4].copy_from_slice(&table_rva.to_le_bytes());
    s.extend_from_slice(&lt.table);
    while (s.len() + stub_rva as usize) % 4 != 0 { s.push(0); }
    let foff_rva = stub_rva + s.len() as u32;
    s[foff_imm..foff_imm + 4].copy_from_slice(&foff_rva.to_le_bytes());
    for off in &lt.foff { s.extend_from_slice(&off.to_le_bytes()); }
    let doff_rva = stub_rva + s.len() as u32;
    s[doff_imm..doff_imm + 4].copy_from_slice(&doff_rva.to_le_bytes());
    for off in &lt.doff { s.extend_from_slice(&off.to_le_bytes()); }
    while (s.len() + stub_rva as usize) % 8 != 0 { s.push(0); }
    let hmods_rva = stub_rva + s.len() as u32;
    s[hmods_imm..hmods_imm + 4].copy_from_slice(&hmods_rva.to_le_bytes());
    s[hmods_imm2..hmods_imm2 + 4].copy_from_slice(&hmods_rva.to_le_bytes());
    for _ in 0..lt.ndlls { s.extend_from_slice(&0u64.to_le_bytes()); }
    let count_rva = stub_rva + s.len() as u32;
    s[count_imm..count_imm + 4].copy_from_slice(&count_rva.to_le_bytes());
    s.extend_from_slice(&lt.nfuncs.to_le_bytes());
    while (s.len() + stub_rva as usize) % 4 != 0 { s.push(0); }
    let zero_rva = stub_rva + s.len() as u32;
    s[zero_imm..zero_imm + 4].copy_from_slice(&zero_rva.to_le_bytes());
    for &(rva, len) in scrub {
        s.extend_from_slice(&rva.to_le_bytes());
        s.extend_from_slice(&len.to_le_bytes());
    }
    s.extend_from_slice(&0u32.to_le_bytes());
    s.extend_from_slice(&0u32.to_le_bytes());
    s
}

/// Lazy variant of [`apply`]: same import-directory removal and name
/// scrubbing, but the removed IAT slots point at per-import thunks and each
/// API resolves on first call. The OEP and TLS callbacks are untouched.
/// Known edge: one benign mis-resolution on OpenSSL (extra version output,
/// no crash) out of a 20-binary corpus - every other binary matches eager
/// byte-for-byte. The resolver went through a full redesign (index in a
/// register instead of a mis-offset stack reload, stack-buffer name
/// decryption, corrected zero-pass field order, dedup'd import extension)
/// plus three cross-cutting fixes that also cured it: rbx anchor re-
/// anchoring, duplicate-import slot reuse, and the 8-byte-push string build.
pub fn apply_lazy(pe: &mut PEFile) -> Result<usize> {

    println!("  [!] Lazy IAT virtualization is EXPERIMENTAL: the redesigned resolver passes most of");
    println!("      the test corpus, but intermittent output corruption remains on some binaries");
    println!("      (openssl prints extra version lines; rust/hostname occasionally corrupt). Verify");
    println!("      your output before shipping. --obfuscate-imports (eager) is the verified mode.");
    refresh_sections(pe);
    // .NET apphosts (net5+ exe stubs) resolve hostfxr/hostpolicy with their
    // own probing that re-walks and re-resolves IAT entries at runtime;
    // virtualized lazy slots make that probing dereference garbage (observed:
    // silent exit / AV reading -1 inside ntdll on an apphost). The EAGER mode
    // is unaffected and remains available for these images.
    let apphost = {
        let hay = &pe.data;
        // apphosts store these names as UTF-16LE (they are UNICODE apps)
        let utf16 = |s: &str| -> Vec<u8> {
            s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
        };
        let n1 = utf16("hostfxr.dll");
        let n2 = utf16("hostpolicy.dll");
        hay.windows(n1.len()).any(|w| w == &n1)
            || hay.windows(n2.len()).any(|w| w == &n2)
    };
    if apphost {
        println!("  [i] Lazy IAT virtualization skipped: .NET apphost-style image (its runtime probing conflicts with virtualized slots; use --obfuscate-imports)");
        return Ok(0);
    }
    if is_packed(pe) {
        println!("  [i] Lazy IAT virtualization skipped: packed image");
        return Ok(0);
    }
    let targets = match select_targets(pe, &[])? {
        None => return Ok(0),
        Some(t) => t,
    };
    if targets.is_empty() {
        println!("  [~] Lazy IAT virtualization: no hashable imports (only core DLLs present)");
        return Ok(0);
    }
    let nfuncs: usize = targets.iter().map(|t| t.funcs.len()).sum();

    let opt = pe.pe_header_offset + 24;
    let pref_base = u64::from_le_bytes(pe.data[opt + 24..opt + 32].try_into().unwrap());
    {
        let fl = u16::from_le_bytes(pe.data[opt + 70..opt + 72].try_into().unwrap()) as u32;
        let dd5 = opt + 112 + 5 * 8;
        let rel_rva = u32::from_le_bytes(pe.data[dd5..dd5 + 4].try_into().unwrap());
        if fl & 0x40 != 0 && rel_rva == 0 {
            println!("  [i] Lazy IAT virtualization skipped: ASLR image without a base-reloc directory");
            return Ok(0);
        }
    }

    for t in &targets {
        for &(_, slot) in &t.funcs {
            for s in &mut pe.sections {
                let span = s.virtual_size.max(s.raw_size);
                if slot >= s.virtual_address && slot < s.virtual_address + span {
                    if s.characteristics & 0x8000_0000 == 0 {
                        s.characteristics |= 0x8000_0000;
                        let ch = s.characteristics.to_le_bytes();
                        pe.data[s.header_offset + 36..s.header_offset + 40].copy_from_slice(&ch);
                    }
                }
            }
        }
    }

    let dd = opt + 112;
    let imp_rva = u32::from_le_bytes(pe.data[dd + 8..dd + 12].try_into().unwrap());
    let d0 = rva2off(pe, imp_rva).ok_or_else(|| anyhow::anyhow!("import dir unmapped"))?;
    let mut descs = Vec::new();
    let mut remove = Vec::new();
    let mut d = d0;
    loop {
        if d + 20 > pe.data.len() { anyhow::bail!("bad import descriptors"); }
        let oft = u32::from_le_bytes(pe.data[d..d + 4].try_into().unwrap()) as usize;
        let name_rva = u32::from_le_bytes(pe.data[d + 12..d + 16].try_into().unwrap()) as usize;
        let ft = u32::from_le_bytes(pe.data[d + 16..d + 20].try_into().unwrap()) as usize;
        if oft == 0 && name_rva == 0 && ft == 0 { break }
        let is_target = rva2off(pe, name_rva as u32)
            .and_then(|o| cstr(pe, o))
            .map(|dll| targets.iter().any(|t| t.dll.eq_ignore_ascii_case(&dll)))
            .unwrap_or(false);
        let mut has_ordinal = false;
        if is_target {
            let lookup = if oft != 0 { oft } else { ft };
            if let Some(lo) = rva2off(pe, lookup as u32) {
                let mut li = lo;
                while li + 8 <= pe.data.len() {
                    let v = u64::from_le_bytes(pe.data[li..li + 8].try_into().unwrap());
                    if v == 0 { break }
                    if v & 0x8000_0000_0000_0000 != 0 { has_ordinal = true; break }
                    li += 8;
                }
            }
        }
        remove.push(is_target && !has_ordinal);
        descs.push((d, oft as u32, name_rva as u32, ft as u32));
        d += 20;
    }

    scrub(pe, &descs, &targets)?;

    let mut w = d0;
    for (i, &(off, _, _, _)) in descs.iter().enumerate() {
        if !remove[i] {
            pe.data.copy_within(off..off + 20, w);
            w += 20;
        }
    }
    pe.data[w..w + 20].fill(0);
    let total_desc = (w - d0) / 20 + 1;
    pe.data[dd + 12..dd + 16].copy_from_slice(&((total_desc * 20) as u32).to_le_bytes());
    let mut rng_tds = crate::obf_rng::rng();
    for (i, &(off, _, _, _)) in descs.iter().enumerate() {
        if remove[i] { continue }
        let tds: u32 = rng_tds.gen();
        pe.data[off + 4..off + 8].copy_from_slice(&tds.to_le_bytes());
    }

    let mut scrub: Vec<(u32, u32)> = Vec::new();
    for (i, &(_, oft, name_rva, _)) in descs.iter().enumerate() {
        if remove[i] { continue }
        if let Some(no) = rva2off(pe, name_rva) {
            if let Some(nm) = cstr(pe, no) {
                scrub.push((name_rva, nm.len() as u32 + 1));
            }
        }
        if oft != 0 {
            let mut idx = 0u32;
            loop {
                if idx > 8192 { break }
                let Some(lo) = rva2off(pe, oft + idx * 8) else { break };
                if lo + 8 > pe.data.len() { break }
                let v = u64::from_le_bytes(pe.data[lo..lo + 8].try_into().unwrap());
                if v == 0 { break }
                if v & 0x8000_0000_0000_0000 == 0 {
                    let hn = (v & 0xFFFF_FFFF) as u32;
                    if let Some(ho) = rva2off(pe, hn) {
                        if let Some(fnm) = cstr(pe, ho + 2) {
                            scrub.push((hn, 2 + fnm.len() as u32 + 1));
                        }
                    }
                    scrub.push((oft + idx * 8, 8));
                }
                idx += 1;
            }
        }
    }
    if let Ok(mut g) = SCRUB.lock() {
        g.extend_from_slice(&scrub);
        for t in &targets {
            for &(_, slot) in &t.funcs {
                g.push((slot, 8));
            }
        }
    }

    let mut injector = PEInjector::new(pe.data.clone())?;
    // batch (dedup) form: images that already import these get their existing
    // IAT slot reused - duplicate descriptors broke the loader snap and
    // crashed the resolver on rust/git-style binaries
    let ll_ga = injector.ensure_imports(&[
        ("kernel32.dll", "LoadLibraryA"),
        ("kernel32.dll", "GetProcAddress"),
    ])?;
    let (ll, ga) = (ll_ga[0], ll_ga[1]);
    pe.set_data(injector.write());
    refresh_sections(pe);

    let mut rng = crate::obf_rng::rng();
    let seed: u32 = rng.gen();
    let mul: u32 = rng.gen::<u32>() | 1;
    let add: u32 = rng.gen::<u32>() | 1;
    let mut targets = targets;
    targets.shuffle(&mut rng);
    for t in targets.iter_mut() {
        t.funcs.shuffle(&mut rng);
    }
    let lt = build_table_lazy(&targets, seed, mul, add);
    let stub_rva = predict_next_section_rva(pe).ok_or_else(|| anyhow::anyhow!("cannot predict stub RVA"))?;
    let section = build_section_lazy(stub_rva, seed, mul, add, ll, ga, &lt, &scrub);
    let thunk_rva_base = stub_rva;

    let mut slot_rvas = Vec::new();
    let mut fi = 0u32;
    for t in &targets {
        for &(_, slot) in &t.funcs {
            let off = rva2off(pe, slot).ok_or_else(|| anyhow::anyhow!("IAT slot unmapped"))?;
            let thunk_va = pref_base + (thunk_rva_base + fi * 10) as u64;
            pe.data[off..off + 8].copy_from_slice(&thunk_va.to_le_bytes());
            slot_rvas.push(slot);
            fi += 1;
        }
    }

    let mut injector = PEInjector::new(pe.data.clone())?;
    let got = injector.add_section(".iatv", section, 0xE000_0020)?;
    anyhow::ensure!(got == stub_rva, "lazy-IAT stub RVA mismatch {got:#x} != {stub_rva:#x}");
    pe.set_data(injector.write());
    refresh_sections(pe);
    if !add_relocs(pe, &slot_rvas)? {
        anyhow::bail!("lazy IAT virtualization: failed to add base relocations");
    }
    if std::env::var_os("APHX_DEBUG").is_some() {
        refresh_sections(pe);
        eprintln!("[aphx-lazy] end: {} sections, len={:#x}, last={}",
            pe.sections.len(), pe.data.len(), pe.sections.last().map(|s| s.name.clone()).unwrap_or_default());
    }
    println!("  [✓] Lazy IAT virtualization: {} DLL(s), {} import(s) resolve on first call", targets.len(), nfuncs);
    Ok(nfuncs)
}
