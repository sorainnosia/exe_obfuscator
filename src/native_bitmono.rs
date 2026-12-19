//! Native-PE counterparts of the BitMono-parity protections.
//!
//! - `native_call_indirect` -- CallToCalli analog for native code: direct
//!   `E8 rel32` calls are routed through per-site trampolines that load the
//!   target via a delta-encoded slot and `call` a register (x64: r11; x86:
//!   eax). Static disassembly loses every direct call edge; debuggers cannot
//!   follow the target without emulating the slot math.
//!
//!   The trampolines are position-INDEPENDENT by construction: the slot holds
//!   (target - slot) (x64) or (target - next_insn) (x86), so no base
//!   relocations are needed, the image loads at any base (ASLR included),
//!   and NO existing byte moves - the 5-byte call site becomes a 5-byte
//!   `jmp` to the trampoline. Works for 32-bit and 64-bit native EXEs and
//!   DLLs.
//!
//!   Safety: a call is only converted when its rel32 target lands in an
//!   executable section at a plausible function PROLOGUE (push rbp/rXX,
//!   sub rsp/mov rbp, sub esp, xor patterns) - the chance that data bytes
//!   simultaneously look like E8 + an in-range rel32 pointing at a prologue
//!   is negligible. Import thunks (jmp [IAT]) never match the prologue
//!   filter, so IAT calls are untouched.
//!
//! - `native_junk_padding` -- BillionNops/anti-disassembly analog: alignment
//!   padding runs (0xCC/0x90) between functions are partially replaced with
//!   random bytes so linear disassemblers (IDA/dnSpy native) desynchronize.
//!   Padding is never executed and never referenced, so this cannot break
//!   runtime behavior.
//!
//! The remaining BitMono passes have no native equivalent and are documented
//! as such: ObjectReturnType/LocalVariableEncoding (managed signatures and
//! local slots), AntiDnSpy/SuppressIldasm (CLR metadata), ldftn/calli
//! (managed-only instruction). The AntiDebugBreakpoints analog for native is
//! already covered by the RDTSC-free anti-debug layers plus the timing trap
//! being IL-level by design.

use crate::advanced_obfuscator::PEFile;
use anyhow::{Context, Result};

fn rd32(data: &[u8], off: usize) -> u32 {
    if off + 4 <= data.len() {
        u32::from_le_bytes(data[off..off + 4].try_into().unwrap())
    } else { 0 }
}

fn rva_to_file_offset(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let span = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + span {
            return Some(s.raw_address as usize + (rva - s.virtual_address) as usize);
        }
    }
    None
}

/// Append `bytes` to a dedicated executable carrier section; returns the
/// section RVA where the bytes landed. Passes the size to `obf_carrier` up
/// front so the section is created pre-grown in ONE coherent splice (the
/// two-stage create-then-grow dance corrupts images whose headers needed
/// growth, e.g. tight 32-bit layouts).
fn append_exec_section(pe: &mut PEFile, bytes: &[u8]) -> Result<u32> {
    let need = bytes.len();
    let (car_idx, car_rva, car_off) = match crate::dotnet::obf_carrier(pe, need) {
        Some(v) => v,
        None => anyhow::bail!("no header room for the native trampoline section"),
    };
    // existing-carrier path does not pre-grow for `need`: refuse rather than
    // risk the two-stage splice (native images do not have a .obf carrier)
    {
        let s = &pe.sections[car_idx];
        let used = car_off - s.raw_address as usize;
        if used + need > s.raw_size as usize {
            anyhow::bail!("existing .obf carrier too small for native trampolines");
        }
    }
    let raw_size = pe.sections[car_idx].raw_size as usize;
    if car_off + raw_size > pe.data.len() {
        // obf_carrier writes the section header but leaves the file short;
        // the caller must extend it to cover the full aligned raw area
        pe.data.resize(car_off + raw_size, 0);
    }
    pe.data[car_off..car_off + need].copy_from_slice(bytes);
    // make the carrier executable + readable (native stubs live here)
    {
        let h = pe.sections[car_idx].header_offset;
        let ch = (rd32(&pe.data, h + 36) | 0x2000_0000 | 0x4000_0000) & !0x0200_0000;
        pe.data[h + 36..h + 40].copy_from_slice(&ch.to_le_bytes());
        pe.sections[car_idx].characteristics = ch;
    }
    // cover the carrier in SizeOfImage (the fresh-create path leaves it stale)
    {
        let opt = pe.pe_header_offset + 24;
        let sec_align = rd32(&pe.data, opt + 32).max(0x1000) as u64;
        let max_end = pe.sections.iter()
            .map(|s| s.virtual_address as u64 + s.virtual_size.max(s.raw_size) as u64)
            .max().unwrap_or(0);
        let size_image = ((max_end + sec_align - 1) / sec_align * sec_align) as u32;
        pe.data[opt + 56..opt + 60].copy_from_slice(&size_image.to_le_bytes());
    }
    Ok(car_rva)
}

/// Is the byte pattern at `off` a plausible function prologue for `x64`?
fn is_prologue(pe: &PEFile, off: usize, x64: bool) -> bool {
    let d = &pe.data;
    let b0 = match d.get(off) { Some(&b) => b, None => return false };
    if x64 {
        match b0 {
            0x55 => true,                              // push rbp
            0x53 | 0x56 | 0x57 => true,                // push rbx/rsi/rdi
            0x33 => true,                              // xor r32, r32
            0x40 => matches!(d.get(off + 1), Some(0x53..=0x5F)), // REX + push forms
            0x45 => d.get(off + 1) == Some(&0x33),      // xor r8d, r8d
            0x41 => matches!(d.get(off + 1), Some(0x54..=0x5F)), // push r8-r15
            0x48 => matches!(d.get(off + 1),
                Some(0x89) | Some(0x83) | Some(0x81) | Some(0x8B) | Some(0x8D)
                | Some(0x31) | Some(0x33) | Some(0xEC)),
            _ => false,
        }
    } else {
        match b0 {
            0x55 => true,                              // push ebp
            0x53 | 0x56 | 0x57 => true,                // push ebx/esi/edi
            0x33 => true,                              // xor r32, r32
            0x83 => true,                              // sub esp, imm8
            0x81 => true,                              // sub esp, imm32
            0x8B => d.get(off + 1) == Some(&0xFF),      // mov edi, edi (hotpatch)
            0x51 | 0x52 => true,                       // push ecx/edx
            _ => false,
        }
    }
}

/// Native CallToCalli analog (see module docs). Converts up to `max_sites`
/// direct `E8 rel32` calls into trampoline-indirect calls. 32-bit and 64-bit
/// native PEs (EXE and DLL); reloc-free and ASLR-safe by design.
pub fn native_call_indirect(pe: &mut PEFile, max_sites: usize) -> Result<usize> {
    macro_rules! bail_warn {
        ($($arg:tt)*) => {{
            eprintln!("  [!] native-calli skipped for this image: {}", format!($($arg)*));
            return Ok(0);
        }};
    }
    // .NET images: the managed bitmono passes apply instead
    if crate::dotnet::locate_streams_pub(pe).is_ok() { bail_warn!("managed image (use --dotnet-calli)"); }
    let opt = pe.pe_header_offset + 24;
    if opt + 2 > pe.data.len() { bail_warn!("truncated optional header"); }
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let x64 = match magic {
        0x20B => true,
        0x10B => false,
        _ => bail_warn!("unknown optional-header magic {magic:#x}"),
    };
    // machine: x86-64 / x86 only (ARM64 shares the 0x20B magic - never emit
    // AMD64 trampolines into an ARM64 image)
    let machine = u16::from_le_bytes([pe.data[pe.pe_header_offset + 4], pe.data[pe.pe_header_offset + 5]]);
    if !(machine == 0x8664 || machine == 0x14C) { bail_warn!("machine {machine:#x} not supported (x86/x64 only)"); }
    if (machine == 0x8664) != x64 { bail_warn!("machine/magic mismatch ({machine:#x} vs {magic:#x})"); }
    // console/GUI only
    let subsystem = u16::from_le_bytes([pe.data[opt + 68], pe.data[opt + 69]]);
    if !(2..=3).contains(&subsystem) { bail_warn!("subsystem {subsystem} not supported"); }
    let image_base: u64 = if x64 {
        u64::from_le_bytes(pe.data[opt + 24..opt + 32].try_into().unwrap())
    } else {
        rd32(&pe.data, opt + 28) as u64
    };
    let _ = image_base; // deltas make the image base irrelevant

    // ---- collect candidates ----
    struct Site { call_off: usize, call_rva: u32, target_rva: u32 }
    let mut sites: Vec<Site> = Vec::new();
    for sec in pe.sections.clone() {
        if sec.characteristics & 0x2000_0000 == 0 { continue } // executable only
        let start = sec.raw_address as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        let mut i = start;
        while i + 5 <= end && sites.len() < max_sites {
            if pe.data[i] == 0xE8 {
                let rel = rd32(&pe.data, i + 1) as i32;
                let call_rva = sec.virtual_address + (i - start) as u32;
                let target_rva = (call_rva as i64 + 5 + rel as i64) as u32;
                if let Some(t_off) = rva_to_file_offset(pe, target_rva) {
                    if is_prologue(pe, t_off, x64) {
                        sites.push(Site { call_off: i, call_rva, target_rva });
                        i += 5;
                        continue;
                    }
                }
            }
            i += 1;
        }
    }
    if sites.is_empty() { bail_warn!("no direct calls to prologue-validated targets"); }
    sites.truncate(max_sites);

    // ---- build trampolines ----
    let stub_size = if x64 { 32usize } else { 28 };
    let mut stubs: Vec<u8> = Vec::with_capacity(sites.len() * stub_size);

    // first pass: emit stub bodies with placeholder-relative fields; final
    // deltas are filled once the section RVA is known.
    for (idx, s) in sites.iter().enumerate() {
        let _ = (idx, s);
        if x64 {
            // lea r11,[rip+slot] (REX.W+R = 0x4C; 0x49 would set REX.B and
            // turn rm=101 into [r13+disp32]!) ; add r11,[r11] ; call r11 ;
            // jmp back ; slot dq
            let mut v = Vec::with_capacity(32);
            v.extend_from_slice(&[0x4C, 0x8D, 0x1D, 0, 0, 0, 0]);   // disp32 patched later
            v.extend_from_slice(&[0x4F, 0x03, 0x1B]);               // add r11,[r11]
            v.extend_from_slice(&[0x41, 0xFF, 0xD3]);               // call r11
            v.extend_from_slice(&[0xE9, 0, 0, 0, 0]);               // jmp back patched later
            v.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);         // slot dq patched later
            while v.len() < 32 { v.push(0x90) }
            stubs.extend_from_slice(&v);
        } else {
            // call next; pop eax; mov ecx,[eax+d32]; add eax,ecx; call eax; jmp back; slot dd
            let mut v = Vec::with_capacity(28);
            v.extend_from_slice(&[0xE8, 0, 0, 0, 0]);               // call $+5
            v.push(0x58);                                           // pop eax
            v.extend_from_slice(&[0x8B, 0x88, 0, 0, 0, 0]);         // mov ecx,[eax+d32] patched
            v.extend_from_slice(&[0x03, 0xC1]);                     // add eax, ecx
            v.extend_from_slice(&[0xFF, 0xD0]);                     // call eax
            v.extend_from_slice(&[0xE9, 0, 0, 0, 0]);               // jmp back patched
            v.extend_from_slice(&[0, 0, 0, 0]);                     // slot dd patched
            while v.len() < 28 { v.push(0x90) }
            stubs.extend_from_slice(&v);
        }
    }

    let sec_rva = append_exec_section(pe, &stubs)?;

    // second pass: patch stub internals (now that the section RVA is known)
    // and the call sites.
    for (idx, site) in sites.iter().enumerate() {
        let stub_rva = sec_rva + (idx * stub_size) as u32;
        let stub_off = rva_to_file_offset(pe, stub_rva).context("stub RVA unmapped")?;
        if x64 {
            let slot_rva = stub_rva + 24; // dq lives at offset 24
            // lea disp32 (at stub_off+3) = slot_rva - (stub_rva + 7)
            let d = (slot_rva as i64 - (stub_rva as i64 + 7)) as i32;
            pe.data[stub_off + 3..stub_off + 7].copy_from_slice(&d.to_le_bytes());
            // slot delta = target - slot as a SIGN-EXTENDED 64-bit value:
            // add r11,[r11] is a 64-bit add, so a zero-extended u32 delta
            // would carry into bit 32 and produce a non-canonical address.
            let delta = (site.target_rva as i64 - slot_rva as i64) as u64;
            pe.data[stub_off + 24..stub_off + 32].copy_from_slice(&delta.to_le_bytes());
            // jmp back (at stub_off+13) rel32 = (call_rva+5) - (stub_rva+18)
            let jb = (site.call_rva as i64 + 5 - (stub_rva as i64 + 18)) as i32;
            pe.data[stub_off + 14..stub_off + 18].copy_from_slice(&jb.to_le_bytes());
        } else {
            // layout: E8(5) 58(1) 8B 88 d32(6) 03 C1(2) FF D0(2) E9 rel32(5) = 21B, slot dd at 21
            // pop eax returns stub_rva+5 (address after the 5-byte call)
            let next_rva = stub_rva + 5;
            let slot_rva = stub_rva + 21;
            // mov ecx,[eax+d32]: opcode at +6, ModRM at +7, d32 at +8..12
            let d = (slot_rva as i64 - next_rva as i64) as i32;
            pe.data[stub_off + 8..stub_off + 12].copy_from_slice(&d.to_le_bytes());
            // slot delta = target - next_rva (adds to eax which holds next_rva)
            let delta = site.target_rva.wrapping_sub(next_rva);
            pe.data[stub_off + 21..stub_off + 25].copy_from_slice(&delta.to_le_bytes());
            // jmp rel32 at +17..21; back target = call_rva+5 measured from stub_rva+21
            let jb = (site.call_rva as i64 + 5 - (stub_rva as i64 + 21)) as i32;
            pe.data[stub_off + 17..stub_off + 21].copy_from_slice(&jb.to_le_bytes());
        }
        // patch the call site: E8 rel32 -> E9 rel32 (jmp to stub)
        let rel = (stub_rva as i64 - (site.call_rva as i64 + 5)) as i32;
        let co = site.call_off;
        pe.data[co] = 0xE9;
        pe.data[co + 1..co + 5].copy_from_slice(&rel.to_le_bytes());
    }

    println!("  [✓] Native call indirection: {} direct calls routed via delta-encoded trampolines ({} bit)",
             sites.len(), if x64 { 64 } else { 32 });
    Ok(sites.len())
}

/// Native anti-disassembly analog: replace interior bytes of alignment
/// padding runs (0xCC/0x90, >= 8 bytes) in executable sections with random
/// garbage so linear disassemblers desynchronize. Padding is never executed.
/// (rva, len) of every alignment run `native_junk_padding` will modify.
/// Exposed so the anti-tamper self-hash can exclude exactly those ranges
/// (the hash is computed BEFORE this pass runs - mutating them after
/// baking the expected hash made every legitimate launch fail silently).
pub fn junk_padding_runs(pe: &PEFile) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    for sec in pe.sections.clone() {
        if sec.characteristics & 0x2000_0000 == 0 { continue }
        let start = sec.raw_address as usize;
        let end = (start + sec.raw_size as usize).min(pe.data.len());
        let mut i = start;
        // last non-padding byte seen (None at the section start). Only a
        // padding run that follows a TERMINATOR (ret / jmp / int3, possibly
        // via earlier padding) or starts at the section boundary is provably
        // unreachable. Compilers also emit 0x90 padding INSIDE functions
        // (loop alignment, intrinsic NOP slides) which IS executed - desyncing
        // those corrupts the code (verified: an 8x-nop function died with
        // SIGILL before this guard existed).
        let mut prev_sig: Option<u8> = None;
        while i < end {
            let b = pe.data[i];
            if b == 0xCC || b == 0x90 {
                let run_start = i;
                while i < end && (pe.data[i] == 0xCC || pe.data[i] == 0x90) { i += 1 }
                let run_len = i - run_start;
                let unreachable = match prev_sig {
                    None => true, // section start
                    Some(p) => matches!(p, 0xC2 | 0xC3 | 0xE9 | 0xEB | 0xCC),
                };
                if run_len >= 8 && unreachable {
                    // the interior bytes only (2 boundary bytes stay padding)
                    out.push((sec.virtual_address + (run_start - start) as u32 + 2,
                              (run_len - 4) as u32));
                }
            } else {
                prev_sig = Some(b);
                i += 1;
            }
        }
    }
    // Exclude runs that something in the image POINTS AT. Rust/LLVM binaries
    // interleave tiny tail thunks (jmp rax / jmp [rip+d]) with CC padding,
    // and jump tables / pdata records can target addresses that land INSIDE
    // those padding fields (verified: an .rdata table pointed at 0xa305d0,
    // the interior of a "padding" run - junking it made strongdb exec exit
    // silently at seed 1). A genuinely unreachable run has no incoming
    // pointer; any hit means the bytes are referenceable. (Also matches
    // VA-low32 form: base 0x400000/0x140000000 have a zero low half, so RVA
    // and absolute-VA dwords coincide in the image.)
    if !out.is_empty() {
        let mut ptrs: Vec<u32> = Vec::with_capacity(pe.data.len() / 4);
        let mut i = 0usize;
        while i + 4 <= pe.data.len() {
            ptrs.push(u32::from_le_bytes([pe.data[i], pe.data[i + 1], pe.data[i + 2], pe.data[i + 3]]));
            i += 4;
        }
        ptrs.sort_unstable();
        out.retain(|&(rva, len)| {
            let end = rva.wrapping_add(len);
            let lo = ptrs.partition_point(|&p| p < rva);
            !(lo < ptrs.len() && ptrs[lo] < end)
        });
    }
    out
}

pub fn native_junk_padding(pe: &mut PEFile, fcrypt_ranges: &[(u32, u32)], runs: Option<&[(u32, u32)]>) -> Result<usize> {
    let mut rng = crate::obf_rng::rng();
    use rand::RngCore as _;
    // Fill either the caller-supplied run list (the SAME list the anti-tamper
    // skip registration used, so hash exclusions and fills agree byte for
    // byte) or a fresh scan when there is no skip list to stay consistent
    // with (no anti-tamper).
    let scanned;
    let runs: &[(u32, u32)] = match runs {
        Some(r) => r,
        None => { scanned = junk_padding_runs(pe); &scanned }
    };
    let mut n = 0usize;
    // ranges occupied by encrypted function bodies (fcrypt): a padding run
    // adjacent to an encrypted blob can sit INSIDE the blob's runtime
    // decrypt/re-encrypt window even when its on-disk bytes look like plain
    // CC padding (verified: junking the run after an encrypted `ff 25` IAT
    // thunk made strongdb exec exit 3; the thunk's ciphertext ended in c3,
    // which qualified the following CC field as "after a terminator").
    let excluded = |rva: u32, len: u32| {
        let end = rva.saturating_add(len) as u64;
        fcrypt_ranges.iter().any(|&(s, l)| {
            // 64-byte slack: the runtime decrypt/re-encrypt window can be
            // wider than the recorded body range (alignment/block granularity)
            let e = s as u64 + l as u64 + 64;
            (rva as u64) < e && end > s as u64 - 64.min(s as u64)
        })
    };
    for &(rva, len) in runs {
        let Some(off) = rva_to_file_offset(pe, rva) else { continue };
        if off + len as usize > pe.data.len() { continue }
        if excluded(rva, len) { continue }
        let mut buf = vec![0u8; len as usize];
        rng.fill_bytes(&mut buf);
        pe.data[off..off + len as usize].copy_from_slice(&buf);
        n += 1;
    }
    if n > 0 {
        println!("  [✓] Native padding desync: {n} alignment run(s) filled with junk bytes")
    }
    Ok(n)
}

/// --decoy-checks (native): append an unreferenced decoy section with
/// plausible validator code bytes and fake failure strings (ASCII + UTF-16) -
/// misdirection for crackers browsing strings/disassembly; the real licensing
/// stubs are unaffected. Shared by the single-file and folder pipelines.
pub fn inject_decoy_license_checks(pe: &mut crate::advanced_obfuscator::PEFile) -> Result<()> {
    use rand::Rng;
    let mut g = crate::obf_rng::rng();
    let mut data: Vec<u8> = Vec::new();
    for _ in 0..3 {
        data.extend_from_slice(&[0x55, 0x8B, 0xEC]); // push ebp; mov ebp,esp
        for _ in 0..g.gen_range(24..64usize) { data.push(g.gen()) }
        data.push(0xC3); // ret
        data.push(0);
        while data.len() % 4 != 0 { data.push(0) }
    }
    for m in ["Invalid license key.", "License expired.", "Activation required.",
              "Registration failed.", "Thank you for registering.",
              "Serial number accepted."] {
        data.extend_from_slice(m.as_bytes());
        data.push(0);
        while data.len() % 4 != 0 { data.push(0) }
        let wide: Vec<u8> = m.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        data.extend_from_slice(&wide);
        data.extend_from_slice(&[0, 0]);
        while data.len() % 4 != 0 { data.push(0) }
    }
    for n in ["ValidateLicense", "CheckRegistration", "VerifyActivation",
              "ValidateSerial", "EnsureLicensed"] {
        data.extend_from_slice(n.as_bytes());
        data.push(0);
    }
    let mut injector = crate::pe_injector::PEInjector::new(pe.data.clone())?;
    match injector.add_section(".rdata", data, 0x4000_0040) {
        Ok(_) => {
            pe.set_data(injector.write());
            // the injected section changed the header + section table; every
            // later consumer must see the new layout (stale sections would
            // map RVAs to wrong file offsets)
            crate::native_shield::resync_sections(pe);
            println!("  [✓] decoy license checks: fake validator strings/code embedded");
        }
        Err(e) => println!("  [!] decoy-check section failed: {e}"),
    }
    Ok(())
}
