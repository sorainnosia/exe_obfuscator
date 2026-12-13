# Extract native_guard_x86.obj -> GUARD_X86_CODE + stub offsets, and generate
# src/native_locks_x86.rs. Run after assembling native_guard_x86.asm with ml.exe.
import struct

ROOT = r"C:\Users\jkene\Dropbox\sorainnosia.com\rust\pdfmaker\exe_obfuscator"

d = open(ROOT + r"\c_loader\src\native_guard_x86.obj", "rb").read()
mach, nsec, _, symptr, nsyms, opthdr, _ = struct.unpack_from("<HHIIIHH", d, 0)
secbase = 20 + opthdr
text = None
for i in range(nsec):
    o = secbase + i * 40
    name = d[o:o + 8].rstrip(b"\0").decode()
    if name.startswith(".text"):
        size = struct.unpack_from("<I", d, o + 16)[0]
        rawptr = struct.unpack_from("<I", d, o + 20)[0]
        assert struct.unpack_from("<H", d, o + 32)[0] == 0, "relocations present"
        text = d[rawptr:rawptr + size]
assert text, "no .text"

strtab = symptr + nsyms * 18
def symname(o):
    a, b = struct.unpack_from("<II", d, o)
    if a == 0:
        so = strtab + b
        e = d.index(b"\0", so)
        return d[so:e].decode()
    return d[o:o + 8].rstrip(b"\0").decode()

want = {"_adbg32": "ADBG32_OFF", "_exp32": "EXP32_OFF", "_hwid32": "HWID32_OFF",
        "_admp32": "ADMP32_OFF", "_atmp32": "ATMP32_OFF", "_pstr32": "PSTR32_OFF",
        "_ser32": "SER32_OFF", "_pwd32": "PWD32_OFF", "_vm32": "VM32_OFF", "_trial32": "TRIAL32_OFF", "_lic32": "LIC32_OFF", "_szLicExt": "SZLICEXT_OFF",
        "_szVmSvc": "SZVMSVC_OFF", "_szVmFile": "SZVMFILE_OFF", "_szVmProc": "SZVMPROC_OFF",
        "_szDbgWnd": "SZDBGWND_OFF", "_szDbgWnd2": "SZDBGWND2_OFF", "_szDbgProc": "SZDBGPROC_OFF", "_szFrida": "SZFRIDA_OFF",
        "_szSerPrompt": "SZSER_OFF", "_szPwdPrompt": "SZPWD_OFF",
        "_szSubkey": "SZSUBKEY_OFF", "_szVal": "SZVAL_OFF"}
i, offs = 0, {}
while i < nsyms:
    o = symptr + i * 18
    nm = symname(o)
    val, secno = struct.unpack_from("<Ih", d, o + 8)
    if nm in want:
        offs[want[nm]] = val
    aux = d[o + 17]
    i += 1 + aux
assert len(offs) == len(want), offs

arr = "pub const GUARD_X86_CODE: &[u8] = &[\n"
for j in range(0, len(text), 16):
    arr += "    " + " ".join("0x%02X," % b for b in text[j:j + 16]) + "\n"
arr += "];\n"
for k in ["ADBG32_OFF", "EXP32_OFF", "HWID32_OFF", "ADMP32_OFF", "ATMP32_OFF", "PSTR32_OFF", "SER32_OFF", "PWD32_OFF", "VM32_OFF", "SZSUBKEY_OFF", "SZVAL_OFF", "SZSER_OFF", "SZPWD_OFF", "SZVMSVC_OFF", "SZVMFILE_OFF", "SZVMPROC_OFF", "TRIAL32_OFF", "LIC32_OFF", "SZLICEXT_OFF", "SZDBGWND_OFF", "SZDBGWND2_OFF", "SZDBGPROC_OFF", "SZFRIDA_OFF"]:
    arr += "const %s: usize = 0x%x;\n" % (k, offs[k])

header = '''//! 32-bit (PE32) native guard stubs: `--anti-debug`, `--expire-date`,
//! `--hwid-lock`, `--anti-dump` and `--anti-tamper` for unmanaged x86
//! EXEs/DLLs - the PE32 counterparts of native_locks.rs / expiry_lock.rs /
//! anti_dump.rs / the native_shield anti-tamper stub.
//!
//! The bytes are ml.exe-assembled from `c_loader/src/native_guard_x86.asm`
//! (zero relocations verified at extraction; see c_loader/extract_guard.py)
//! with SENTINEL imm32 values patched at obfuscation time:
//!   5EED00NN  IAT slot RVAs (batch ensure_imports, loader-filled)
//!   5EED01NN  data RVAs (strings / range table, predicted-relative)
//!   5EED10NN  self-position (patched to stub_rva + offset of the `pop`)
//!   5EED20NN  baked values (expire FILETIME, expected hwid, tamper seed/hash)
//!   5EED30NN  original entry RVA
//!
//! Semantics mirror the x64 stubs: hwid/tamper deny via ExitProcess(1) /
//! stack-corruption int3, expiry executes UD2, hwid fails OPEN when the
//! MachineGuid is unreadable, and every stub tail-jumps to the previous
//! entry so they chain with each other and other pre-entry layers. The
//! SHA-1 is the handwritten position-independent port (sha1_32) - CryptoAPI
//! is not loader-lock safe and the hwid stub runs as the DLL entry point.

use anyhow::Result;
use rand::Rng;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

'''

body = '''
struct Imp {
    sentinel: u32,
    dll: &'static str,
    name: &'static str,
}

const ADBG32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0001, dll: "kernel32.dll", name: "CheckRemoteDebuggerPresent" },
    Imp { sentinel: 0x5EED_0002, dll: "ntdll.dll", name: "NtQueryInformationProcess" },
    Imp { sentinel: 0x5EED_0003, dll: "kernel32.dll", name: "ExitProcess" },
    Imp { sentinel: 0x5EED_0082, dll: "kernel32.dll", name: "GetThreadContext" },
    Imp { sentinel: 0x5EED_0083, dll: "user32.dll", name: "FindWindowA" },
    Imp { sentinel: 0x5EED_0084, dll: "ntdll.dll", name: "NtSetInformationThread" },
    Imp { sentinel: 0x5EED_0085, dll: "kernel32.dll", name: "CreateToolhelp32Snapshot" },
    Imp { sentinel: 0x5EED_0086, dll: "kernel32.dll", name: "Process32FirstW" },
    Imp { sentinel: 0x5EED_0087, dll: "kernel32.dll", name: "Process32NextW" },
    Imp { sentinel: 0x5EED_0088, dll: "kernel32.dll", name: "CloseHandle" },
    Imp { sentinel: 0x5EED_00A5, dll: "kernel32.dll", name: "GetCurrentProcessId" },
    Imp { sentinel: 0x5EED_00A6, dll: "kernel32.dll", name: "Module32FirstW" },
    Imp { sentinel: 0x5EED_00A7, dll: "kernel32.dll", name: "Module32NextW" },
];

const HWID32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0011, dll: "advapi32.dll", name: "RegOpenKeyExA" },
    Imp { sentinel: 0x5EED_0018, dll: "advapi32.dll", name: "RegQueryValueExA" },
    Imp { sentinel: 0x5EED_0019, dll: "advapi32.dll", name: "RegCloseKey" },
    Imp { sentinel: 0x5EED_0003, dll: "kernel32.dll", name: "ExitProcess" },
];

const ADMP32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0031, dll: "kernel32.dll", name: "VirtualProtect" },
];

/// Replace every occurrence of the sentinel imm32 with `value`; a missing
/// sentinel means the assembled bytes drifted - hard error.
fn patch32_all(code: &mut [u8], sentinel: u32, value: u32, what: &str) -> Result<usize> {
    let pat = sentinel.to_le_bytes();
    let mut n = 0;
    let mut i = 0;
    while i + 4 <= code.len() {
        if code[i..i + 4] == pat {
            code[i..i + 4].copy_from_slice(&value.to_le_bytes());
            n += 1;
            i += 4;
        } else {
            i += 1;
        }
    }
    anyhow::ensure!(n > 0, "guard32: sentinel {sentinel:#x} ({what}) not found");
    Ok(n)
}

/// Patch a self-position sentinel: the imm32 sits in `mov eax, imm32` (B8)
/// immediately after the `call $+5; pop ebx/ebp` pair, so the pop instruction
/// is 2 bytes before the immediate. Value = stub_rva + pop offset.
fn patch_self(code: &mut [u8], sentinel: u32, predicted: u32) -> Result<()> {
    let pat = sentinel.to_le_bytes();
    let pos = code.windows(4).position(|w| w == pat)
        .ok_or_else(|| anyhow::anyhow!("guard32: self sentinel {sentinel:#x} missing"))?;
    anyhow::ensure!(pos >= 2 && (code[pos - 2] == 0x5B || code[pos - 2] == 0x5D) && code[pos - 1] == 0xB8,
        "guard32: self sentinel {sentinel:#x} not in the expected pop/mov encoding");
    let val = predicted.wrapping_add((pos - 2) as u32);
    code[pos..pos + 4].copy_from_slice(&val.to_le_bytes());
    Ok(())
}

/// RVA of the loader-filled IAT slot for `dll`!`name` in the CURRENT image
/// bytes: walks EVERY import descriptor's FirstThunk array and keeps the LAST
/// match (the loader-live one when duplicates exist). PE32-aware (4-byte
/// thunks). This is the ground truth the stub must bake - ensure_imports'
/// returned slot can go stale when a later rebuild shifts the import area.
fn live_iat_slot32(data: &[u8], dll: &str, name: &str) -> Option<u32> {
    let pe = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    let opt = pe + 24;
    let magic = u16::from_le_bytes(data[opt..opt + 2].try_into().ok()?);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    let tsz = if magic == 0x20B { 8usize } else { 4 };
    let ord = if magic == 0x20B { 0x8000_0000_0000_0000u64 } else { 0x8000_0000 };
    let irva = u32::from_le_bytes(data[dd + 8..dd + 12].try_into().ok()?) as usize;
    if irva == 0 { return None }
    let nsec = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().ok()?) as usize;
    let soff = opt + u16::from_le_bytes(data[pe + 20..pe + 22].try_into().ok()?) as usize;
    let r2o = |rva: u32| -> Option<usize> {
        for i in 0..nsec {
            let o = soff + i * 40;
            let vs = u32::from_le_bytes(data[o + 8..o + 12].try_into().ok()?);
            let va = u32::from_le_bytes(data[o + 12..o + 16].try_into().ok()?);
            let rs = u32::from_le_bytes(data[o + 16..o + 20].try_into().ok()?);
            let rp = u32::from_le_bytes(data[o + 20..o + 24].try_into().ok()?);
            if rva >= va && rva < va + vs.max(rs) { return Some((rp + (rva - va)) as usize) }
        }
        None
    };
    let cstr = |o: usize| -> String {
        let end = data[o..].iter().position(|&b| b == 0).map(|p| o + p).unwrap_or(o);
        String::from_utf8_lossy(&data[o..end]).into_owned()
    };
    let mut found = None;
    let mut d = r2o(irva as u32)?;
    loop {
        if d + 20 > data.len() { break }
        let oft = u32::from_le_bytes(data[d..d + 4].try_into().ok()?);
        let nr = u32::from_le_bytes(data[d + 12..d + 16].try_into().ok()?);
        let ft = u32::from_le_bytes(data[d + 16..d + 20].try_into().ok()?);
        if oft == 0 && nr == 0 && ft == 0 { break }
        if let Some(no) = r2o(nr) {
            if cstr(no).eq_ignore_ascii_case(dll) {
                let lookup = if oft != 0 { oft } else { ft };
                if let Some(mut t) = r2o(lookup) {
                    let mut j = 0u32;
                    loop {
                        if t + tsz > data.len() { break }
                        let v = if tsz == 4 { u32::from_le_bytes(data[t..t + 4].try_into().ok()?) as u64 }
                                else { u64::from_le_bytes(data[t..t + 8].try_into().ok()?) };
                        if v == 0 { break }
                        if v & ord == 0 {
                            let hn = (v & 0x7FFF_FFFF) as u32;
                            if let Some(ho) = r2o(hn) {
                                if ho + 2 < data.len() && cstr(ho + 2).eq_ignore_ascii_case(name) {
                                    found = Some(ft + j * tsz as u32);
                                }
                            }
                        }
                        j += 1;
                        t += tsz;
                        if j > 8192 { break }
                    }
                }
            }
        }
        d += 20;
    }
    found
}

fn ensure_batch(injector: &mut PEInjector, code: &mut [u8], imps: &[Imp]) -> Result<()> {
    if imps.is_empty() { return Ok(()) }
    let pairs: Vec<(&str, &str)> = imps.iter().map(|i| (i.dll, i.name)).collect();
    let slots = injector.ensure_imports(&pairs)
        .map_err(|e| anyhow::anyhow!("guard32: imports unavailable: {e}"))?;
    for (imp, slot) in imps.iter().zip(slots.iter()) {
        // ground-truth the slot against the live table: a rebuild triggered by
        // THIS call (or a stale reuse) must not leave the stub calling a
        // shifted/orphaned slot (observed: two VP-using guard layers chained
        // -> the first stub called 8 bytes past the real IAT slot -> wild jmp)
        let live = live_iat_slot32(&injector.data, imp.dll, imp.name).unwrap_or(*slot);
        patch32_all(code, imp.sentinel, live, imp.name)?;
    }
    Ok(())
}

fn rva_to_off(data: &[u8], rva: u32) -> Option<usize> {
    let pe = u32::from_le_bytes(data[0x3C..0x40].try_into().ok()?) as usize;
    let nsec = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().ok()?) as usize;
    let soff = pe + 24 + u16::from_le_bytes(data[pe + 20..pe + 22].try_into().ok()?) as usize;
    for i in 0..nsec {
        let o = soff + i * 40;
        let vs = u32::from_le_bytes(data[o + 8..o + 12].try_into().ok()?);
        let va = u32::from_le_bytes(data[o + 12..o + 16].try_into().ok()?);
        let rs = u32::from_le_bytes(data[o + 16..o + 20].try_into().ok()?);
        let rp = u32::from_le_bytes(data[o + 20..o + 24].try_into().ok()?);
        if rva >= va && rva < va + vs.max(rs) {
            return Some((rp + (rva - va)) as usize);
        }
    }
    None
}

/// Patch sentinels against the predicted section RVA, append the section,
/// redirect the entry point.
fn inject(
    pe_file: &mut PEFile,
    code: Vec<u8>,
    stub_off: usize,
    section: &str,
    label: &str,
    patch: impl FnOnce(&mut [u8], u32, u32) -> Result<()>,
) -> Result<()> {
    let mut injector = PEInjector::new(pe_file.data.clone())?;
    let original_entry = injector.get_entry_point()?;
    let predicted = crate::expiry_lock::predict_next_section_rva_pub(pe_file)
        .ok_or_else(|| anyhow::anyhow!("guard32: cannot predict {label} stub RVA"))?;
    let mut code = code;
    patch(&mut code, predicted, original_entry)?;
    let stub_rva = injector.add_section(section, code, 0x6000_0020)?;
    anyhow::ensure!(stub_rva == predicted,
        "guard32: {label} stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
    injector.set_entry_point(stub_rva + stub_off as u32)?;
    pe_file.set_data(injector.write());
    println!("  [ok] {label} at RVA 0x{stub_rva:08X}");
    Ok(())
}

const SER32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0055, dll: "kernel32.dll", name: "GetStdHandle" },
    Imp { sentinel: 0x5EED_0056, dll: "kernel32.dll", name: "WriteFile" },
    Imp { sentinel: 0x5EED_0057, dll: "kernel32.dll", name: "ReadFile" },
    Imp { sentinel: 0x5EED_0058, dll: "kernel32.dll", name: "ExitProcess" },
];

const PWD32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0055, dll: "kernel32.dll", name: "GetStdHandle" },
    Imp { sentinel: 0x5EED_0056, dll: "kernel32.dll", name: "WriteFile" },
    Imp { sentinel: 0x5EED_0057, dll: "kernel32.dll", name: "ReadFile" },
    Imp { sentinel: 0x5EED_0059, dll: "kernel32.dll", name: "GetConsoleMode" },
    Imp { sentinel: 0x5EED_005A, dll: "kernel32.dll", name: "SetConsoleMode" },
    Imp { sentinel: 0x5EED_0058, dll: "kernel32.dll", name: "ExitProcess" },
];

const LIC32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_00B1, dll: "kernel32.dll", name: "GetModuleFileNameA" },
    Imp { sentinel: 0x5EED_00B2, dll: "kernel32.dll", name: "CreateFileA" },
    Imp { sentinel: 0x5EED_00B3, dll: "kernel32.dll", name: "ReadFile" },
    Imp { sentinel: 0x5EED_00B4, dll: "kernel32.dll", name: "CloseHandle" },
    Imp { sentinel: 0x5EED_00B5, dll: "kernel32.dll", name: "GetLocalTime" },
    Imp { sentinel: 0x5EED_00B6, dll: "kernel32.dll", name: "SystemTimeToFileTime" },
    Imp { sentinel: 0x5EED_0011, dll: "advapi32.dll", name: "RegOpenKeyExA" },
    Imp { sentinel: 0x5EED_0018, dll: "advapi32.dll", name: "RegQueryValueExA" },
    Imp { sentinel: 0x5EED_0019, dll: "advapi32.dll", name: "RegCloseKey" },
    Imp { sentinel: 0x5EED_00B8, dll: "advapi32.dll", name: "CryptAcquireContextA" },
    Imp { sentinel: 0x5EED_00B9, dll: "advapi32.dll", name: "CryptImportKey" },
    Imp { sentinel: 0x5EED_00BA, dll: "advapi32.dll", name: "CryptCreateHash" },
    Imp { sentinel: 0x5EED_00BB, dll: "advapi32.dll", name: "CryptHashData" },
    Imp { sentinel: 0x5EED_00BC, dll: "advapi32.dll", name: "CryptVerifySignatureA" },
    Imp { sentinel: 0x5EED_0003, dll: "kernel32.dll", name: "ExitProcess" },
];

const TRIAL32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_00A1, dll: "advapi32.dll", name: "RegCreateKeyExA" },
    Imp { sentinel: 0x5EED_00A2, dll: "advapi32.dll", name: "RegQueryValueExA" },
    Imp { sentinel: 0x5EED_00A3, dll: "advapi32.dll", name: "RegSetValueExA" },
    Imp { sentinel: 0x5EED_00A4, dll: "kernel32.dll", name: "GetSystemTimeAsFileTime" },
    Imp { sentinel: 0x5EED_0019, dll: "advapi32.dll", name: "RegCloseKey" },
    Imp { sentinel: 0x5EED_0003, dll: "kernel32.dll", name: "ExitProcess" },
];

const VM32_IMPS: &[Imp] = &[
    Imp { sentinel: 0x5EED_0011, dll: "advapi32.dll", name: "RegOpenKeyExA" },
    Imp { sentinel: 0x5EED_0019, dll: "advapi32.dll", name: "RegCloseKey" },
    Imp { sentinel: 0x5EED_0081, dll: "kernel32.dll", name: "GetFileAttributesA" },
    Imp { sentinel: 0x5EED_0003, dll: "kernel32.dll", name: "ExitProcess" },
    Imp { sentinel: 0x5EED_0091, dll: "kernel32.dll", name: "Sleep" },
    Imp { sentinel: 0x5EED_0092, dll: "kernel32.dll", name: "GetTickCount" },
    Imp { sentinel: 0x5EED_0093, dll: "kernel32.dll", name: "GetSystemInfo" },
    Imp { sentinel: 0x5EED_0094, dll: "kernel32.dll", name: "GlobalMemoryStatusEx" },
    Imp { sentinel: 0x5EED_0085, dll: "kernel32.dll", name: "CreateToolhelp32Snapshot" },
    Imp { sentinel: 0x5EED_0086, dll: "kernel32.dll", name: "Process32FirstW" },
    Imp { sentinel: 0x5EED_0087, dll: "kernel32.dll", name: "Process32NextW" },
    Imp { sentinel: 0x5EED_0088, dll: "kernel32.dll", name: "CloseHandle" },
];

pub struct NativeLocksX86;

impl NativeLocksX86 {
    /// --anti-debug for PE32: PEB.BeingDebugged + CheckRemoteDebuggerPresent +
    /// NtQueryInformationProcess(ProcessDebugPort); denial = ExitProcess(1).
    pub fn apply_antidebug(pe_file: &mut PEFile) -> Result<()> {
        // DLL skip (x64 parity): entry-stub guard assumes an EXE start
        // context; a DLL entry is DllMain under loader lock.
        {
            let o = pe_file.pe_header_offset + 22; // COFF Characteristics
            if o + 2 <= pe_file.data.len()
                && (u16::from_le_bytes([pe_file.data[o], pe_file.data[o + 1]]) & 0x2000) != 0
            {
                println!("  [i] anti-debug (x86) skipped: native DLL (loader-lock entry context)");
                return Ok(());
            }
        }
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, ADBG32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        inject(pe_file, code, ADBG32_OFF, ".gad32", "anti-debug guard (x86)",
            |code, predicted, entry| {
                patch_self(code, 0x5EED_1001, predicted)?;
                patch32_all(code, 0x5EED_0183, predicted + SZDBGWND_OFF as u32, "dbg window class 1")?;
                patch32_all(code, 0x5EED_0184, predicted + SZDBGWND2_OFF as u32, "dbg window class 2")?;
                patch32_all(code, 0x5EED_0185, predicted + SZDBGPROC_OFF as u32, "dbg process list")?;
                patch32_all(code, 0x5EED_0187, predicted + SZFRIDA_OFF as u32, "frida needle")?;
                patch32_all(code, 0x5EED_3001, entry, "original entry")?;
                Ok(())
            })
    }

    /// --expire-date / --not-before for PE32: KUSER_SHARED_DATA SystemTime
    /// vs the baked FILETIMEs; outside the validity window the stub executes
    /// UD2 (x64 parity). notbefore_ft = 0 disables the embargo compare.
    pub fn apply_expire(pe_file: &mut PEFile, expiry_ft: u64, notbefore_ft: u64) -> Result<()> {
        let code = GUARD_X86_CODE.to_vec();
        inject(pe_file, code, EXP32_OFF, ".gex32", "expiry lock (x86)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_1011, predicted)?;
                patch32_all(code, 0x5EED_2011, expiry_ft as u32, "expire lo")?;
                patch32_all(code, 0x5EED_2012, (expiry_ft >> 32) as u32, "expire hi")?;
                patch32_all(code, 0x5EED_2013, notbefore_ft as u32, "not-before lo")?;
                patch32_all(code, 0x5EED_2014, (notbefore_ft >> 32) as u32, "not-before hi")?;
                patch32_all(code, 0x5EED_3011, entry, "original entry")?;
                Ok(())
            })
    }

    /// --hwid-lock for PE32: SHA1(MachineGuid)[0..8] (LE, via the handwritten
    /// sha1_32 - loader-lock safe) must equal `expected`; unreadable guid
    /// fails OPEN (documented, x64 parity). Reads the 64-bit registry view
    /// (KEY_WOW64_64KEY) so WoW64 redirection cannot hide the value.
    pub fn apply_hwid(pe_file: &mut PEFile, expected: u64) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, HWID32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        inject(pe_file, code, HWID32_OFF, ".ghw32", "HWID lock (x86; MachineGuid SHA-1)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_1021, predicted)?;
                patch32_all(code, 0x5EED_0101, predicted + SZSUBKEY_OFF as u32, "subkey rva")?;
                patch32_all(code, 0x5EED_0102, predicted + SZVAL_OFF as u32, "valname rva")?;
                patch32_all(code, 0x5EED_2021, expected as u32, "hwid lo")?;
                patch32_all(code, 0x5EED_2022, (expected >> 32) as u32, "hwid hi")?;
                patch32_all(code, 0x5EED_3021, entry, "original entry")?;
                Ok(())
            })
    }

    /// --anti-dump for PE32: zero the in-memory DOS stub + Rich header
    /// [0x40, e_lfanew) at startup (the on-disk file is unchanged).
    pub fn apply_antidump(pe_file: &mut PEFile) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, ADMP32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        inject(pe_file, code, ADMP32_OFF, ".adp32", "anti-dump header wipe (x86)",
            |code, predicted, entry| {
                patch_self(code, 0x5EED_1031, predicted)?;
                patch32_all(code, 0x5EED_3031, entry, "original entry")?;
                Ok(())
            })
    }

    /// --protect-strings decryptor host: injects the pstr32 stub with the
    /// (flag,key,entries) table and returns the stub RVA. The caller
    /// (native_shield::protect_strings) has already encrypted the ranges with
    /// the shared LCG keystream and marked the hosting sections writable.
    pub fn inject_pstr32(pe_file: &mut PEFile, ranges: &[(u32, u32)], key: u32, mul: u32, add: u32) -> Result<u32> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            // VirtualProtect for the runtime unprotect/decrypt/restore cycle
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, ADMP32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        let table_off = code.len();
        code.extend_from_slice(&0u32.to_le_bytes()); // re-entry flag
        code.extend_from_slice(&key.to_le_bytes());
        for &(rva, len) in ranges {
            code.extend_from_slice(&rva.to_le_bytes());
            code.extend_from_slice(&len.to_le_bytes());
        }
        code.extend_from_slice(&[0u8; 8]);
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        let predicted = crate::expiry_lock::predict_next_section_rva_pub(pe_file)
            .ok_or_else(|| anyhow::anyhow!("guard32: cannot predict protect-strings stub RVA"))?;
        patch_self(&mut code, 0x5EED_1051, predicted)?;
        patch32_all(&mut code, 0x5EED_0151, predicted + table_off as u32, "table rva")?;
        patch32_all(&mut code, 0x5EED_3051, original_entry, "original entry")?;
        patch32_all(&mut code, 0x5EED_2051, mul, "lcg mul")?;
        patch32_all(&mut code, 0x5EED_2052, add, "lcg add")?;
        let stub_rva = injector.add_section(".psx32", code, 0xE000_0020)?; // WRITE: re-entry flag
        anyhow::ensure!(stub_rva == predicted,
            "guard32: protect-strings stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
        injector.set_entry_point(stub_rva + PSTR32_OFF as u32)?;
        pe_file.set_data(injector.write());
        Ok(stub_rva)
    }

    /// --serial-secret for PE32: console prompt + rolling-hash serial check
    /// (managed/x64 parity: acc = acc*31 + ch over the 8 payload chars).
    pub fn apply_serial(pe_file: &mut PEFile, seed: i32) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, SER32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        inject(pe_file, code, SER32_OFF, ".gse32", "serial gate (x86)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_1061, predicted)?;
                patch32_all(code, 0x5EED_0171, predicted + SZSER_OFF as u32, "serial prompt rva")?;
                patch32_all(code, 0x5EED_2061, seed as u32, "serial seed")?;
                patch32_all(code, 0x5EED_3061, entry, "original entry")?;
                Ok(())
            })
    }

    /// --password for PE32: echo-off console prompt + SHA-1 (sha1_32) compare
    /// against the baked 20-byte digest.
    pub fn apply_password(pe_file: &mut PEFile, digest: &[u8; 20]) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            ensure_batch(&mut injector, &mut code, PWD32_IMPS)?;
            pe_file.set_data(injector.write());
        }
        // bake the digest over its marker
        let marker: [u8; 8] = [0x5E, 0xED, 0x70, 0x77, 0x5E, 0xED, 0x70, 0x77];
        let mpos = code.windows(8).position(|w| w == marker)
            .ok_or_else(|| anyhow::anyhow!("guard32: password digest marker missing"))?;
        code[mpos..mpos + 20].copy_from_slice(digest);
        inject(pe_file, code, PWD32_OFF, ".gpw32", "password gate (x86)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_1071, predicted)?;
                patch32_all(code, 0x5EED_0172, predicted + SZPWD_OFF as u32, "password prompt rva")?;
                patch32_all(code, 0x5EED_0173, predicted + mpos as u32, "digest rva")?;
                patch32_all(code, 0x5EED_3071, entry, "original entry")?;
                Ok(())
            })
    }

    /// --anti-vm for PE32: CPUID hypervisor-vendor match (VMware/VBox/KVM/Xen;
    /// Hyper-V allowed) + anti-sandbox heuristics (sleep-acceleration timing,
    /// core count < 2, RAM < 1 GB, VM-guest process scan) + guest-service
    /// registry keys + virtual driver files.
    /// Denial = ExitProcess(1); API failures fail open.
    pub fn apply_antivm(pe_file: &mut PEFile) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            if let Err(e) = ensure_batch(&mut injector, &mut code, VM32_IMPS) {
                println!("  [i] anti-vm (x86) skipped: imports unavailable ({e})");
                return Ok(());
            }
            pe_file.set_data(injector.write());
        }
        // DLL mode: gate the checks to DLL_PROCESS_ATTACH (DllMain refires
        // on every thread event; a Sleep+scan per event would stall hosts)
        let is_dll = {
            let o = pe_file.pe_header_offset + 22;
            o + 2 <= pe_file.data.len()
                && (u16::from_le_bytes([pe_file.data[o], pe_file.data[o + 1]]) & 0x2000) != 0
        };
        inject(pe_file, code, VM32_OFF, ".gvm32", "anti-VM guard (x86)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_1081, predicted)?;
                patch32_all(code, 0x5EED_0181, predicted + SZVMSVC_OFF as u32, "vm service list rva")?;
                patch32_all(code, 0x5EED_0182, predicted + SZVMFILE_OFF as u32, "vm file list rva")?;
                patch32_all(code, 0x5EED_0186, predicted + SZVMPROC_OFF as u32, "vm process list rva")?;
                patch32_all(code, 0x5EED_0190, if is_dll { 1 } else { 0 }, "dll mode")?;
                patch32_all(code, 0x5EED_3081, entry, "original entry")?;
                Ok(())
            })
    }

    /// --license-key for PE32: x64 lic_stub parity. Reads <exe>.lic
    /// (LIC1 | machine u64 | expiry u64 | payload | RSA-SHA1 sig), enforces
    /// expiry + MachineGuid binding (fail-CLOSED when bound; KEY_WOW64_64KEY
    /// registry view like hwid32), verifies the signature via CryptoAPI
    /// against the appended PUBLICKEYBLOB. Any failure = ExitProcess(1).
    pub fn apply_license(pe_file: &mut PEFile, blob: &[u8], sig_len: usize) -> Result<()> {
        anyhow::ensure!(blob.len() <= 1024, "license public key blob too large ({})", blob.len());
        anyhow::ensure!((20 + sig_len) <= 320, "license signature too large ({sig_len} bytes)");
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            if let Err(e) = ensure_batch(&mut injector, &mut code, LIC32_IMPS) {
                println!("  [i] license lock (x86) skipped: imports unavailable ({e})");
                return Ok(());
            }
            pe_file.set_data(injector.write());
        }
        let blob_off = code.len();
        code.extend_from_slice(blob);
        inject(pe_file, code, LIC32_OFF, ".lic32", "license lock (x86; RSA-SHA1 .lic verification via CryptoAPI)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_10B1, predicted)?;
                patch32_all(code, 0x5EED_01B1, predicted + SZLICEXT_OFF as u32, ".lic ext rva")?;
                patch32_all(code, 0x5EED_0101, predicted + SZSUBKEY_OFF as u32, "subkey rva")?;
                patch32_all(code, 0x5EED_0102, predicted + SZVAL_OFF as u32, "valname rva")?;
                patch32_all(code, 0x5EED_01B4, predicted + blob_off as u32, "blob rva")?;
                patch32_all(code, 0x5EED_20B1, blob.len() as u32, "blob len")?;
                patch32_all(code, 0x5EED_20B2, (20 + sig_len) as u32, "min file len")?;
                patch32_all(code, 0x5EED_20B3, sig_len as u32, "sig len")?;
                patch32_all(code, 0x5EED_30B1, entry, "original entry")?;
                Ok(())
            })
    }

    /// --trial-runs / --trial-days for PE32: HKCU usage counter + first-run
    /// FILETIME stamp (x64 trial64 parity). Registry errors fail open; an
    /// exhausted trial denies with ExitProcess(1). DLLs are skipped by the
    /// caller (trials bind to the process entry).
    pub fn apply_trial(pe_file: &mut PEFile, max_runs: u32, max_days: u32,
                       subkey: &str, val_runs: &str, val_days: &str) -> Result<()> {
        let mut code = GUARD_X86_CODE.to_vec();
        {
            let mut injector = PEInjector::new(pe_file.data.clone())?;
            if let Err(e) = ensure_batch(&mut injector, &mut code, TRIAL32_IMPS) {
                println!("  [i] trial lock (x86) skipped: imports unavailable ({e})");
                return Ok(());
            }
            pe_file.set_data(injector.write());
        }
        let sk_off = code.len();
        code.extend_from_slice(subkey.as_bytes());
        code.push(0);
        let vr_off = code.len();
        code.extend_from_slice(val_runs.as_bytes());
        code.push(0);
        let vd_off = code.len();
        code.extend_from_slice(val_days.as_bytes());
        code.push(0);
        inject(pe_file, code, TRIAL32_OFF, ".gtr32", "trial lock (x86; HKCU counter + first-run stamp)",
            move |code, predicted, entry| {
                patch_self(code, 0x5EED_10A1, predicted)?;
                patch32_all(code, 0x5EED_01A1, predicted + sk_off as u32, "trial subkey rva")?;
                patch32_all(code, 0x5EED_01A2, predicted + vr_off as u32, "trial runs value rva")?;
                patch32_all(code, 0x5EED_01A3, predicted + vd_off as u32, "trial days value rva")?;
                patch32_all(code, 0x5EED_20A1, max_runs, "trial max runs")?;
                patch32_all(code, 0x5EED_20A2, max_days, "trial max days")?;
                patch32_all(code, 0x5EED_30A1, entry, "original entry")?;
                Ok(())
            })
    }

    /// --anti-tamper for PE32: FNV-1a-32 over the shared hash-range set (the
    /// same range selection the x64 stub uses), expected value baked after
    /// serialization; any code patch crashes at startup (stack corruption +
    /// int3, x64 parity). The per-build random seed doubles as the variant
    /// knob (a signature for one build does not match another).
    pub fn apply_anti_tamper(pe_file: &mut PEFile, extra_skips: &[(u32, u32)]) -> Result<()> {
        let (ranges, n_skips) = crate::native_shield::collect_hash_ranges(pe_file, extra_skips)?;
        let seed: u32 = crate::obf_rng::rng().gen();
        let mut code = GUARD_X86_CODE.to_vec();
        let table_off = code.len();
        for &(rva, len) in &ranges {
            code.extend_from_slice(&rva.to_le_bytes());
            code.extend_from_slice(&len.to_le_bytes());
        }
        code.extend_from_slice(&[0u8; 8]); // terminator

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        anyhow::ensure!(original_entry != 0,
            "anti-tamper requires a non-zero entry point (image chains the self-check stub to RVA 0 otherwise)");
        let predicted = crate::expiry_lock::predict_next_section_rva_pub(pe_file)
            .ok_or_else(|| anyhow::anyhow!("guard32: cannot predict anti-tamper stub RVA"))?;
        patch_self(&mut code, 0x5EED_1041, predicted)?;
        patch32_all(&mut code, 0x5EED_0141, predicted + table_off as u32, "range table rva")?;
        patch32_all(&mut code, 0x5EED_2042, seed, "hash seed")?;
        patch32_all(&mut code, 0x5EED_3041, original_entry, "original entry")?;
        // locate the expected-value placeholder BEFORE injection
        let exp_pat = 0x5EED_2041u32.to_le_bytes();
        let exp_pos = code.windows(4).position(|w| w == exp_pat)
            .ok_or_else(|| anyhow::anyhow!("guard32: expected-hash placeholder missing"))?;
        let stub_rva = injector.add_section(".at32", code, 0x6000_0020)?;
        anyhow::ensure!(stub_rva == predicted,
            "guard32: anti-tamper stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
        injector.set_entry_point(stub_rva + ATMP32_OFF as u32)?;
        pe_file.set_data(injector.write());

        // expected hash over the bytes that actually ship (x64 parity: the
        // injector writer may normalize section bytes, so hashing the
        // pre-inject data would bake a stale constant)
        let check = pe_file.write();
        let mut h = seed;
        for &(rva, len) in &ranges {
            let Some(off) = rva_to_off(pe_file.data.as_slice(), rva) else { continue };
            if off + len as usize > check.len() { continue }
            for &b in &check[off..off + len as usize] {
                h ^= b as u32;
                h = h.wrapping_mul(16777619);
            }
        }
        let patch_at = rva_to_off(pe_file.data.as_slice(), stub_rva + exp_pos as u32)
            .ok_or_else(|| anyhow::anyhow!("guard32: cannot map expected-hash offset"))?;
        pe_file.data[patch_at..patch_at + 4].copy_from_slice(&h.to_le_bytes());
        println!("  [ok] Anti-tamper (x86): FNV-1a-32 over {} ranges ({} reloc-patched offsets skipped) at RVA 0x{stub_rva:08X}",
            ranges.len(), n_skips);
        Ok(())
    }
}
'''

out = header + arr + body
open(ROOT + r"\src\native_locks_x86.rs", "w", encoding="utf-8", newline="").write(out)
print("native_locks_x86.rs written:", len(text), "code bytes,", len(offs), "symbols")
