//! PZ1 self-extracting in-memory PE loader (EXE analog of wasm_obfuscator's wz1_loader).
//!
//! Two payload shapes, matching exe_obfuscator's `-c` output:
//!   * --single : the compressed app is appended to THIS exe as an overlay with a
//!                [u64 payload_len]["PZ1S"] (legacy) or [u64 payload_len][u64 xor_key]
//!                (stealth) footer; we decrypt/decompress ourselves in memory.
//!   * two-file : the payload sits next to this exe as "<own name minus .loader.exe>".
//!
//! The loader rebuilds the original PE image in memory at its preferred ImageBase (or at a
//! relocated base if necessary), reconstructs imports, applies base relocations, sets section
//! protections, registers the exception table, fixes up TLS/load-config absolute VAs, calls TLS
//! callbacks, and jumps to the original entry point. No temp file is created.
//! Build twice: console (default) and `--features gui` (WINDOWS subsystem).

#![cfg_attr(feature = "gui", windows_subsystem = "windows")]

#[path = "../../src/pz1.rs"]
mod pz1;

use std::env;
use std::ffi::{c_void, CStr, CString};
use std::fs;
use std::path::PathBuf;
use std::ptr::{null_mut, read_unaligned, write_unaligned};

type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type LPVOID = *mut c_void;
type LPCVOID = *const c_void;
type LPCSTR = *const i8;
type BOOL = i32;
type DWORD = u32;
type ULONG = u32;
type SIZE_T = usize;
type ULONG64 = u64;
type BOOLEAN = u8;

const MEM_RESERVE: DWORD = 0x0000_2000;
const MEM_COMMIT: DWORD = 0x0000_1000;
const MEM_RELEASE: DWORD = 0x0000_8000;
const PAGE_EXECUTE_READWRITE: DWORD = 0x40;
const PAGE_EXECUTE_READ: DWORD = 0x20;
const PAGE_READONLY: DWORD = 0x02;
const PAGE_READWRITE: DWORD = 0x04;

const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
const IMAGE_REL_BASED_DIR64: u8 = 10;
const IMAGE_ORDINAL_FLAG32: u64 = 0x8000_0000;
const IMAGE_ORDINAL_FLAG64: u64 = 0x8000_0000_0000_0000;

const DLL_PROCESS_ATTACH: DWORD = 1;

const FOOTER_MAGIC: &[u8; 4] = b"PZ1S";
const FOOTER_LEN: usize = 12;

// Stealth format (no ASCII footer marker): [u64 payload_len][u64 xor_key] at EOF.
// The key is validated by XOR-decrypting the payload prefix and checking the
// PZ1R stream magic — a ~2^-32 false-positive gate, so no magic bytes of our
// own are needed in the file.
const STEALTH_FOOTER_LEN: usize = 16;
const PZ1R_MAGIC: &[u8; 4] = b"PZ1R";

/// Per-build XOR stream: same repeating 8-byte key applied to the packed payload
/// (both the self-contained overlay and the separate two-file payload).
fn xor_crypt(buf: &mut [u8], key: u64) {
    let kb = key.to_le_bytes();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= kb[i & 7];
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryA(lpLibFileName: LPCSTR) -> HMODULE;
    fn GetProcAddress(hModule: HMODULE, lpProcName: LPCSTR) -> *const c_void;
    fn VirtualAlloc(lpAddress: LPVOID, dwSize: SIZE_T, flAllocationType: DWORD, flProtect: DWORD) -> LPVOID;
    fn VirtualFree(lpAddress: LPVOID, dwSize: SIZE_T, dwFreeType: DWORD) -> BOOL;
    fn VirtualProtect(lpAddress: LPVOID, dwSize: SIZE_T, flNewProtect: DWORD, lpflOldProtect: *mut DWORD) -> BOOL;
    fn FlushInstructionCache(hProcess: HANDLE, lpBaseAddress: LPCVOID, dwSize: SIZE_T) -> BOOL;
    fn GetCurrentProcess() -> HANDLE;
    fn GetLastError() -> DWORD;
    fn GetProcessHeap() -> HANDLE;
    fn HeapAlloc(hHeap: HANDLE, dwFlags: DWORD, dwBytes: SIZE_T) -> LPVOID;
    fn HeapFree(hHeap: HANDLE, dwFlags: DWORD, lpMem: LPVOID) -> BOOL;
    fn GetModuleHandleA(lpModuleName: LPCSTR) -> HMODULE;
    fn AddVectoredExceptionHandler(First: ULONG, Handler: LPVOID) -> LPVOID;
    fn ExitProcess(uExitCode: u32) -> !;
}

#[repr(C)]
struct EXCEPTION_RECORD {
    exception_code: u32,
    exception_flags: u32,
    exception_record: LPVOID,
    exception_address: LPVOID,
    number_parameters: u32,
    exception_information: [usize; 15],
}
#[repr(C)]
struct EXCEPTION_POINTERS {
    exception_record: *mut EXCEPTION_RECORD,
    context_record: LPVOID,
}

/// Debug aid: log access violations (and friends) with fault address + owning module, then pass on.
unsafe extern "system" fn fault_logger(p: *mut EXCEPTION_POINTERS) -> i32 {
    if !p.is_null() && !(*p).exception_record.is_null() {
        let r = &*(*p).exception_record;
        let owner = module_owner(r.exception_address as *mut u8);
        let _ = write_log(&format!(
            "FAULT code={:08x} addr={:p} owner={} op={} ref={:p} params={}",
            r.exception_code,
            r.exception_address,
            owner,
            if r.number_parameters > 0 { r.exception_information[0] as u32 } else { 2 },
            if r.number_parameters > 1 { r.exception_information[1] as *mut c_void } else { std::ptr::null_mut() },
            r.number_parameters,
        ));
    }
    0 // EXCEPTION_CONTINUE_SEARCH
}

#[repr(C)]
struct LdrModuleEntry {
    reserved: [LPVOID; 2],
    links: [LPVOID; 2],
    base: LPVOID,
    _rest: [u8; 0],
}

/// Walk the PEB loader-data list (in-process only) and return the name of the module whose
/// range contains `addr`, with its base. Used by the fault logger.
unsafe fn module_owner(addr: *mut u8) -> String {
    #[cfg(target_arch = "x86_64")]
    const PEB_LDR_OFF: usize = 0x18;
    #[cfg(target_arch = "x86")]
    const PEB_LDR_OFF: usize = 0x0c;
    #[cfg(target_arch = "x86_64")]
    const TEB_OFF: usize = 0x30;
    #[cfg(target_arch = "x86")]
    const TEB_OFF: usize = 0x18;
    use core::arch::asm;
    let teb: *mut u8;
    #[cfg(target_arch = "x86_64")]
    asm!("mov {0}, qword ptr gs:[0x30]", out(reg) teb);
    #[cfg(target_arch = "x86")]
    asm!("mov {0}, dword ptr fs:[0x18]", out(reg) teb);
    let peb = *(teb.add(TEB_OFF) as *mut *mut u8);
    let ldr = *(peb.add(PEB_LDR_OFF) as *mut *mut u8);
    if ldr.is_null() { return "?".into(); }
    // PEB_LDR_DATA InLoadOrderModuleList at +0x0C; LIST_ENTRY {Flink, Blink}
    let head = ldr.add(0x0c);
    let mut cur = *(head as *mut *mut u8); // Flink
    let mut guard = 0usize;
    while !cur.is_null() && cur != head && guard < 256 {
        let base = *(cur.add(0x18) as *mut *mut u8);          // LDR_DATA_TABLE_ENTRY.DllBase
        let size = *(cur.add(0x20) as *mut u32) as usize;      // SizeOfImage
        if !base.is_null() && size > 0 {
            let lo = base as usize;
            let hi = lo.saturating_add(size);
            if (addr as usize) >= lo && (addr as usize) < hi {
                let name_ptr = cur.add(0x48) as *mut u16;      // FullDllName.Buffer (+0x2C len, +0x30 max, +0x48 ptr on x64; +0x24 on x86)
                #[cfg(target_arch = "x86")]
                let name_ptr = cur.add(0x24) as *mut u16;
                let mut s = String::new();
                if !name_ptr.is_null() {
                    let mut wp = *(name_ptr as *mut *mut u16);
                    if !wp.is_null() {
                        while *wp != 0 && s.len() < 300 {
                            s.push(char::from_u32(*wp as u32).unwrap_or('?'));
                            wp = wp.add(1);
                        }
                    }
                }
                return format!("{} @ {:p}+{:x}", s, base, (addr as usize) - lo);
            }
        }
        cur = *(cur as *mut *mut u8); // next Flink
        guard += 1;
    }
    "?".into()
}

#[cfg(target_arch = "x86_64")]
#[link(name = "ntdll")]
extern "system" {
    fn RtlAddFunctionTable(FunctionTable: LPVOID, EntryCount: DWORD, BaseAddress: ULONG64) -> DWORD;
}

static mut TLS_BLOCK: *mut u8 = std::ptr::null_mut();
static mut TLS_BLOCK_SIZE: usize = 0;

fn main() {
    unsafe {
        match run() {
            Ok(code) => ExitProcess(code),
            Err(e) => {
                log(&format!("pz1_loader fatal: {e}"));
                eprintln!("pz1_loader: {e}");
                ExitProcess(1);
            }
        }
    }
}

fn run() -> Result<u32, String> {
    // Debug aid: log access violations (with owning module) when PZ1_DEBUG=1. No-op otherwise.
    if env::var_os("PZ1_DEBUG").map(|v| v == "1").unwrap_or(false) {
        unsafe { AddVectoredExceptionHandler(1, fault_logger as LPVOID); }
    }
    let payload = load_payload()?;
    let pe = pz1::decompress(&payload);
    if pe.len() < 2 || &pe[0..2] != b"MZ" {
        return Err("decompressed payload is not a PE image".into());
    }
    let info = pz1::PeInfo::parse(&pe).ok_or_else(|| "invalid PE headers".to_string())?;
    log(&format!("image_base={:x} size={:x} pe32={} machine={:04x}",
                 info.image_base, info.size_of_image, info.pe32, info.machine));

    unsafe {
        let (base, delta) = map_image(&pe, &info)?;
        log(&format!("mapped at={:p} delta={:x}", base, delta));
        let off = |k: &str| env::var_os(k).map(|v| v == "1").unwrap_or(false);
        rebuild_imports(base, &info)?;
        if delta != 0 {
            process_relocations(base, &info, delta)?;
        }
        if off("PZ1_NO_TLS_SETUP") {
            log("skipping TLS fixup+static TLS (PZ1_NO_TLS_SETUP=1)");
        } else {
            fixup_tls_directory(base, &info, delta)?;
            setup_static_tls(base, &info)?;
        }
        if off("PZ1_NO_LOAD_CONFIG") {
            log("skipping load-config fixup (PZ1_NO_LOAD_CONFIG=1)");
        } else {
            fixup_load_config(base, &info, delta)?;
        }
        apply_protections(base, &info)?;
        if off("PZ1_NO_EXC_TABLE") {
            log("skipping RtlAddFunctionTable (PZ1_NO_EXC_TABLE=1)");
        } else {
            register_exception_table(base, &info)?;
        }
        FlushInstructionCache(GetCurrentProcess(), base as LPCVOID, info.size_of_image as SIZE_T);
        if off("PZ1_NO_PEB_PATCH") {
            log("skipping PEB ImageBaseAddress patch (PZ1_NO_PEB_PATCH=1)");
        } else {
            set_peb_image_base(base as *mut c_void);
        }
        run_image(&info, base)
    }
}

// ---- debug logging (disabled unless PZ1_DEBUG=1) ------------------------------------------------

fn log(msg: &str) {
    if env::var_os("PZ1_DEBUG").map(|v| v == "1").unwrap_or(false) {
        let _ = write_log(msg);
    }
}

fn write_log(msg: &str) -> Result<(), String> {
    use std::io::Write;
    let mut path = env::temp_dir();
    path.push("pz1_loader.log");
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(&path)
        .map_err(|e| format!("open log: {e}"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    writeln!(f, "[{}.{:03}] {}", now.as_secs(), now.subsec_millis(), msg)
        .map_err(|e| format!("write log: {e}"))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>()
}

// ---- payload discovery ----------------------------------------------------------------------------

// Scan the file tail for a legacy/stealth single-exe footer and return the
// payload (decrypted when stealth). Appended data after the footer
// (authenticode, version resources, obfuscator stub sections, overlay junk)
// used to make the EOF-relative lookup miss and the loader silently exit;
// walking candidates backward and accepting only one whose (decrypted)
// payload starts with the PZ1R stream magic makes false hits a ~2^-32 chance.
fn find_embedded_payload(data: &[u8]) -> Option<Vec<u8>> {
    const TAIL: usize = 256 * 1024;
    let fl = data.len();
    if fl < 16 { return None }
    let lo = fl.saturating_sub(TAIL);
    // legacy: [u64 len]["PZ1S"] - magic-tagged candidates only
    let mut p = fl - 4;
    loop {
        if &data[p..p + 4] == FOOTER_MAGIC {
            let n = u64::from_le_bytes(data[p - 8..p].try_into().unwrap()) as usize;
            if n >= 4 && n + 12 <= p {
                let start = p - 8 - n;
                if &data[start..start + 4] == PZ1R_MAGIC {
                    return Some(data[start..start + n].to_vec());
                }
            }
        }
        if p == lo { break }
        p -= 1;
    }
    // stealth: [payload][u64 len][u64 xor_key] - no marker; try footer-shaped
    // candidates (8-aligned) and validate via the post-XOR stream magic
    let mut p = fl.saturating_sub(16);
    loop {
        let n = u64::from_le_bytes(data[p..p + 8].try_into().unwrap()) as usize;
        if n >= 4 && n <= p {
            let start = p - n;
            let key = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap());
            let kb = key.to_le_bytes();
            let mut magic = [0u8; 4];
            for i in 0..4 { magic[i] = data[start + i] ^ kb[i & 7] }
            if &magic == PZ1R_MAGIC {
                let mut buf = data[start..start + n].to_vec();
                xor_crypt(&mut buf, key);
                return Some(buf);
            }
        }
        if p <= lo { break }
        p = p.saturating_sub(8);
    }
    None
}

fn load_payload() -> Result<Vec<u8>, String> {
    let exe_path = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let data = fs::read(&exe_path).map_err(|e| format!("read {}: {e}", exe_path.display()))?;
    if let Some(p) = find_embedded_payload(&data) {
        return Ok(p);
    }
    // Legacy payload = packed stream verbatim; stealth payload = [u64 xor_key] prefix.
    // Two-file shape: payload sits next to this exe as "<own name minus .loader.exe>".
    // Legacy payload = packed stream verbatim; stealth payload = [u64 xor_key] prefix.
    let name = exe_path.file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "non-UTF8 own file name".to_string())?;
    let lower = name.to_ascii_lowercase();
    let stem = lower.strip_suffix(".loader.exe")
        .ok_or_else(|| "no embedded payload and own name does not end with .loader.exe".to_string())?;
    let payload_path: PathBuf = exe_path.with_file_name(&name[..stem.len()]);
    let raw = fs::read(&payload_path).map_err(|e| format!("read payload {}: {e}", payload_path.display()))?;
    if raw.len() >= 4 && &raw[0..4] == PZ1R_MAGIC {
        return Ok(raw); // legacy two-file payload
    }
    if raw.len() >= 12 {
        let key = u64::from_le_bytes(raw[0..8].try_into().unwrap());
        let mut p = raw[8..].to_vec();
        xor_crypt(&mut p, key);
        if p.len() >= 4 && &p[0..4] == PZ1R_MAGIC {
            return Ok(p);
        }
    }
    Err(format!("payload {} is not a recognized PZ1 stream", payload_path.display()))
}

// ---- in-memory mapping ----------------------------------------------------------------------------

unsafe fn map_image(pe: &[u8], info: &pz1::PeInfo) -> Result<(*mut u8, i64), String> {
    let size = info.size_of_image as usize;
    if size == 0 { return Err("SizeOfImage is zero".into()); }
    let preferred = info.image_base as usize;

    // Map RW (never RWX): AV/EDR behavior shields treat execute-writable private memory as an
    // injection hallmark. Committing RW and flipping code to RX afterwards keeps the same end
    // state (RX/RW/RO) without ever having writable+executable pages.
    let mut base = VirtualAlloc(preferred as LPVOID, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u8;
    if base.is_null() {
        base = VirtualAlloc(null_mut(), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) as *mut u8;
        if base.is_null() {
            return Err(format!("VirtualAlloc failed: {}", GetLastError()));
        }
    }
    std::ptr::copy_nonoverlapping(pe.as_ptr(), base, info.size_of_headers as usize);
    for s in &info.sections {
        if s.raw_size == 0 { continue; }
        let src = pe.as_ptr().add(s.raw_ptr as usize);
        let dst = base.add(s.virtual_address as usize);
        std::ptr::copy_nonoverlapping(src, dst, s.raw_size as usize);
    }
    // Headers must not stay writable+executable: make them read-only before the OEP jump.
    let mut old = 0;
    VirtualProtect(base as LPVOID, info.size_of_headers as SIZE_T, PAGE_READONLY, &mut old);
    let delta = (base as u64).wrapping_sub(info.image_base) as i64;
    Ok((base, delta))
}

// ---- import reconstruction -----------------------------------------------------------------------

unsafe fn rebuild_imports(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    let (import_rva, import_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_IMPORT) {
        Some(d) if d.0 != 0 && d.1 >= 20 => d,
        _ => return Ok(()),
    };
    let ptr_size = if info.pe32 { 4 } else { 8 };
    let mut desc = base.add(import_rva as usize);
    let end = desc.add(import_size as usize);
    while desc < end {
        let lookup_rva = read_u32(desc, 0);
        let name_rva = read_u32(desc, 12);
        let first_thunk_rva = read_u32(desc, 16);
        if lookup_rva == 0 && first_thunk_rva == 0 && name_rva == 0 { break; }
        if name_rva == 0 { return Err("import descriptor with no DLL name".into()); }
        let dll_name = c_str(base.add(name_rva as usize));
        let hmod = LoadLibraryA(dll_name.as_ptr());
        if hmod.is_null() {
            return Err(format!("LoadLibraryA({}) failed: {}", dll_name_to_str(&dll_name), GetLastError()));
        }
        let lookup = if lookup_rva != 0 { lookup_rva } else { first_thunk_rva };
        let mut i = 0usize;
        loop {
            let entry_addr = base.add(lookup as usize + i * ptr_size);
            let entry = if ptr_size == 4 { read_u32_ptr(entry_addr) as u64 } else { read_u64_ptr(entry_addr) };
            if entry == 0 { break; }
            let proc = resolve_import(base, hmod, entry, info.pe32)?;
            if proc.is_null() {
                return Err(format!("GetProcAddress failed for {}", dll_name_to_str(&dll_name)));
            }
            let iat_entry = base.add(first_thunk_rva as usize + i * ptr_size);
            if ptr_size == 4 {
                write_u32_ptr(iat_entry, proc as usize as u32);
            } else {
                write_u64_ptr(iat_entry, proc as usize as u64);
            }
            i += 1;
        }
        desc = desc.add(20);
    }
    Ok(())
}

unsafe fn resolve_import(base: *mut u8, hmod: HMODULE, entry: u64, pe32: bool) -> Result<*const c_void, String> {
    let ordinal_flag = if pe32 { IMAGE_ORDINAL_FLAG32 } else { IMAGE_ORDINAL_FLAG64 };
    if entry & ordinal_flag != 0 {
        let ordinal = (entry & 0xFFFF) as usize;
        Ok(GetProcAddress(hmod, ordinal as LPCSTR))
    } else {
        let name_rva = (entry & (!ordinal_flag)) as u32;
        let name_ptr = base.add(name_rva as usize + 2); // skip 2-byte hint
        Ok(GetProcAddress(hmod, name_ptr as LPCSTR))
    }
}

// ---- base relocations ----------------------------------------------------------------------------

unsafe fn process_relocations(base: *mut u8, info: &pz1::PeInfo, delta: i64) -> Result<(), String> {
    let (reloc_rva, reloc_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_BASERELOC) {
        Some(d) if d.0 != 0 && d.1 >= 8 => d,
        _ => return Err("image was rebased but has no relocation directory".into()),
    };
    let mut p = base.add(reloc_rva as usize);
    let end = p.add(reloc_size as usize);
    while p < end {
        let page_rva = read_u32_ptr(p); p = p.add(4);
        let block_size = read_u32_ptr(p); p = p.add(4);
        if block_size == 0 { break; }
        let n = (block_size - 8) / 2;
        for _ in 0..n {
            let e = read_u16_ptr(p); p = p.add(2);
            let typ = (e >> 12) as u8;
            let offset = (e & 0xFFF) as u32;
            if typ == 0 { continue; } // padding
            let addr = base.add(page_rva as usize + offset as usize);
            apply_reloc(addr, delta, typ)?;
        }
    }
    Ok(())
}

unsafe fn apply_reloc(addr: *mut u8, delta: i64, typ: u8) -> Result<(), String> {
    match typ {
        IMAGE_REL_BASED_HIGHLOW => {
            let v = read_u32_ptr(addr) as i64;
            write_u32_ptr(addr, (v + delta) as u32);
        }
        IMAGE_REL_BASED_DIR64 => {
            let v = read_u64_ptr(addr) as i64;
            write_u64_ptr(addr, (v + delta) as u64);
        }
        _ => { /* ignore HIGH/LOW/PAIRED; rare on x86/x64 */ }
    }
    Ok(())
}

// ---- TLS directory rebasing and callbacks --------------------------------------------------------

unsafe fn fixup_tls_directory(base: *mut u8, info: &pz1::PeInfo, delta: i64) -> Result<(), String> {
    let (tls_rva, tls_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_TLS) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => return Ok(()),
    };
    log(&format!("TLS directory rva={:x} size={:x}", tls_rva, tls_size));
    let dir = base.add(tls_rva as usize);
    let size_of_img = info.size_of_image as u64;
    if info.pe32 {
        // IMAGE_TLS_DIRECTORY32: 0 StartRawData, 4 EndRawData, 8 AddressOfIndex, 12 AddressOfCallbacks
        for off in [0, 4, 8, 12] {
            let va = read_u32_ptr(dir.add(off)) as u64;
            if let Some(new) = rebase_va(va, info.image_base, size_of_img, delta) {
                write_u32_ptr(dir.add(off), new as u32);
            }
        }
        let cb_va = read_u32_ptr(dir.add(12)) as u64;
        if cb_va != 0 {
            let cb_array = base.add((cb_va - info.image_base) as usize);
            let mut p = cb_array as *mut u32;
            loop {
                let cb = read_u32_ptr(p as *mut u8);
                if cb == 0 { break; }
                if let Some(new) = rebase_va(cb as u64, info.image_base, size_of_img, delta) {
                    write_u32_ptr(p as *mut u8, new as u32);
                }
                p = p.add(1);
            }
        }
    } else {
        for off in [0, 8, 16, 24] {
            let va = read_u64_ptr(dir.add(off));
            if let Some(new) = rebase_va(va, info.image_base, size_of_img, delta) {
                write_u64_ptr(dir.add(off), new);
            }
        }
        let cb_va = read_u64_ptr(dir.add(24));
        if cb_va != 0 {
            let cb_array = base.add((cb_va - info.image_base) as usize);
            let mut p = cb_array as *mut u64;
            loop {
                let cb = read_u64_ptr(p as *mut u8);
                if cb == 0 { break; }
                if let Some(new) = rebase_va(cb, info.image_base, size_of_img, delta) {
                    write_u64_ptr(p as *mut u8, new);
                }
                p = p.add(1);
            }
        }
    }
    Ok(())
}

unsafe fn call_tls_callbacks(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    let (tls_rva, tls_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_TLS) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => return Ok(()),
    };
    let dir = base.add(tls_rva as usize);
    let cb_va = if info.pe32 { read_u32_ptr(dir.add(12)) as u64 } else { read_u64_ptr(dir.add(24)) };
    if cb_va == 0 { return Ok(()); }
    let cb_array = base.add((cb_va - info.image_base) as usize);
    type TlsFn = extern "system" fn(*mut c_void, DWORD, *mut c_void);
    log(&format!("calling TLS callbacks at array {:x}", cb_va));
    if info.pe32 {
        let mut p = cb_array as *const u32;
        loop {
            let cb = read_u32_ptr(p as *const u8);
            if cb == 0 { break; }
            let f: TlsFn = std::mem::transmute(base.add((cb as u64 - info.image_base) as usize));
            f(base as *mut c_void, DLL_PROCESS_ATTACH, null_mut());
            p = p.add(1);
        }
    } else {
        let mut p = cb_array as *const u64;
        loop {
            let cb = read_u64_ptr(p as *const u8);
            if cb == 0 { break; }
            let f: TlsFn = std::mem::transmute(base.add((cb - info.image_base) as usize));
            f(base as *mut c_void, DLL_PROCESS_ATTACH, null_mut());
            p = p.add(1);
        }
    }
    Ok(())
}

// ---- load-config absolute VA fixups ---------------------------------------------------------------

unsafe fn fixup_load_config(base: *mut u8, info: &pz1::PeInfo, delta: i64) -> Result<(), String> {
    let (lc_rva, lc_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => return Ok(()),
    };
    log(&format!("load config rva={:x} size={:x}", lc_rva, lc_size));
    let dir = base.add(lc_rva as usize);
    let size = read_u32_ptr(dir) as usize;
    if size == 0 || size > lc_size as usize { return Ok(()); }
    let size_of_img = info.size_of_image as u64;
    // Absolute VA field offsets. If the directory is smaller than a field, we simply skip it.
    let abs_vas: &[(usize, usize)] = if info.pe32 {
        // IMAGE_LOAD_CONFIG_DIRECTORY32 absolute VA fields (offsets relative to directory start):
        // 0x20 MaximumAllocationSize, 0x24 VirtualMemoryThreshold, 0x34 EditList,
        // 0x38 SecurityCookie, 0x3C SEHandlerTable, 0x44 GuardCFCheckFunctionPointer,
        // 0x48 GuardCFDispatchFunctionPointer, 0x4C GuardCFFunctionTable
        &[(0x20, 4), (0x24, 4), (0x34, 4), (0x38, 4), (0x3C, 4), (0x44, 4), (0x48, 4), (0x4C, 4)]
    } else {
        // IMAGE_LOAD_CONFIG_DIRECTORY64 absolute VA fields:
        // 0x28 MaximumAllocationSize, 0x30 VirtualMemoryThreshold, 0x48 EditList,
        // 0x50 SecurityCookie, 0x58 SEHandlerTable, 0x68 GuardCFCheckFunctionPointer,
        // 0x70 GuardCFDispatchFunctionPointer, 0x78 GuardCFFunctionTable
        &[(0x28, 8), (0x30, 8), (0x48, 8), (0x50, 8), (0x58, 8), (0x68, 8), (0x70, 8), (0x78, 8)]
    };
    for &(off, ptr_size) in abs_vas {
        if off + ptr_size > size { continue; }
        let va = if ptr_size == 4 { read_u32_ptr(dir.add(off)) as u64 } else { read_u64_ptr(dir.add(off)) };
        if let Some(new) = rebase_va(va, info.image_base, size_of_img, delta) {
            if ptr_size == 4 { write_u32_ptr(dir.add(off), new as u32); } else { write_u64_ptr(dir.add(off), new); }
            log(&format!("load-config off={:x} va {:x}->{:x}", off, va, new));
        }
    }
    Ok(())
}

// ---- exception table registration (x64) ----------------------------------------------------------

unsafe fn register_exception_table(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    if info.pe32 || info.machine != 0x8664 { return Ok(()); }
    register_exception_table_impl(base, info)
}

#[cfg(target_arch = "x86_64")]
unsafe fn register_exception_table_impl(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    let (exc_rva, exc_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
        Some(d) if d.0 != 0 && d.1 >= 12 => d,
        _ => return Ok(()),
    };
    let entry_count = exc_size / 12;
    if entry_count == 0 { return Ok(()); }
    let table = base.add(exc_rva as usize);
    log(&format!("RtlAddFunctionTable base={:p} table={:x} count={}", base, exc_rva, entry_count));
    if RtlAddFunctionTable(table as LPVOID, entry_count, base as ULONG64) == 0 {
        return Err(format!("RtlAddFunctionTable failed: {}", GetLastError()));
    }
    Ok(())
}

#[cfg(target_arch = "x86")]
unsafe fn register_exception_table_impl(_base: *mut u8, _info: &pz1::PeInfo) -> Result<(), String> { Ok(()) }

// ---- static TLS setup (reuse the loader's own static TLS slot for the mapped image) ---------------

unsafe fn setup_static_tls(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    let (tls_rva, _tls_size) = match info.dir(pz1::IMAGE_DIRECTORY_ENTRY_TLS) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => return Ok(()),
    };
    let dir = base.add(tls_rva as usize);
    // IMAGE_TLS_DIRECTORY offsets:
    // 32-bit: Start 0, End 4, AddressOfIndex 8, AddressOfCallBacks 12, SizeOfZeroFill 16
    // 64-bit: Start 0, End 8, AddressOfIndex 16, AddressOfCallBacks 24, SizeOfZeroFill 32
    let (start_raw, end_raw, addr_of_index, size_of_zero_fill) = if info.pe32 {
        (read_u32_ptr(dir) as u64,
         read_u32_ptr(dir.add(4)) as u64,
         read_u32_ptr(dir.add(8)) as u64,
         read_u32_ptr(dir.add(16)))
    } else {
        (read_u64_ptr(dir),
         read_u64_ptr(dir.add(8)),
         read_u64_ptr(dir.add(16)),
         read_u32_ptr(dir.add(32)))
    };
    if addr_of_index == 0 { return Ok(()); }

    let loader_idx = loader_tls_index().ok_or_else(|| "loader has no static TLS index to reuse".to_string())?;
    log(&format!("static TLS: using loader index {} for image, block size {}+{}",
                 loader_idx, end_raw.wrapping_sub(start_raw), size_of_zero_fill));

    let idx_ptr = addr_of_index as *mut u8;
    let orig_idx = read_u32_ptr(idx_ptr);
    // Point the payload's _tls_index at the loader's static TLS slot: the main-thread block we
    // install below AND every Windows-allocated new-thread block (from the patched .tlscpy
    // template) land at that slot, so the payload's TLS addressing finds them.
    write_u32_ptr(idx_ptr, loader_idx);
    log(&format!("static TLS: _tls_index va={:x} {} -> {} (loader slot)", addr_of_index, orig_idx, loader_idx));

    let raw_size = end_raw.wrapping_sub(start_raw) as usize;
    let total = raw_size + size_of_zero_fill as usize;
    let block = if total == 0 {
        null_mut()
    } else {
        let h = GetProcessHeap();
        let p = HeapAlloc(h, 0x00000008, total); // HEAP_ZERO_MEMORY covers SizeOfZeroFill
        if p.is_null() {
            return Err("HeapAlloc failed for static TLS block".into());
        }
        if raw_size > 0 {
            // Copy the payload's initial TLS values (already relocation-fixed in the mapped image).
            std::ptr::copy_nonoverlapping(start_raw as *const u8, p as *mut u8, raw_size);
        }
        p
    };

    set_thread_local_storage_pointer(loader_idx, block)?;
    TLS_BLOCK = block as *mut u8;
    TLS_BLOCK_SIZE = total;
    if !block.is_null() {
        let first = std::slice::from_raw_parts(block as *const u8, raw_size.min(32));
        log(&format!("static TLS: first block bytes {}", hex(first)));
    }
    Ok(())
}

unsafe fn loader_tls_index() -> Option<u32> {
    let loader = GetModuleHandleA(std::ptr::null()) as *mut u8;
    if loader.is_null() { return None; }
    let pe_off = read_u32_ptr(loader.add(0x3c)) as usize;
    let pe = loader.add(pe_off);
    let opt = pe.add(24);
    let magic = read_u16_ptr(opt);
    let pe32 = magic == 0x10b;
    let tls_dir_offset = 9 * 8; // IMAGE_DIRECTORY_ENTRY_TLS
    let (tls_rva, tls_size) = if pe32 {
        let data_dir = opt.add(0x60);
        (read_u32_ptr(data_dir.add(tls_dir_offset)), read_u32_ptr(data_dir.add(tls_dir_offset + 4)))
    } else {
        let data_dir = opt.add(0x70);
        (read_u32_ptr(data_dir.add(tls_dir_offset)), read_u32_ptr(data_dir.add(tls_dir_offset + 4)))
    };
    if tls_rva == 0 || tls_size == 0 { return None; }
    let tls_dir = loader.add(tls_rva as usize);
    let addr_of_index = if pe32 { read_u32_ptr(tls_dir.add(8)) as u64 } else { read_u64_ptr(tls_dir.add(16)) };
    if addr_of_index == 0 { return None; }
    Some(read_u32_ptr(addr_of_index as *const u8))
}

#[cfg(target_arch = "x86_64")]
unsafe fn set_thread_local_storage_pointer(idx: u32, block: LPVOID) -> Result<(), String> {
    use core::arch::asm;
    let teb: *mut c_void;
    asm!("mov {0}, qword ptr gs:[0x30]", out(reg) teb);
    let tlp_addr = (teb as *mut u8).add(0x58) as *mut *mut c_void;
    let arr = *tlp_addr as *mut *mut c_void;
    if arr.is_null() {
        return Err("TEB ThreadLocalStoragePointer is null".into());
    }
    *arr.add(idx as usize) = block;
    log(&format!("static TLS: TEB slot[{}] = {:p}", idx, block));
    Ok(())
}

#[cfg(target_arch = "x86")]
unsafe fn set_thread_local_storage_pointer(idx: u32, block: LPVOID) -> Result<(), String> {
    use core::arch::asm;
    let teb: *mut c_void;
    asm!("mov {0}, dword ptr fs:[0x18]", out(reg) teb);
    let tlp_addr = (teb as *mut u8).add(0x2c) as *mut *mut c_void;
    let arr = *tlp_addr as *mut *mut c_void;
    if arr.is_null() {
        return Err("TEB ThreadLocalStoragePointer is null".into());
    }
    *arr.add(idx as usize) = block;
    log(&format!("static TLS: TEB slot[{}] = {:p}", idx, block));
    Ok(())
}

// ---- section protections -------------------------------------------------------------------------

unsafe fn apply_protections(base: *mut u8, info: &pz1::PeInfo) -> Result<(), String> {
    for s in &info.sections {
        if s.virtual_size == 0 { continue; }
        let prot = section_protection(s);
        let addr = base.add(s.virtual_address as usize);
        let size = s.virtual_size as usize;
        let mut old = 0;
        if VirtualProtect(addr as LPVOID, size, prot, &mut old) == 0 {
            return Err(format!("VirtualProtect failed: {}", GetLastError()));
        }
    }
    Ok(())
}

fn section_protection(s: &pz1::PeSection) -> DWORD {
    let x = s.is_code();
    let w = s.is_writable();
    let r = s.is_readable();
    match (x, w) {
        (true, true) => PAGE_EXECUTE_READWRITE,
        (true, false) => PAGE_EXECUTE_READ,
        (false, true) => PAGE_READWRITE,
        (false, false) => if r { PAGE_READONLY } else { PAGE_READWRITE },
    }
}

// ---- execution -----------------------------------------------------------------------------------

/// Point the PEB's ImageBaseAddress at the mapped payload. Packed apps whose entry stub (or CRT)
/// derives its own base from gs:[0x60]+0x10 / fs:[0x30]+0x08 — instead of an absolute ImageBase —
/// would otherwise see THIS loader's base, XOR the wrong bytes, and jump into unmapped memory.
/// Also makes GetModuleHandle(NULL) return the payload, as the app expects. Must run after every
/// loader-side use of GetModuleHandle(NULL) (i.e. after setup_static_tls).
#[cfg(target_arch = "x86_64")]
unsafe fn set_peb_image_base(base: *mut c_void) {
    use core::arch::asm;
    let peb: *mut u8;
    asm!("mov {0}, qword ptr gs:[0x60]", out(reg) peb);
    *(peb.add(0x10) as *mut *mut c_void) = base;
    log(&format!("PEB ImageBaseAddress -> {:p}", base));
}

#[cfg(target_arch = "x86")]
unsafe fn set_peb_image_base(base: *mut c_void) {
    use core::arch::asm;
    let peb: *mut u8;
    asm!("mov {0}, dword ptr fs:[0x30]", out(reg) peb);
    *(peb.add(0x08) as *mut *mut c_void) = base;
    log(&format!("PEB ImageBaseAddress -> {:p}", base));
}

unsafe fn run_image(info: &pz1::PeInfo, base: *mut u8) -> Result<u32, String> {
    if env::var_os("PZ1_SKIP_TLS").map(|v| v == "1").unwrap_or(false) {
        log("skipping TLS callbacks (PZ1_SKIP_TLS=1)");
    } else {
        call_tls_callbacks(base, info)?;
    }
    let entry = base.add(info.entry_point as usize);
    log(&format!("jumping to OEP={:x}", info.entry_point));
    if !TLS_BLOCK.is_null() {
        let b = std::slice::from_raw_parts(TLS_BLOCK as *const u8, TLS_BLOCK_SIZE.min(64));
        log(&format!("pre-jump TLS block bytes {}", hex(b)));
    }
    let f: extern "system" fn() -> u32 = std::mem::transmute(entry);
    Ok(f())
}

// ---- helpers -------------------------------------------------------------------------------------

/// If `va` is an absolute virtual address inside the original preferred image, return it rebased to
/// the actual mapped base. Otherwise return None (already correct, zero, or outside the image).
fn rebase_va(va: u64, image_base: u64, size_of_image: u64, delta: i64) -> Option<u64> {
    if va == 0 { return None; }
    if va >= image_base && va < image_base + size_of_image {
        Some(va.wrapping_add(delta as u64))
    } else {
        None
    }
}

unsafe fn c_str(p: *const u8) -> CString {
    let s = CStr::from_ptr(p as *const i8);
    CString::from_vec_unchecked(s.to_bytes().to_vec())
}

fn dll_name_to_str(c: &CString) -> String {
    String::from_utf8_lossy(c.to_bytes()).to_string()
}

unsafe fn read_u16_ptr(p: *const u8) -> u16 { read_unaligned(p as *const u16) }
unsafe fn read_u32(p: *const u8, off: usize) -> u32 { read_unaligned((p.add(off)) as *const u32) }
unsafe fn read_u32_ptr(p: *const u8) -> u32 { read_unaligned(p as *const u32) }
unsafe fn read_u64_ptr(p: *const u8) -> u64 { read_unaligned(p as *const u64) }
unsafe fn write_u32_ptr(p: *mut u8, v: u32) { write_unaligned(p as *mut u32, v); }
unsafe fn write_u64_ptr(p: *mut u8, v: u64) { write_unaligned(p as *mut u64, v); }
