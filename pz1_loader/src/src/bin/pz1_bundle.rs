//! PZ1 BUNDLE loader: self-extracting multi-file archive.
//! Layout of the bundle exe (built by exe_obfuscator's `-c --bundle`):
//!   legacy  : [this loader][manifest][payload 0..n][u64 mstart][u64 mlen]["PZ1B"]
//!   stealth : [this loader][XOR(manifest+payloads)][u64 mstart][u64 mlen][u64 xor_key]
//! At runtime: read own file, parse the manifest, decompress every payload with
//! pz1::decompress, write the files into a fresh directory under %TEMP%, then
//! CreateProcess the main entry with that directory as its working directory,
//! wait for it to exit, and propagate its exit code. Files stay on disk after
//! the app exits (the directory is per-launch unique).
#![cfg_attr(feature = "gui", windows_subsystem = "windows")]

#[path = "../../../src/pz1.rs"]
mod pz1;

use std::ffi::{c_void, OsString};
use std::os::windows::ffi::OsStringExt;
use std::ptr;

type HANDLE = *mut c_void;
type LPVOID = *mut c_void;
type LPCWSTR = *const u16;
type LPWSTR = *mut u16;
type BOOL = i32;
type DWORD = u32;

const INFINITE: DWORD = 0xFFFF_FFFF;

#[repr(C)]
struct STARTUPINFOW {
    cb: DWORD,
    lpReserved: LPVOID,
    lpDesktop: LPVOID,
    lpTitle: LPVOID,
    dwX: DWORD,
    dwY: DWORD,
    dwXSize: DWORD,
    dwYSize: DWORD,
    dwXCountChars: DWORD,
    dwYCountChars: DWORD,
    dwFillAttribute: DWORD,
    dwFlags: DWORD,
    wShowWindow: u16,
    cbReserved2: u16,
    lpReserved2: *mut u8,
    hStdInput: HANDLE,
    hStdOutput: HANDLE,
    hStdError: HANDLE,
}

#[repr(C)]
struct PROCESS_INFORMATION {
    hProcess: HANDLE,
    hThread: HANDLE,
    dwProcessId: DWORD,
    dwThreadId: DWORD,
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleFileNameW(hModule: HANDLE, lpFilename: LPWSTR, nSize: DWORD) -> DWORD;
    fn GetTempPathW(nBufferLength: DWORD, lpBuffer: LPWSTR) -> DWORD;
    fn CreateDirectoryW(lpPathName: LPCWSTR, lpSecurityAttributes: LPVOID) -> BOOL;
    fn CreateProcessW(
        lpApplicationName: LPCWSTR,
        lpCommandLine: LPWSTR,
        lpProcessAttributes: LPVOID,
        lpThreadAttributes: LPVOID,
        bInheritHandles: BOOL,
        dwCreationFlags: DWORD,
        lpEnvironment: LPVOID,
        lpCurrentDirectory: LPCWSTR,
        lpStartupInfo: *const STARTUPINFOW,
        lpProcessInformation: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    fn WaitForSingleObject(hHandle: HANDLE, dwMilliseconds: DWORD) -> DWORD;
    fn GetExitCodeProcess(hProcess: HANDLE, lpExitCode: *mut DWORD) -> BOOL;
    fn GetCurrentProcessId() -> DWORD;
    fn GetTickCount() -> DWORD;
    fn GetCommandLineW() -> *const u16;
    fn AttachConsole(dwProcessId: DWORD) -> BOOL;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn exit(code: u32) -> ! {
    std::process::exit(code as i32)
}

fn self_path() -> String {
    unsafe {
        let mut buf = vec![0u16; 520];
        let n = GetModuleFileNameW(ptr::null_mut(), buf.as_mut_ptr(), 520);
        OsString::from_wide(&buf[..n as usize]).to_string_lossy().into_owned()
    }
}

/// Everything after argv[0] of our own command line (verbatim, quotes intact).
fn own_args_tail() -> String {
    unsafe {
        let cmd = GetCommandLineW();
        if cmd.is_null() {
            return String::new();
        }
        let len = (0..).take_while(|&i| *cmd.add(i) != 0).count();
        let full = OsString::from_wide(std::slice::from_raw_parts(cmd, len))
            .to_string_lossy()
            .into_owned();
        let t = full.trim_start();
        let rest = if let Some(stripped) = t.strip_prefix('"') {
            match stripped.find('"') {
                Some(i) => &stripped[i + 1..],
                None => "",
            }
        } else {
            match t.find(' ') {
                Some(i) => &t[i..],
                None => "",
            }
        };
        rest.trim_start().to_string()
    }
}

struct Entry {
    name: String,
    off: u64,
    len: u64,
}

// Locate the bundle footer scanning backward from EOF, tolerating data
// appended after it (version resources, obfuscator stub sections, overlay
// junk - the EOF-relative lookup used to miss and the loader silently
// exited). Returns (footer_pos, stealth).
fn find_bundle_footer(data: &[u8]) -> Option<(usize, bool)> {
    const TAIL: usize = 256 * 1024;
    let fl = data.len();
    if fl < 24 { return None }
    let lo = fl.saturating_sub(TAIL);
    // legacy: [u64 mstart][u64 mlen]["PZ1B"] - magic-tagged
    let mut p = fl - 4;
    loop {
        if &data[p..p + 4] == b"PZ1B" {
            let mstart = u64::from_le_bytes(data[p - 16..p - 8].try_into().unwrap()) as usize;
            let mlen = u64::from_le_bytes(data[p - 8..p].try_into().unwrap()) as usize;
            if mstart.checked_add(mlen).map_or(false, |e| e <= p - 16) && mlen >= 8 {
                return Some((p - 16, false));
            }
        }
        if p == lo { break }
        p -= 1;
    }
    // stealth: [region][u64 mstart][u64 mlen][u64 xor_key] (8-aligned scan;
    // the post-decrypt manifest sanity parse validates the candidate)
    let mut p = fl.saturating_sub(24);
    loop {
        let mstart = u64::from_le_bytes(data[p..p + 8].try_into().unwrap()) as usize;
        let mlen = u64::from_le_bytes(data[p + 8..p + 16].try_into().unwrap()) as usize;
        if mstart.checked_add(mlen).map_or(false, |e| e <= p) && mlen >= 8 {
            let key = u64::from_le_bytes(data[p + 16..p + 24].try_into().unwrap());
            let kb = key.to_le_bytes();
            let hdr: Vec<u8> = data[mstart..mstart + 8].iter().enumerate()
                .map(|(i, &b)| b ^ kb[i & 7]).collect();
            let count = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
            let main_index = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            if count >= 1 && count <= 4096 && main_index < count {
                return Some((p, true));
            }
        }
        if p <= lo { break }
        p = p.saturating_sub(8);
    }
    None
}


/// Full-manifest validation walk (read-only): count/main_index sanity, per
/// entry printable name + payload bounds. `rel` selects the offset base
/// (true = relative to the manifest start).
fn manifest_walk(data: &[u8], mstart: usize, mlen: usize, region_end: usize, rel: bool) -> bool {
    let m = &data[mstart..mstart + mlen];
    if m.len() < 8 { return false }
    let count = u32::from_le_bytes(m[0..4].try_into().unwrap()) as usize;
    let main_index = u32::from_le_bytes(m[4..8].try_into().unwrap()) as usize;
    if count == 0 || count > 4096 || main_index >= count { return false }
    let mut pos = 8usize;
    for _ in 0..count {
        if pos + 4 > m.len() { return false }
        let nl = u32::from_le_bytes(m[pos..pos + 4].try_into().unwrap()) as usize;
        pos += 4;
        if nl == 0 || nl > 512 || pos + nl + 16 > m.len() { return false }
        if !m[pos..pos + nl].iter().all(|&c| (0x20..0x7f).contains(&c)) { return false }
        pos += nl;
        let off = u64::from_le_bytes(m[pos..pos + 8].try_into().unwrap()) as usize;
        let len = u64::from_le_bytes(m[pos + 8..pos + 16].try_into().unwrap()) as usize;
        pos += 16;
        let abs_end = if rel { mstart + off + len } else { off + len };
        if abs_end > region_end { return false }
    }
    pos == m.len()
}

fn main() {
    let path = self_path();
    let mut data = match std::fs::read(&path) {
        Ok(d) => d,
        Err(_) => exit(1),
    };
    let fl = data.len();
    // Footer shapes:
    //   legacy  : [u64 manifest_start][u64 manifest_len]["PZ1B"]            (20 bytes)
    //   stealth : [u64 manifest_start][u64 manifest_len][u64 xor_key]       (24 bytes, no marker)
    //             with the whole [manifest_start .. fl-24) region XOR-encrypted by the key.
    // Located by a backward tail scan (see find_bundle_footer), so trailing
    // data appended after packing no longer breaks extraction.
    let (footer_pos, stealth) = match find_bundle_footer(&data) {
        Some(v) => v,
        None => exit(1),
    };
    let footer_len = if stealth { 24usize } else { 20usize };
    let field1 = u64::from_le_bytes(data[footer_pos..footer_pos + 8].try_into().unwrap()) as usize;
    let mlen = u64::from_le_bytes(data[footer_pos + 8..footer_pos + 16].try_into().unwrap()) as usize;
    if mlen < 8 { exit(1); }
    let key = if stealth {
        u64::from_le_bytes(data[footer_pos + 16..footer_pos + 24].try_into().unwrap())
    } else { 0 };
    // Two manifest formats (mirror of the C loader):
    //   new (shift-invariant): field1 = mback = manifest distance behind the
    //     footer; entry offsets relative to the manifest start.
    //   old: field1 = absolute manifest offset; entry offsets absolute.
    let mut mstart = 0usize;
    let mut rel = false;
    {
        let mut ok = false;
        if field1 <= footer_pos && field1 >= mlen {
            mstart = footer_pos - field1;
            if stealth {
                let kb = key.to_le_bytes();
                for i in 0..footer_pos - mstart { data[mstart + i] ^= kb[i & 7]; }
            }
            if manifest_walk(&data, mstart, mlen, footer_pos, true) {
                ok = true; rel = true;
            } else if stealth {
                let kb = key.to_le_bytes();
                for i in 0..footer_pos - mstart { data[mstart + i] ^= kb[i & 7]; }
            }
        }
        if !ok && (field1 as u64) + (mlen as u64) <= footer_pos as u64 {
            mstart = field1;
            if stealth {
                let kb = key.to_le_bytes();
                for i in 0..footer_pos - mstart { data[mstart + i] ^= kb[i & 7]; }
            }
            if manifest_walk(&data, mstart, mlen, footer_pos, false) {
                ok = true;
            }
        }
        if !ok { exit(1); }
    }
    let manifest = &data[mstart..mstart + mlen];
    let mut pos = 0usize;
    let take = |p: &mut usize, n: usize, m: &usize| -> Option<&[u8]> {
        if *p + n <= *m { let s = &manifest[*p..*p + n]; *p += n; Some(s) } else { None }
    };
    let count = u32::from_le_bytes(take(&mut pos, 4, &mlen).unwrap_or(&[0; 4]).try_into().unwrap()) as usize;
    let main_index = u32::from_le_bytes(take(&mut pos, 4, &mlen).unwrap_or(&[0; 4]).try_into().unwrap()) as usize;
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let nl = u32::from_le_bytes(take(&mut pos, 4, &mlen).unwrap_or(&[0; 4]).try_into().unwrap()) as usize;
        let name_b = match take(&mut pos, nl, &mlen) { Some(b) => b, None => exit(1) };
        let name = String::from_utf8_lossy(name_b).into_owned();
        let off = u64::from_le_bytes(take(&mut pos, 8, &mlen).unwrap_or(&[0; 8]).try_into().unwrap());
        let len = u64::from_le_bytes(take(&mut pos, 8, &mlen).unwrap_or(&[0; 8]).try_into().unwrap());
        entries.push(Entry { name, off, len });
    }
    if entries.is_empty() || main_index >= entries.len() {
        exit(1);
    }

    // extraction directory under %TEMP%
    let dir = unsafe {
        let mut tbuf = vec![0u16; 520];
        let tn = GetTempPathW(520, tbuf.as_mut_ptr());
        let temp = OsString::from_wide(&tbuf[..tn as usize]).to_string_lossy().into_owned();
        let dir = format!("{}pz1b_{}_{}", temp, GetCurrentProcessId(), GetTickCount());
        let w = wide(&dir);
        if CreateDirectoryW(w.as_ptr(), ptr::null_mut()) == 0 {
            exit(1);
        }
        dir
    };

    // decompress + write every file
    for e in &entries {
        let (off, len) = (e.off as usize, e.len as usize);
        let abs = if rel { mstart + off } else { off };
        if abs.checked_add(len).map_or(true, |end| end > footer_pos) {
            exit(1);
        }
        let raw = pz1::decompress(&data[abs..abs + len]);
        let target = format!("{}\\{}", dir, e.name);
        if std::fs::write(&target, &raw).is_err() {
            exit(1);
        }
    }

    // launch the main entry with the extraction dir as its working directory
    let main_path = format!("{}\\{}", dir, entries[main_index].name);
    // forward any arguments the bundle itself was started with
    let tail = own_args_tail();
    let cmdline = if tail.is_empty() {
        format!("\"{}\"", main_path)
    } else {
        format!("\"{}\" {}", main_path, tail)
    };
    let mut cmdline_w = wide(&cmdline);
    let main_w = wide(&main_path);
    let dir_w = wide(&dir);
    // If the bundle was launched from a terminal, attach to that console so the
    // main entry's output appears in the SAME window (and stays scrollable when
    // it exits on bad switches). Harmless when double-clicked: the call fails
    // and the child simply gets its own console as before.
    unsafe {
        AttachConsole(0xFFFF_FFFF); // ATTACH_PARENT_CONSOLE
    }
    let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
    si.cb = std::mem::size_of::<STARTUPINFOW>() as DWORD;
    let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        CreateProcessW(
            main_w.as_ptr(),
            cmdline_w.as_mut_ptr(),
            ptr::null_mut(),
            ptr::null_mut(),
            0,
            0,
            ptr::null_mut(),
            dir_w.as_ptr(),
            &si,
            &mut pi,
        )
    };
    if ok == 0 {
        exit(1);
    }
    unsafe {
        WaitForSingleObject(pi.hProcess, INFINITE);
        let mut code: DWORD = 0;
        if GetExitCodeProcess(pi.hProcess, &mut code) != 0 {
            exit(code);
        }
        exit(0);
    }
}
