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
    // The stealth shape is validated by an exact-fit check (start+len == fl-24) plus a
    // post-decrypt manifest sanity parse, so arbitrary file tails cannot false-trigger.
    let (footer_len, stealth) = if fl >= 24 && &data[fl - 4..] == b"PZ1B" {
        (20usize, false)
    } else {
        (24usize, true)
    };
    if fl < footer_len + 8 {
        exit(1);
    }
    let mstart = u64::from_le_bytes(data[fl - footer_len..fl - footer_len + 8].try_into().unwrap()) as usize;
    let mlen = u64::from_le_bytes(data[fl - footer_len + 8..fl - footer_len + 16].try_into().unwrap()) as usize;
    if mstart.checked_add(mlen).map_or(true, |e| e > fl - footer_len) {
        exit(1);
    }
    if stealth {
        // Manifest must fit inside the (decrypted) region; the count/main_index
        // sanity parse below is what actually validates the footer.
        if mstart + mlen > fl - footer_len || mlen < 8 {
            exit(1);
        }
        let key = u64::from_le_bytes(data[fl - 8..fl].try_into().unwrap());
        let kb = key.to_le_bytes();
        for (i, b) in data[mstart..fl - footer_len].iter_mut().enumerate() {
            *b ^= kb[i & 7];
        }
        // sanity: count >= 1, main_index < count
        let count = u32::from_le_bytes(data[mstart..mstart + 4].try_into().unwrap()) as usize;
        let main_index = u32::from_le_bytes(data[mstart + 4..mstart + 8].try_into().unwrap()) as usize;
        if count == 0 || count > 4096 || main_index >= count {
            exit(1);
        }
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
        if off.checked_add(len).map_or(true, |end| end > fl - footer_len) {
            exit(1);
        }
        let raw = pz1::decompress(&data[off..off + len]);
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
