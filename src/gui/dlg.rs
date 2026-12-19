//! Save-as / folder pickers and the progress dialog that runs the tool.
//! The dialog shows a progress bar + job label; on completion it closes
//! itself and pops a success/failure message. No console, no log window.

use super::app::Job;
use super::ffi::*;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

const ID_ST_JOB: i32 = 300;
const ID_BAR: i32 = 301;
const ID_ST_STATUS: i32 = 302;

const PBS_MARQUEE: u32 = 0x0008;
const PBM_SETRANGE: u32 = 0x0401;
const PBM_SETPOS: u32 = 0x0402;
const PBM_SETMARQUEE: u32 = 0x040A;

struct Progress {
    hfont: HFONT,
}

unsafe extern "system" fn progress_wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_CREATE => {
            let dpi = GetDpiForSystem().max(96);
            let s = |v: i32| MulDiv(v, dpi as i32, 96);
            let hfont = CreateFontW(
                -MulDiv(11, dpi as i32, 72), 0, 0, 0, 500, 0, 0, 0, 1, 0, 0, 0, 0,
                to_wide("Segoe UI").as_ptr(),
            );
            let p = Box::new(Progress { hfont });
            set_window_ptr(hwnd, Box::into_raw(p) as *mut core::ffi::c_void);

            let job = CreateWindowExW(
                0,
                to_wide("STATIC").as_ptr(),
                to_wide("Preparing...").as_ptr(),
                WS_CHILD | WS_VISIBLE,
                s(20), s(18), s(460), s(44),
                hwnd, ID_ST_JOB as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
            );
            SendMessageW(job, WM_SETFONT, hfont as WPARAM, 1);

            let multi = wparam != 0; // multi-job: determinate bar; else marquee
            let style = if multi { WS_CHILD | WS_VISIBLE } else { WS_CHILD | WS_VISIBLE | PBS_MARQUEE };
            let bar = CreateWindowExW(
                WS_EX_CLIENTEDGE,
                to_wide("msctls_progress32").as_ptr(),
                std::ptr::null(),
                style,
                s(20), s(70), s(460), s(26),
                hwnd, ID_BAR as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
            );
            if multi {
                SendMessageW(bar, PBM_SETRANGE, 0, ((100) << 16) as LPARAM);
            } else {
                SendMessageW(bar, PBM_SETMARQUEE, 1, 0);
            }

            let status = CreateWindowExW(
                0,
                to_wide("STATIC").as_ptr(),
                to_wide("Running...").as_ptr(),
                WS_CHILD | WS_VISIBLE,
                s(20), s(106), s(460), s(24),
                hwnd, ID_ST_STATUS as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
            );
            let sfont = CreateFontW(-MulDiv(10, dpi as i32, 72), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 0, 0, to_wide("Segoe UI").as_ptr());
            SendMessageW(status, WM_SETFONT, sfont as WPARAM, 1);
            return 0;
        }
        WM_DESTROY => {
            let p = get_window_ptr(hwnd) as *mut Progress;
            if !p.is_null() {
                drop(Box::from_raw(p));
            }
            PostQuitMessage(0);
            return 0;
        }
        WM_PAINT => {
            let mut ps = [0u8; 96];
            let hdc = BeginPaint(hwnd, ps.as_mut_ptr() as *mut core::ffi::c_void);
            let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut rc);
            let bg = CreateSolidBrush(0x00F7F6F5);
            FillRect(hdc, &rc, bg);
            DeleteObject(bg as HGDIOBJ);
            EndPaint(hwnd, ps.as_ptr() as *const core::ffi::c_void);
            return 0;
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

struct JobOwned {
    label: String,
    args: Vec<OsString>,
}

/// Create the progress dialog (owned by the calling worker thread) and run all
/// jobs, advancing the bar. On completion the dialog closes itself and a
/// success/failure message is shown on the parent. Returns 0 on success.
pub fn run_progress(parent: HWND, jobs: &[Job]) -> i32 {
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let multi = jobs.len() > 1;
    let result: Arc<Mutex<Option<(bool, String)>>> = Arc::new(Mutex::new(None));

    // create the dialog on this thread
    let class = to_wide("ExeObfProgress");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(unsafe { std::mem::transmute(progress_wndproc as usize) }),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: std::ptr::null_mut(),
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    unsafe {
        RegisterClassExW(&wc);
        let dpi = GetDpiForSystem().max(96);
        let style = WS_OVERLAPPED | WS_CAPTION | WS_MINIMIZEBOX;
        let mut rc = RECT { left: 0, top: 0, right: MulDiv(500, dpi as i32, 96), bottom: MulDiv(150, dpi as i32, 96) };
        AdjustWindowRectEx(&mut rc, style, 0, 0);
        let title = to_wide("exe_obfuscator - working");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - (rc.right - rc.left)) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - (rc.bottom - rc.top)) / 2,
            rc.right - rc.left, rc.bottom - rc.top,
            parent,
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return 1;
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);

        // run the jobs on another thread so the dialog keeps pumping
        let jobs_owned: Vec<JobOwned> = jobs
            .iter()
            .map(|j| JobOwned { label: j.label.clone(), args: j.args.clone() })
            .collect();
        let res = result.clone();
        let hwnd_send = hwnd as usize;
        let runner = std::thread::spawn(move || {
            let mut failed: Option<(i32, String)> = None;
            let total = jobs_owned.len();
            for (k, job) in jobs_owned.iter().enumerate() {
                set_text(hwnd_send, ID_ST_JOB, &if total > 1 {
                    format!("{} ({}/{})", job.label, k + 1, total)
                } else {
                    job.label.clone()
                });
                let log = Arc::new(Mutex::new(String::new()));
                let code = run_one(&job.args, log.clone());
                if total > 1 {
                    SendMessageW(hwnd_send as HWND, PBM_SETPOS, (((k + 1) * 100 / total) & 0xFFFF) as WPARAM, 0);
                }
                if code != 0 {
                    let tail = {
                        let l = log.lock().unwrap();
                        let t: String = l.chars().rev().take(900).collect::<String>().chars().rev().collect();
                        t
                    };
                    failed = Some((code, tail));
                    break;
                }
            }
            *res.lock().unwrap() = Some((failed.is_none(), match failed {
                Some((code, tail)) => format!("exit code {}\n{}", code, tail),
                None => String::new(),
            }));
            PostMessageW(hwnd_send as HWND, WM_CLOSE, 0, 0);
        });

        // dialog message loop (WM_CLOSE from the runner destroys the window)
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let _ = runner.join();
    }

    let (ok, detail) = result.lock().unwrap().clone().unwrap_or((false, String::new()));
    unsafe {
        EnableWindow(parent, 1);
        let text = if ok {
            to_wide("Completed successfully.")
        } else {
            to_wide(&format!("Finished with errors.\n{}", detail))
        };
        MessageBoxW(
            parent,
            text.as_ptr(),
            to_wide("exe_obfuscator").as_ptr(),
            if ok { MB_ICONINFORMATION } else { MB_ICONERROR },
        );
    }
    if ok { 0 } else { 1 }
}

fn set_text(hwnd: usize, id: i32, text: &str) {
    unsafe {
        let h = GetDlgItem(hwnd as HWND, id);
        if !h.is_null() {
            SetWindowTextW(h, to_wide(text).as_ptr());
        }
    }
}

/// Escape control characters in captured output so it is safe to display
/// in a dialog (a raw \f, \b, etc. from a target's stdout otherwise
/// renders as garbage or shifts the remaining text).
fn escape_ctrl(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || (c as u32) == 0x7F => {
                out.push_str(&format!("\\x{:02X}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// Spawn one job, capturing output into `log` (kept for error reports).
fn run_one(args: &[OsString], log: Arc<Mutex<String>>) -> i32 {
    // diagnostic: record the exact child command line for support repros
    let _ = std::fs::write(std::env::temp_dir().join("exe_obfuscator_gui_cmdline.txt"),
        args.iter().map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" "));
    let mut cmd = Command::new(&args[0]);
    cmd.args(&args[1..])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            // A bare 1 here used to surface as "exit code 1" with an empty
            // detail; keep the real reason so the failure dialog is useful.
            let mut g = log.lock().unwrap();
            g.push_str(&format!("failed to start job: {e}
program: {:?}
args: {:?}
",
                                args.first(), &args[1..]));
            return 1;
        }
    };
    let out = child.stdout.take();
    let err = child.stderr.take();
    fn read<R: std::io::Read + Send + 'static>(r: Option<R>, log: Arc<Mutex<String>>) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            if let Some(r) = r {
                for line in BufReader::new(r).lines() {
                    if let Ok(l) = line {
                        let mut g = log.lock().unwrap();
                        if g.len() < 32_000 {
                            g.push_str(&escape_ctrl(&l));
                            g.push('\n');
                        }
                    }
                }
            }
        })
    }
    let t1 = read(out, log.clone());
    let t2 = read(err, log);
    let _ = t1.join();
    let _ = t2.join();
    child.wait().map(|s| s.code().unwrap_or(-1)).unwrap_or(-1)
}

/// Save-as dialog. `filter` is a double-NUL-terminated Windows filter string.
pub fn ask_save_file(parent: HWND, default_name: &str, filter: &str) -> Option<String> {
    unsafe {
        let mut file = vec![0u16; 520];
        let def: Vec<u16> = default_name.encode_utf16().collect();
        let n = def.len().min(519);
        file[..n].copy_from_slice(&def[..n]);

        let filter_w = to_wide(filter);
        let title = to_wide("Choose output file");
        let mut ofn: OPENFILENAMEW = std::mem::zeroed();
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = parent;
        ofn.lpstrFilter = filter_w.as_ptr();
        ofn.lpstrFile = file.as_mut_ptr();
        ofn.nMaxFile = 520;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_HIDEREADONLY;
        if GetSaveFileNameW(&mut ofn) == 0 {
            return None;
        }
        let len = file.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&file[..len]))
    }
}

/// Folder picker dialog.
pub fn ask_folder(parent: HWND, title: &str) -> Option<String> {
    unsafe {
        #[link(name = "ole32")]
        extern "system" {
            fn CoInitializeEx(pvReserved: *mut core::ffi::c_void, dwCoInit: u32) -> i32;
        }
        let _ = CoInitializeEx(std::ptr::null_mut(), 2); // STA

        let mut display = vec![0u16; 520];
        let title_w = to_wide(title);
        let mut bi: BROWSEINFOW = std::mem::zeroed();
        bi.hwndOwner = parent;
        bi.pszDisplayName = display.as_mut_ptr();
        bi.lpszTitle = title_w.as_ptr();
        bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
        let pidl = SHBrowseForFolderW(&mut bi);
        if pidl.is_null() {
            return None;
        }
        let mut path = vec![0u16; 520];
        let ok = SHGetPathFromIDListW(pidl, path.as_mut_ptr());
        CoTaskMemFree(pidl);
        if ok == 0 {
            return None;
        }
        let len = path.iter().position(|&c| c == 0).unwrap_or(0);
        Some(String::from_utf16_lossy(&path[..len]))
    }
}

// ---- main-entry picker (compress bundle) ----
// Single-select LISTBOX so hundreds of exes stay usable: the list scrolls and
// the dialog height never exceeds the screen.

const ID_LIST: i32 = 100;
const ID_PICK_OK: i32 = 1;
const ID_PICK_CANCEL: i32 = 2;
const BS_DEFPUSHBUTTON: u32 = 0x0000_0001;
const LBS_NOTIFY: u32 = 0x0001;
const LBS_HASSTRINGS: u32 = 0x0040;
const LBS_NOINTEGRALHEIGHT: u32 = 0x0100;
const LB_ADDSTRING: u32 = 0x0180;
const LB_SETCURSEL: u32 = 0x0186;
const LB_GETCURSEL: u32 = 0x0188;
const LBN_DBLCLK: u32 = 2;

thread_local! {
    static PICKER_RESULT: std::cell::RefCell<Option<usize>> = const { std::cell::RefCell::new(None) };
}

unsafe extern "system" fn picker_wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_COMMAND => {
            let id = (wparam & 0xFFFF) as i32;
            let code = ((wparam >> 16) & 0xFFFF) as u32;
            match id {
                ID_PICK_OK => {
                    let list = GetDlgItem(hwnd, ID_LIST);
                    let sel = SendMessageW(list, LB_GETCURSEL, 0, 0);
                    PICKER_RESULT.with(|r| *r.borrow_mut() = if sel >= 0 { Some(sel as usize) } else { None });
                    DestroyWindow(hwnd);
                    return 0;
                }
                ID_PICK_CANCEL => {
                    PICKER_RESULT.with(|r| *r.borrow_mut() = None);
                    DestroyWindow(hwnd);
                    return 0;
                }
                ID_LIST if code == LBN_DBLCLK => {
                    // double-click an entry = OK
                    let list = GetDlgItem(hwnd, ID_LIST);
                    let sel = SendMessageW(list, LB_GETCURSEL, 0, 0);
                    PICKER_RESULT.with(|r| *r.borrow_mut() = if sel >= 0 { Some(sel as usize) } else { None });
                    DestroyWindow(hwnd);
                    return 0;
                }
                _ => return 0,
            }
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            return 0;
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

/// Popup listing the exe names; returns the chosen index (None = cancelled).
/// Blocks until the user decides. The list scrolls, so any count fits.
pub fn ask_main_entry(parent: HWND, names: &[String]) -> Option<usize> {
    if names.is_empty() {
        return None;
    }
    let hinst = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class = to_wide("ExeObfMainEntry");
    let wc = WNDCLASSEXW {
        cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
        style: CS_HREDRAW | CS_VREDRAW,
        lpfnWndProc: Some(unsafe { std::mem::transmute(picker_wndproc as usize) }),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinst,
        hIcon: std::ptr::null_mut(),
        hCursor: unsafe { LoadCursorW(std::ptr::null_mut(), IDC_ARROW) },
        hbrBackground: std::ptr::null_mut(),
        lpszMenuName: std::ptr::null(),
        lpszClassName: class.as_ptr(),
        hIconSm: std::ptr::null_mut(),
    };
    unsafe {
        PICKER_RESULT.with(|r| *r.borrow_mut() = None);
        RegisterClassExW(&wc);
        let dpi = GetDpiForSystem().max(96);
        let s = |v: i32| MulDiv(v, dpi as i32, 96);
        // show at most 8 rows; the list scrolls beyond that
        let visible = names.len().min(8) as i32;
        let list_h = s(26) * visible + s(6);
        let client_h = s(52) + list_h + s(64);
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU;
        let mut rc = RECT { left: 0, top: 0, right: s(430), bottom: client_h };
        AdjustWindowRectEx(&mut rc, style, 0, 0);
        let title = to_wide("Choose the main entry");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - (rc.right - rc.left)) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - (rc.bottom - rc.top)) / 2,
            rc.right - rc.left, rc.bottom - rc.top,
            parent,
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return None;
        }
        let hfont = CreateFontW(
            -MulDiv(11, dpi as i32, 72), 0, 0, 0, 500, 0, 0, 0, 1, 0, 0, 0, 0,
            to_wide("Segoe UI").as_ptr(),
        );

        let head = CreateWindowExW(
            0,
            to_wide("STATIC").as_ptr(),
            to_wide("Several runnable files detected - pick the main entry:").as_ptr(),
            WS_CHILD | WS_VISIBLE,
            s(16), s(14), s(398), s(24),
            hwnd, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(),
        );
        SendMessageW(head, WM_SETFONT, hfont as WPARAM, 1);

        let list = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            to_wide("LISTBOX").as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP | LBS_NOTIFY | LBS_HASSTRINGS | LBS_NOINTEGRALHEIGHT,
            s(16), s(44), s(398), list_h,
            hwnd, ID_LIST as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
        );
        SendMessageW(list, WM_SETFONT, hfont as WPARAM, 1);
        for n in names {
            SendMessageW(list, LB_ADDSTRING, 0, to_wide(n).as_ptr() as LPARAM);
        }
        SendMessageW(list, LB_SETCURSEL, 0, 0);

        let y = s(56) + list_h;
        let ok = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("OK").as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON | WS_TABSTOP,
            s(232), y, s(88), s(28),
            hwnd, ID_PICK_OK as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
        );
        SendMessageW(ok, WM_SETFONT, hfont as WPARAM, 1);
        let cancel = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("Cancel").as_ptr(),
            WS_CHILD | WS_VISIBLE | 0 | WS_TABSTOP,
            s(326), y, s(88), s(28),
            hwnd, ID_PICK_CANCEL as HMENU, std::ptr::null_mut(), std::ptr::null_mut(),
        );
        SendMessageW(cancel, WM_SETFONT, hfont as WPARAM, 1);

        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        PICKER_RESULT.with(|r| *r.borrow())
    }
}
