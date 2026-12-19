//! Drag & drop target panels, the main window, and the run pipeline.
//! All layout is designed in 96-DPI units and scaled by the actual DPI.

use super::ffi::*;
use std::path::PathBuf;

// design-space (96 dpi) client size
const D_W: i32 = 780;
const D_H: i32 = 540;

const WM_APP_DELAYED: u32 = 0x8000 + 60; // create child controls after WM_CREATE
const ID_CB_PROTECT: i32 = 100;
const ID_CB_TAMPER: i32 = 101;
const ID_CB_DEBUG: i32 = 102;
const ID_CB_FUNCS: i32 = 103;
const ID_CB_RES: i32 = 104;
const ID_CB_STEALTH: i32 = 105;
const ID_CB_ECODE: i32 = 106;    // --encrypt-code
const ID_CB_ADV: i32 = 107;      // --advanced-protection
const ID_CB_ADECOMP: i32 = 109;  // --anti-decompile (.NET only)
const ID_CB_MAX: i32 = 110;      // --max-protection (applies every layer)
const ID_CB_DNF: i32 = 111;      // --dotnet-flatten (.NET only, opt-in)
const ID_CB_DNLZ: i32 = 112;     // --dotnet-lazy-decrypt (.NET exe only, opt-in)
const ID_CB_MORD: i32 = 116;     // --member-order (.NET only; part of --max-protection)
const ID_CB_LOSTR: i32 = 117;    // --low-entropy-strings (.NET only, opt-in)
const ID_CB_NOVM: i32 = 118;     // --no-vm (opt-out under --max-protection)
const ID_CB_NOLAZY: i32 = 120;   // --no-lazy-decrypt
const ID_CB_NOAT: i32 = 121;     // --no-anti-tamper
const ID_CB_ADUMP: i32 = 124;    // --anti-dump (native + .NET in-memory header wipe)
const ID_CB_DVM: i32 = 125;      // --dotnet-vm (.NET IL virtualization; part of --max-protection)
const ID_CB_CONST: i32 = 126;    // --dotnet-consts-array (.NET constants+strings to getters; part of --max-protection)
const ID_CB_AVM: i32 = 127;      // --anti-vm (native x64/x86 stub + .NET vm_check; opt-in - denies real users running in VMs, so it is never part of --max-protection)
const ID_CB_DCHK: i32 = 128;     // --decoy-checks (.NET + native fake license validators; opt-in misdirection layer)
const ID_CB_PROXY: i32 = 130;    // --dotnet-ref-proxy (.NET call indirection; part of --max-protection)
const ID_CB_WEAVE: i32 = 129;    // --weave (.NET IL execution weaving: integer statement-runs become interpreter-executed fragments; opt-in, composes with max - the engine gates VM/lazy combos itself)
const ID_CB_AVS: i32 = 131;      // --av-safe (experimental low-AV-heuristic profile; mutually exclusive with --max-protection)
// "More options" dropdown (popup panel) resident flags: the niche / less
// common switches + the whole BitMono set. They keep the same checked/
// enabled logic as the grid - only their parent window differs.
const ID_CB_DN_CALLI: i32 = 140;     // --dotnet-calli
const ID_CB_DN_OBJRET: i32 = 141;    // --dotnet-object-return
const ID_CB_DN_LOCALS: i32 = 142;    // --dotnet-locals-encode
const ID_CB_DN_ABP: i32 = 143;       // --dotnet-anti-breakpoints
const ID_CB_DN_ANTIDNSPY: i32 = 144; // --dotnet-antidnspy
const ID_CB_DN_ANTITOOL: i32 = 145;  // --dotnet-anti-tooling
const ID_CB_DN_JUNKSCALE: i32 = 146; // --dotnet-junk-scale 100 (fixed value)
const ID_CB_DN_POISON: i32 = 147;    // --dotnet-poison
const ID_CB_OVERLAY_JUNK: i32 = 148; // --overlay-junk-kb 64 (fixed value)
const ID_CB_NT_CALLI: i32 = 149;     // --native-calli
const ID_CB_NT_JUNK: i32 = 150;      // --native-junk
const ID_BTN_MORE: i32 = 202;        // opens the dropdown popup
const WM_CTLCOLORBTN: u32 = 0x0135;
const ID_EDIT_EXTRA: i32 = 300;  // free-form extra CLI arguments (value flags: --expire-date, --hwid-lock, ...)
const ID_BTN_START: i32 = 200;
const ID_BTN_RESET: i32 = 201;

// light professional theme: cool white chrome, blue obfuscate side,
// teal compress side, slate text
// NOTE: COLORREF layout is 0x00bbggrr - byte nibble order is BLUE|GREEN|RED,
// so the hex below reads as BGR (the codebase's historical convention).
const COLOR_BG: u32 = 0x00F5F8FA;           // cool paper white
const COLOR_PANEL: u32 = 0x00FFFFFF;
const COLOR_PANEL_LEFT: u32 = 0x00DFE8F0;   // obfuscate side: pale steel blue
const COLOR_PANEL_RIGHT: u32 = 0x00E3F1E9;  // compress side: pale sage
const COLOR_BORDER: u32 = 0x00BEC4C9;
const COLOR_ACCENT_OBF: u32 = 0x002D5AA3;   // professional blue
const COLOR_ACCENT_CMP: u32 = 0x004E7A3E;   // deep sage green
const COLOR_TEXT: u32 = 0x00423B34;
const COLOR_SUB: u32 = 0x0080786E;
const COLOR_DISABLED_BG: u32 = 0x00E2E6E9;
const COLOR_DISABLED_TEXT: u32 = 0x009AA2A8;
const COLOR_START: u32 = 0x002B5AA3;        // blue (matches obfuscate accent)
const COLOR_START_PRESS: u32 = 0x0022486E;
const COLOR_HEADER: u32 = 0x00EBEFF2;       // window caption
const COLOR_HEADER_TEXT: u32 = 0x00423B34;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    None,
    Obfuscate,
    Compress,
}

pub struct App {
    pub hwnd: HWND,
    pub mode: Mode,
    pub files: Vec<PathBuf>,
    pub folder_input: Option<PathBuf>,
    pub(crate) hover: u8,
    pub(crate) drop_target: *mut core::ffi::c_void,
    hfont: HFONT,
    hfont_big: HFONT,
    pub(crate) rect_left: RECT,
    pub(crate) rect_right: RECT,
    pub running: bool,
    dpi: u32,
    hbrush_bg: isize, // window-background brush for WM_CTLCOLORBTN
    pub popup: HWND,      // "More options" dropdown host (created lazily)
    pub popup_open: bool,
}

impl App {
    /// scale a 96-dpi design value to physical pixels
    fn s(&self, v: i32) -> i32 {
        unsafe { MulDiv(v, self.dpi as i32, 96) }
    }
}



/// flags hosted by the "More options" dropdown popup instead of the grid
fn is_popup_flag(id: i32) -> bool {
    matches!(id,
        ID_CB_ADECOMP | ID_CB_DNF | ID_CB_DNLZ | ID_CB_MORD | ID_CB_LOSTR
        | ID_CB_PROXY | ID_CB_ADUMP | ID_CB_AVM | ID_CB_DCHK | ID_CB_NOLAZY | ID_CB_NOAT
        | ID_CB_DN_CALLI | ID_CB_DN_OBJRET | ID_CB_DN_LOCALS | ID_CB_DN_ABP
        | ID_CB_DN_ANTIDNSPY | ID_CB_DN_ANTITOOL | ID_CB_DN_JUNKSCALE | ID_CB_DN_POISON
        | ID_CB_OVERLAY_JUNK | ID_CB_NT_CALLI | ID_CB_NT_JUNK)
}

/// every dropdown flag, in display order (2 columns of 11)
fn popup_flags() -> [i32; 22] {
    [
        ID_CB_DNF, ID_CB_DNLZ, ID_CB_MORD, ID_CB_PROXY, ID_CB_ADECOMP,
        ID_CB_LOSTR, ID_CB_ADUMP, ID_CB_AVM, ID_CB_DCHK, ID_CB_NOLAZY, ID_CB_NOAT,
        ID_CB_DN_CALLI, ID_CB_DN_OBJRET, ID_CB_DN_LOCALS, ID_CB_DN_ABP,
        ID_CB_DN_ANTIDNSPY, ID_CB_DN_ANTITOOL, ID_CB_DN_JUNKSCALE, ID_CB_DN_POISON,
        ID_CB_OVERLAY_JUNK, ID_CB_NT_CALLI, ID_CB_NT_JUNK,
    ]
}

impl App {
    /// window hosting a given flag id (grid vs dropdown popup)
    fn flag_hwnd(&self, id: i32) -> HWND {
        if is_popup_flag(id) { self.popup } else { self.hwnd }
    }
}

/// check/uncheck a flag wherever it lives
fn check_flag(app: &App, id: i32, val: i32) {
    unsafe {
        let h = app.flag_hwnd(id);
        if !h.is_null() {
            CheckDlgButton(h, id, val as u32);
        }
    }
}

/// checked state, whichever window hosts the flag
fn flag_checked(app: &App, id: i32) -> bool {
    unsafe {
        let h = app.flag_hwnd(id);
        !h.is_null() && IsDlgButtonChecked(h, id) == 1
    }
}

/// enabled + checked (the emit predicate - same rule as the grid boxes)
fn flag_enabled_checked(app: &App, id: i32) -> bool {
    unsafe {
        let parent = app.flag_hwnd(id);
        let h = GetDlgItem(parent, id);
        !h.is_null() && IsDlgButtonChecked(parent, id) == 1 && IsWindowEnabled(h) != 0
    }
}

/// enable/disable a flag box wherever it lives
fn enable_flag(app: &App, id: i32, on: bool) {
    unsafe {
        let h = GetDlgItem(app.flag_hwnd(id), id);
        if let Some(h) = h.as_mut() {
            EnableWindow(h, if on { 1 } else { 0 });
        }
    }
}

// dropdown scroll state (single popup per process): current offset, the
// content height, the header height, and the DPI scale (all physical px).
// Children are positioned by popup_item_rect() on EVERY scroll - no
// ScrollWindowEx: its SW_SCROLLCHILDREN path moved partially-clipped
// children inconsistently (observed: overlapping checkboxes + an empty
// band at the top after dragging the thumb).
static POPUP_SCROLL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static POPUP_CONTENT_H: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static POPUP_HDR_H: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
static POPUP_DPI: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(96);

/// one source of truth for a dropdown checkbox's placement (physical px):
/// 2 columns x 11 rows, `off` = current scroll offset
fn popup_item_rect(i: usize, off: i32, dpi: i32) -> (i32, i32, i32, i32) {
    unsafe {
        let s = |v: i32| MulDiv(v, dpi, 96);
        let col = (i / 11) as i32;
        let row = (i % 11) as i32;
        (s(16) + col * s(318), s(44) + row * s(32) - off, s(308), s(26))
    }
}

/// scroll the popup content to a new offset: clamp, then reposition every
/// checkbox from the shared layout (repaint included in MoveWindow)
fn popup_scroll_to(hwnd: HWND, new_off: i32) {
    unsafe {
        use std::sync::atomic::Ordering::Relaxed;
        let hdr = POPUP_HDR_H.load(Relaxed);
        let content = POPUP_CONTENT_H.load(Relaxed);
        let dpi = POPUP_DPI.load(Relaxed);
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc);
        let max_off = (content - (rc.bottom - hdr)).max(0);
        let off = new_off.clamp(0, max_off);
        POPUP_SCROLL.store(off, Relaxed);
        for (i, &id) in popup_flags().iter().enumerate() {
            let h = GetDlgItem(hwnd, id);
            if h.is_null() { continue }
            let (x, y, w, hgt) = popup_item_rect(i, off, dpi);
            MoveWindow(h, x, y, w, hgt, 1);
        }
        // repaint the strip the children vacated (bottom after scrolling
        // down, top after scrolling up)
        InvalidateRect(hwnd, std::ptr::null(), 1);
        let si = SCROLLINFO {
            cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
            fMask: SIF_POS,
            nMin: 0, nMax: 0, nPage: 0,
            nPos: off,
            nTrackPos: 0,
        };
        SetScrollInfo(hwnd, 1, &si, 1); // SB_VERT = 1
    }
}

/// dropdown popup window procedure: white panel, and checkbox commands are
/// forwarded to the main window so mutual exclusion / the selected-count
/// label update in one place.
unsafe extern "system" fn popup_wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_PAINT => {
            let mut ps = [0u8; 96];
            let hdc = BeginPaint(hwnd, ps.as_mut_ptr() as *mut core::ffi::c_void);
            let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut rc);
            let bg = CreateSolidBrush(COLOR_PANEL);
            FillRect(hdc, &rc, bg);
            DeleteObject(bg as HGDIOBJ);
            // the header is a topmost STATIC child (white, opaque): scrolled
            // checkboxes slide UNDER it instead of painting over the title
            EndPaint(hwnd, ps.as_ptr() as *const core::ffi::c_void);
            return 0;
        }
        WM_CTLCOLORSTATIC => {
            // header STATIC: opaque white bg + themed text
            use std::sync::OnceLock;
            static BRUSH: OnceLock<isize> = OnceLock::new();
            let br = *BRUSH.get_or_init(|| unsafe { CreateSolidBrush(COLOR_PANEL) as isize });
            let hdc = wparam as HDC;
            SetBkMode(hdc, 1); // TRANSPARENT
            SetTextColor(hdc, COLOR_TEXT);
            return br as LRESULT;
        }
        WM_KEYDOWN => {
            if wparam == VK_ESCAPE {
                let parent = GetParent(hwnd);
                let app = get_window_ptr(parent) as *mut App;
                if let Some(a) = app.as_mut() {
                    close_popup(a);
                }
            }
            return 0;
        }
        WM_VSCROLL => {
            use std::sync::atomic::Ordering::Relaxed;
            let code = wparam & 0xFFFF;
            let cur = POPUP_SCROLL.load(Relaxed);
            let line = 32;
            let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
            GetClientRect(hwnd, &mut rc);
            let page = (rc.bottom - POPUP_HDR_H.load(Relaxed)).max(line);
            let next = match code as usize {
                SB_LINEUP => cur - line,
                SB_LINEDOWN => cur + line,
                SB_PAGEUP => cur - page,
                SB_PAGEDOWN => cur + page,
                SB_TOP => 0,
                SB_BOTTOM => i32::MAX,
                SB_THUMBTRACK | SB_THUMBPOSITION => (wparam >> 16) as u16 as i32,
                _ => cur,
            };
            popup_scroll_to(hwnd, next);
            return 0;
        }
        WM_MOUSEWHEEL => {
            let delta = (wparam >> 16) as u16 as i16 as i32;
            let cur = POPUP_SCROLL.load(std::sync::atomic::Ordering::Relaxed);
            popup_scroll_to(hwnd, cur - (delta / 120) * 32);
            return 0;
        }
        WM_COMMAND => {
            let parent = GetParent(hwnd);
            SendMessageW(parent, WM_COMMAND, wparam, lparam);
            return 0;
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

fn ensure_popup_class() {
    use std::sync::atomic::{AtomicBool, Ordering};
    static DONE: AtomicBool = AtomicBool::new(false);
    if DONE.swap(true, Ordering::SeqCst) {
        return;
    }
    unsafe {
        let class = to_wide("ExeObfMorePopup");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(std::mem::transmute(popup_wndproc as usize)),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: GetModuleHandleW(std::ptr::null()),
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        RegisterClassExW(&wc);
    }
}

/// create the dropdown popup and its checkboxes (called once, lazily)
fn create_popup(app: &mut App) {
    unsafe {
        ensure_popup_class();
        let dpi = app.dpi as i32;
        let s = |v: i32| MulDiv(v, dpi, 96);
        let w = s(640);
        let hdr = 36;                 // pinned header band (design px)
        let rows_h = 11 * 32;         // 11 rows of checkboxes
        let view_h = 36 + 7 * 32;     // 7 rows visible -> scrollbar for the rest
        let content = hdr + rows_h;
        let h = s(view_h);
        let popup = CreateWindowExW(
            0,
            to_wide("ExeObfMorePopup").as_ptr(),
            std::ptr::null(),
            WS_POPUP | WS_BORDER | WS_VSCROLL,
            0, 0, w, h,
            app.hwnd,
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null_mut(),
        );
        POPUP_SCROLL.store(0, std::sync::atomic::Ordering::Relaxed);
        POPUP_HDR_H.store(s(hdr), std::sync::atomic::Ordering::Relaxed);
        POPUP_CONTENT_H.store(s(content), std::sync::atomic::Ordering::Relaxed);
        POPUP_DPI.store(dpi, std::sync::atomic::Ordering::Relaxed);
        app.popup = popup;
        if popup.is_null() {
            return;
        }
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | 0x3; // BS_CHECKBOX|BS_AUTOCHECKBOX
        // scroll range: content below the header vs the visible band
        let si = SCROLLINFO {
            cbSize: std::mem::size_of::<SCROLLINFO>() as u32,
            fMask: SIF_RANGE | SIF_PAGE,
            nMin: 0,
            nMax: s(content) - 1,
            nPage: (s(view_h) - s(hdr)) as u32,
            nPos: 0,
            nTrackPos: 0,
        };
        SetScrollInfo(popup, 1, &si, 1);
        let labels: [(i32, &str); 22] = [
            (ID_CB_DNF, "--dotnet-flatten"),
            (ID_CB_DNLZ, "--dotnet-lazy-decrypt"),
            (ID_CB_MORD, "--member-order"),
            (ID_CB_PROXY, "--dotnet-ref-proxy"),
            (ID_CB_ADECOMP, "--anti-decompile"),
            (ID_CB_LOSTR, "--low-entropy-strings"),
            (ID_CB_ADUMP, "--anti-dump"),
            (ID_CB_AVM, "--anti-vm"),
            (ID_CB_DCHK, "--decoy-checks"),
            (ID_CB_NOLAZY, "--no-lazy-decrypt"),
            (ID_CB_NOAT, "--no-anti-tamper"),
            (ID_CB_DN_CALLI, "--dotnet-calli"),
            (ID_CB_DN_OBJRET, "--dotnet-object-return"),
            (ID_CB_DN_LOCALS, "--dotnet-locals-encode"),
            (ID_CB_DN_ABP, "--dotnet-anti-breakpoints"),
            (ID_CB_DN_ANTIDNSPY, "--dotnet-antidnspy"),
            (ID_CB_DN_ANTITOOL, "--dotnet-anti-tooling"),
            (ID_CB_DN_JUNKSCALE, "--dotnet-junk-scale 100"),
            (ID_CB_DN_POISON, "--dotnet-poison"),
            (ID_CB_OVERLAY_JUNK, "--overlay-junk-kb 64"),
            (ID_CB_NT_CALLI, "--native-calli"),
            (ID_CB_NT_JUNK, "--native-junk"),
        ];
        for (i, (id, label)) in labels.iter().enumerate() {
            let (x, y, w, hgt) = popup_item_rect(i, 0, dpi);
            let hbtn = CreateWindowExW(
                0,
                to_wide("BUTTON").as_ptr(),
                to_wide(label).as_ptr(),
                style,
                x, y, w, hgt,
                popup,
                *id as HMENU,
                GetModuleHandleW(std::ptr::null()),
                std::ptr::null_mut(),
            );
            SendMessageW(hbtn, WM_SETFONT, app.hfont as WPARAM, 1);
            CheckDlgButton(popup, *id, 0); // all default OFF
        }
        // header LAST so it sits on top of the z-order: opaque cover that
        // scrolled checkboxes disappear under (never over the title)
        let header = CreateWindowExW(
            0,
            to_wide("STATIC").as_ptr(),
            to_wide("Additional options  (apply on top of the grid selection)").as_ptr(),
            WS_CHILD | WS_VISIBLE, // SS_LEFT = 0x00
            0, 0, w, s(hdr),
            popup,
            std::ptr::null_mut(),
            GetModuleHandleW(std::ptr::null()),
            std::ptr::null_mut(),
        );
        SendMessageW(header, WM_SETFONT, app.hfont as WPARAM, 1);
    }
}

/// update the dropdown button label with the live selected count
fn refresh_more_label(app: &App) {
    unsafe {
        let n = popup_flags().iter().filter(|&&id| flag_enabled_checked(app, id)).count();
        let text = if n > 0 { format!("More options ({}) ▾", n) } else { "More options ▾".into() };
        let btn = GetDlgItem(app.hwnd, ID_BTN_MORE);
        if !btn.is_null() {
            SetWindowTextW(btn, to_wide(&text).as_ptr());
        }
    }
}

fn close_popup(app: &mut App) {
    unsafe {
        if !app.popup.is_null() {
            ShowWindow(app.popup, SW_HIDE);
        }
        ReleaseCapture();
        app.popup_open = false;
    }
}

/// place the open dropdown under the More button (flips above near the
/// bottom of the main window). Called on open and whenever the main window
/// moves, so the dropdown tracks its owner like a real combo popup.
fn position_popup(app: &App) {
    unsafe {
        let btn = GetDlgItem(app.hwnd, ID_BTN_MORE);
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetWindowRect(btn, &mut rc);
        let mut prc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetWindowRect(app.popup, &mut prc);
        let pw = prc.right - prc.left;
        let ph = prc.bottom - prc.top;
        let mut mrc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetWindowRect(app.hwnd, &mut mrc);
        let mut y = rc.bottom + 2;
        if y + ph > mrc.bottom && rc.top - ph - 2 >= mrc.top {
            y = rc.top - ph - 2;
        }
        SetWindowPos(app.popup, std::ptr::null_mut(), rc.left, y, pw, ph, SWP_SHOWWINDOW);
    }
}

fn toggle_popup(app: &mut App) {
    unsafe {
        if app.popup.is_null() {
            create_popup(app);
            // apply the current enable/disable state to the new checkboxes
            update_switch_state(app);
            sync_max_checks(app);
        }
        if app.popup_open {
            close_popup(app);
            return;
        }
        // reset the scroll position (a previous session may have left it
        // scrolled) - repositions every checkbox from the shared layout
        popup_scroll_to(app.popup, 0);
        position_popup(app);
        app.popup_open = true;
        // focus the popup itself so Esc / scroll keys reach its wndproc; the
        // checkboxes remain fully mouse-operable (focus is not needed)
        SetFocus(app.popup);
    }
}

/// compute panel rects from the actual client size (design margins 20, gap 20)
fn layout_panels(app: &mut App, cw: i32, ch: i32) {
    let m = app.s(20);
    let gap = app.s(20);
    let top = app.s(20);
    let bottom = app.s(190);
    let inner = cw - 2 * m - gap;
    app.rect_left = RECT { left: m, top, right: m + inner / 2, bottom };
    app.rect_right = RECT { left: m + inner / 2 + gap, top, right: cw - m, bottom };
    let _ = ch;
}

/// position all child controls from the actual client size
fn layout_children(app: &App, cw: i32, ch: i32) {
    unsafe {
        let bw = app.s(230);
        let bh = app.s(28);
        let xs = [app.s(36), app.s(286), app.s(536)];
        let ys = [app.s(208), app.s(242), app.s(276), app.s(310), app.s(344), app.s(378), app.s(412), app.s(446), app.s(480)];
        let pos = |id: i32, x: i32, y: i32, w: i32| {
            if let Some(h) = (GetDlgItem(app.hwnd, id)).as_mut() {
                MoveWindow(h, x, y, w, bh, 1);
            }
        };
        // ordering: --max-protection heads the grid, --weave sits beside it,
        // then the universal layers, then the core native layers. The niche /
        // less-common switches (experimental .NET transforms, the --no-*
        // opt-outs, and the whole BitMono set) live in the "More options"
        // dropdown (ID_BTN_MORE) - same checked/enabled logic, popup parent.
        pos(ID_CB_MAX,      xs[0], ys[0], bw);
        pos(ID_CB_WEAVE,    xs[1], ys[0], bw);
        pos(ID_CB_PROTECT,  xs[2], ys[0], bw);
        pos(ID_CB_TAMPER,   xs[0], ys[1], bw);
        pos(ID_CB_DEBUG,    xs[1], ys[1], bw);
        pos(ID_CB_FUNCS,    xs[2], ys[1], bw);
        pos(ID_CB_RES,      xs[0], ys[2], bw);
        pos(ID_CB_ECODE,    xs[1], ys[2], bw);
        pos(ID_CB_ADV,      xs[2], ys[2], bw);
        pos(ID_CB_STEALTH,  xs[0], ys[3], bw);
        pos(ID_CB_NOVM,     xs[1], ys[3], bw);
        pos(ID_CB_AVS,      xs[2], ys[3], bw);
        pos(ID_BTN_MORE,    xs[0], ys[4], bw);

        // extra-arguments edit: full width, under its label row
        if let Some(h) = (GetDlgItem(app.hwnd, ID_EDIT_EXTRA)).as_mut() {
            MoveWindow(h, app.s(20), app.s(414), cw - app.s(40), app.s(26), 1);
        }
        let btn_h = app.s(42);
        let start_w = app.s(150);
        let reset_w = app.s(100);
        let y = ch - app.s(20) - btn_h;
        pos(ID_BTN_START, cw - app.s(20) - start_w, y, start_w);
        if let Some(h) = (GetDlgItem(app.hwnd, ID_BTN_RESET)).as_mut() {
            MoveWindow(h, app.s(20), y + (btn_h - app.s(30)) / 2, reset_w, app.s(30), 1);
        }
    }
}

fn create_controls(hwnd: HWND, app: &App) {
    unsafe {
        // dropdown popup first: the moved (niche) flags are its children, and
        // the state-sync code below routes by flag id. Reborrow from the
        // window's own owner pointer (edition 2024 forbids &->&mut casts).
        let app_ptr = get_window_ptr(hwnd) as *mut App;
        create_popup(&mut *app_ptr);
        // 0x3 = BS_CHECKBOX|BS_AUTOCHECKBOX. On current Windows builds a bare
        // BS_AUTOCHECKBOX (0x2) accepts BM_SETCHECK but NEVER auto-toggles on
        // click - the checkboxes look alive but are stuck. Nibble 0x3 keeps
        // full auto-toggle behavior everywhere (on older Windows the
        // AUTOCHECKBOX bit dominates the same way).
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | 0x3;
        let mk = |label: &str, id: i32| {
            let h = CreateWindowExW(
                0,
                to_wide("BUTTON").as_ptr(),
                to_wide(label).as_ptr(),
                style,
                0, 0, 10, 10, // positioned by layout_children
                hwnd, id as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
            );
            SendMessageW(h, WM_SETFONT, app.hfont as WPARAM, 1);
            CheckDlgButton(hwnd, id, 1);
        };
        // --max-protection heads the grid: checked = every layer applies and
        // the individual boxes are greyed out (they follow this checkbox)
        mk("--max-protection", ID_CB_MAX);
        mk("--protect-strings", ID_CB_PROTECT);
        mk("--anti-tamper", ID_CB_TAMPER);
        mk("--anti-debug", ID_CB_DEBUG);
        mk("--encrypt-functions", ID_CB_FUNCS);
        mk("--encrypt-resources", ID_CB_RES);
        mk("--stealth", ID_CB_STEALTH);
        // --stealth defaults OFF: user reports it can worsen AV false positives,
        // so it is opt-in from the GUI even though the other five default on.
        CheckDlgButton(hwnd, ID_CB_STEALTH, 0);
        // Remaining implementable protection layers, defaulting ON (GUI runs
        // maximum protection: shown switches follow their checkbox, and any
        // protection switch without a checkbox is always passed - see
        // GUI_ALWAYS_ON in build_jobs). Each is a graceful no-op (with a
        // printed reason) on types where it has no implementation:
        //   --encrypt-code: native code-region encryption (.NET warns)
        //   --advanced-protection: native bundle (anti-debug + code layers)
        // --obfuscate-code is NOT a checkbox: the CLI already enables it by
        // default (disable via --no-obfuscate-code in Extra arguments).
        mk("--encrypt-code", ID_CB_ECODE);
        mk("--advanced-protection", ID_CB_ADV);
        // Niche / less-common flags (anti-decompile, dotnet-flatten,
        // lazy-decrypt, member-order, ref-proxy, low-entropy, anti-dump,
        // anti-vm, decoy-checks, the --no-* opt-outs) and the whole BitMono
        // set live in the "More options" dropdown - created above with all
        // defaults OFF. Same checked/enabled logic, popup parent.
        // --vm-entry and --embed-dependencies are CLI / Extra-arguments
        // options (niche deployment choices); --hide-arrays is disabled in the
        // engine (CLR rejects the rebuilt metadata) and has no checkbox.
        // --dotnet-vm (.NET): compile eligible methods (static int32-family
        // computation) into a per-build randomized custom bytecode interpreted
        // by an injected VM - the logic never exists as IL in the file.
        // INCLUDED in --max-protection (use --no-vm to drop it there); as a
        // standalone switch it defaults OFF. Composes with every other layer:
        // it runs last among the metadata stages and simply skips methods it
        // cannot virtualize. Auto-disabled for ASP.NET Core apps.
        mk("--dotnet-vm", ID_CB_DVM);
        CheckDlgButton(hwnd, ID_CB_DVM, 0);
        // --dotnet-consts-array (.NET): move large integer constants and
        // string literals into generated getter methods; strings are
        // XOR-encoded in place in the #US heap with per-string keys
        // (ConfuserEx constants-protection parity). INCLUDED in
        // --max-protection; as a standalone switch it defaults OFF.
        mk("--dotnet-consts-array", ID_CB_CONST);
        CheckDlgButton(hwnd, ID_CB_CONST, 0);
        // --no-vm stays on the grid (the most commonly needed opt-out);
        // --no-lazy-decrypt and --no-anti-tamper moved to the dropdown.
        mk("--no-vm", ID_CB_NOVM);
        CheckDlgButton(hwnd, ID_CB_NOVM, 0);
        // --weave (.NET): split integer statement-runs into interpreter-
        // executed fragments with a keyed channel; the logic never exists
        // as plain IL. Defaults ON: the engine gates inapplicable combos
        // itself (defers to VM/lazy layers under --max-protection exactly
        // as the CLI does; native x86 caps its plan set), and the box is
        // greyed for drops where no layer applies (native exe, scripts),
        // where the disabled state keeps it from being emitted.
        mk("--weave", ID_CB_WEAVE);
        CheckDlgButton(hwnd, ID_CB_WEAVE, 1);
        // --av-safe (experimental): replaces the whole layer set with low-
        // heuristic in-place / metadata obfuscation and drops every runtime
        // decryptor, API-hash, anti-analysis, and packing layer. Mutually
        // exclusive with --max-protection (checking one unchecks the other).
        mk("--av-safe", ID_CB_AVS);
        CheckDlgButton(hwnd, ID_CB_AVS, 0);

        let start = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("Start").as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            0, 0, 10, 10,
            hwnd, ID_BTN_START as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(start, WM_SETFONT, app.hfont as WPARAM, 1);

        // the "More options" dropdown button (standard themed push button)
        let more = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("More options ▾").as_ptr(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
            0, 0, 10, 10, // positioned by layout_children
            hwnd, ID_BTN_MORE as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(more, WM_SETFONT, app.hfont as WPARAM, 1);

        // max-protection defaults ON: grey out the individual layer boxes now
        // (update_switch_state also re-applies this after drops and on reset).
        // The list must mirror update_switch_state's max_layers EXACTLY.
        if IsDlgButtonChecked(hwnd, ID_CB_MAX) == 1 {
            for id in [ID_CB_PROTECT, ID_CB_TAMPER, ID_CB_DEBUG, ID_CB_FUNCS,
                       ID_CB_RES, ID_CB_ECODE, ID_CB_ADV, ID_CB_DNF, ID_CB_DNLZ,
                       ID_CB_DVM, ID_CB_CONST, ID_CB_MORD, ID_CB_PROXY] {
                // NOTE: combinable opt-in layers (stealth, weave, and every
                // dropdown opt-in) are intentionally NOT greyed here - they
                // stack on top of max (matches update_switch_state)
                enable_flag(&*app, id, false);
            }
            // startup indicator sync: with max on, every max layer box shows
            // CHECKED (dnf/dnlz/dvm/const default off only as STANDALONE
            // switches) - without this they sat unchecked until the first
            // drop, contradicting what --max-protection actually applies
            sync_max_checks(&*app);
        }
        let reset = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("Reset").as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            0, 0, 10, 10,
            hwnd, ID_BTN_RESET as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(reset, WM_SETFONT, app.hfont as WPARAM, 1);

        // free-form extra arguments: unlocks the value flags (licensing,
        // rules, report, ...) that have no checkbox. Quoted values keep
        // spaces ("--license-key \"C:\\my keys\\k.snk\"").
        let edit = CreateWindowExW(
            0,
            to_wide("EDIT").as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | 0x0080_0000 | 0x0080, // WS_BORDER | ES_AUTOHSCROLL
            0, 0, 10, 10, // positioned by layout_children
            hwnd, ID_EDIT_EXTRA as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(edit, WM_SETFONT, app.hfont as WPARAM, 1);
        // EM_SETCUEBANNER: grey placeholder text
        let cue = to_wide("Extra arguments (optional), e.g. --expire-date 2027-06-30 --serial-secret mysecret --no-ref-proxy --no-member-order --embed-dependencies --license-key key.snk --report out.json");
        SendMessageW(edit, 0x1501, 1, cue.as_ptr() as isize);
    }
}

/// Under --max-protection the layer boxes are disabled INDICATORS: checked
/// when the layer applies, unchecked when its --no- opt-out is checked
/// (max + --no-X -> X shows disabled + unchecked). No-op when max is off.
fn sync_max_checks(app: &App) {
    unsafe {
        if IsDlgButtonChecked(app.hwnd, ID_CB_MAX) != 1 { return; }
        let no = |id: i32| id != 0 && flag_checked(app, id);
        for (layer, opt_out) in [
            (ID_CB_PROTECT, 0), (ID_CB_TAMPER, ID_CB_NOAT), (ID_CB_DEBUG, 0),
            (ID_CB_FUNCS, 0), (ID_CB_RES, 0), (ID_CB_ECODE, 0), (ID_CB_ADV, 0),
            (ID_CB_DNF, 0), (ID_CB_DNLZ, ID_CB_NOLAZY),
            (ID_CB_DVM, ID_CB_NOVM), (ID_CB_CONST, 0),
            (ID_CB_MORD, 0), (ID_CB_PROXY, 0),
        ] {
            check_flag(app, layer, if no(opt_out) { 0 } else { 1 });
        }
        // anti-decompile is gated off under max regardless of its opt-out
        check_flag(app, ID_CB_ADECOMP, 0);
    }
}

/// Text of the extra-arguments box, split shell-style: whitespace separates
/// tokens, double quotes group (and are stripped), backslash escapes nothing
/// (Windows paths keep their backslashes).
fn extra_args(hwnd: HWND) -> Vec<String> {
    unsafe {
        let h = GetDlgItem(hwnd, ID_EDIT_EXTRA);
        if h.is_null() { return Vec::new() }
        let len = GetWindowTextLengthW(h);
        if len <= 0 { return Vec::new() }
        let mut buf = vec![0u16; (len + 1) as usize];
        let n = GetWindowTextW(h, buf.as_mut_ptr(), len + 1);
        let text = String::from_utf16_lossy(&buf[..n as usize]);
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        for ch in text.chars() {
            match ch {
                '"' => in_q = !in_q,
                c if c.is_whitespace() && !in_q => {
                    if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() { out.push(cur) }
        out
    }
}

fn selected_switches(app: &App) -> Vec<&'static str> {
    let mut v = Vec::new();
    unsafe {
        // disabled boxes are inapplicable to the dropped set - never emit
        // them; flags live on the grid OR in the dropdown popup
        let on = |id: i32| flag_enabled_checked(app, id);
        // --av-safe is a complete replacement profile (all other boxes are
        // disabled while it is checked)
        if on(ID_CB_AVS) {
            v.push("--av-safe");
            return v;
        }
        // --max-protection applies EVERY protection layer; the individual
        // layer boxes are greyed out while it is checked, but the --no-*
        // opt-out boxes stay enabled and are emitted AFTER it so they drop a
        // single layer from the max profile.
        let max = on(ID_CB_MAX);
        if max {
            v.push("--max-protection");
        }
        if on(ID_CB_NOVM) { v.push("--no-vm"); }
        if on(ID_CB_NOLAZY) { v.push("--no-lazy-decrypt"); }
        if on(ID_CB_NOAT) { v.push("--no-anti-tamper"); }
        // combinable opt-in layers: emitted whether or not max is on (they
        // stack on top of --max-protection)
        if on(ID_CB_STEALTH) { v.push("--stealth"); }
        if on(ID_CB_ADECOMP) { v.push("--anti-decompile"); }
        if on(ID_CB_LOSTR) { v.push("--low-entropy-strings"); }
        if on(ID_CB_ADUMP) { v.push("--anti-dump"); }
        if on(ID_CB_AVM) { v.push("--anti-vm"); }
        if on(ID_CB_DCHK) { v.push("--decoy-checks"); }
        if on(ID_CB_WEAVE) { v.push("--weave"); }
        if on(ID_CB_DVM) { v.push("--dotnet-vm"); }
        if on(ID_CB_CONST) { v.push("--dotnet-consts-array"); }
        // BitMono-parity opt-ins (dropdown); they stack on max like the other
        // combinable layers, so they are emitted before the max early-return
        if on(ID_CB_DN_CALLI) { v.push("--dotnet-calli"); }
        if on(ID_CB_DN_OBJRET) { v.push("--dotnet-object-return"); }
        if on(ID_CB_DN_LOCALS) { v.push("--dotnet-locals-encode"); }
        if on(ID_CB_DN_ABP) { v.push("--dotnet-anti-breakpoints"); }
        if on(ID_CB_DN_ANTIDNSPY) { v.push("--dotnet-antidnspy"); }
        if on(ID_CB_DN_ANTITOOL) { v.push("--dotnet-anti-tooling"); }
        if on(ID_CB_DN_JUNKSCALE) { v.push("--dotnet-junk-scale"); v.push("100"); }
        if on(ID_CB_DN_POISON) { v.push("--dotnet-poison"); }
        if on(ID_CB_OVERLAY_JUNK) { v.push("--overlay-junk-kb"); v.push("64"); }
        if on(ID_CB_NT_CALLI) { v.push("--native-calli"); }
        if on(ID_CB_NT_JUNK) { v.push("--native-junk"); }
        // the max-enabled layers below are implied by --max-protection, so
        // they are only emitted when max is OFF
        if max { return v; }
        if on(ID_CB_MORD) { v.push("--member-order"); }
        if on(ID_CB_PROXY) { v.push("--dotnet-ref-proxy"); }
        if on(ID_CB_PROTECT) { v.push("--protect-strings"); }
        if on(ID_CB_TAMPER) { v.push("--anti-tamper"); }
        if on(ID_CB_DEBUG) { v.push("--anti-debug"); }
        if on(ID_CB_FUNCS) { v.push("--encrypt-functions"); }
        if on(ID_CB_RES) { v.push("--encrypt-resources"); }
        if on(ID_CB_ECODE) { v.push("--encrypt-code"); }
        if on(ID_CB_ADV) { v.push("--advanced-protection"); }
        if on(ID_CB_DNF) { v.push("--dotnet-flatten"); }
        if on(ID_CB_DNLZ) { v.push("--dotnet-lazy-decrypt"); }
    }
    v
}

/// Would `--encrypt-code` / `--advanced-protection` / `--obfuscate-code` do
/// anything for this file? Native (unmanaged) PEs take all three; JS/TS and
/// wasm take `--obfuscate-code`; everything else (python, batch, powershell,
/// .NET - the engine warns and applies nothing) takes none.
fn file_takes_code_layers(f: &std::path::Path) -> bool {
    match crate::pipeline::classify(f) {
        Some(crate::pipeline::FileKind::JavaScript)
        | Some(crate::pipeline::FileKind::Wasm) => true,
        Some(_) => false,
        None => {
            // exe/dll (or an unknown extension the tool will reject): count it
            // when it is a parseable, NON-.NET PE; .NET gets a warning and no
            // layer for these switches, so the box must stay off for it.
            let Ok(data) = std::fs::read(f) else { return false };
            match crate::advanced_obfuscator::PEFile::parse(data) {
                Ok(pe) => !crate::dotnet::is_dotnet(&pe),
                Err(_) => true, // unparseable: the job will fail anyway; keep the box honest
            }
        }
    }
}

/// Enable/disable the switch checkboxes for the current drop set: a switch is
/// disabled when NOTHING in the set could apply it (per-mode: in compression
/// only --stealth applies; in obfuscation the three code boxes need a file
/// that takes code layers). Folders keep every box enabled (content unknown).
/// Reset re-enables all (update_switch_state with an empty set).
fn update_switch_state(app: &App) {
    // layers --max-protection ENABLES: checked + greyed while max is on
    let max_layers = [
        ID_CB_PROTECT, ID_CB_TAMPER, ID_CB_DEBUG, ID_CB_FUNCS, ID_CB_RES,
        ID_CB_ECODE, ID_CB_ADV, ID_CB_DNF, ID_CB_DNLZ, ID_CB_DVM, ID_CB_CONST,
        ID_CB_MORD, ID_CB_PROXY,
    ];
    // combinable opt-in layers: stay ENABLED under max so they can be stacked
    let opt_in = [
        ID_CB_STEALTH, ID_CB_LOSTR, ID_CB_ADUMP, ID_CB_AVM, ID_CB_DCHK,
        ID_CB_WEAVE,
        // dropdown (popup) opt-ins: same stacking rule as the grid
        ID_CB_DN_CALLI, ID_CB_DN_OBJRET, ID_CB_DN_LOCALS, ID_CB_DN_ABP,
        ID_CB_DN_ANTIDNSPY, ID_CB_DN_ANTITOOL, ID_CB_DN_JUNKSCALE, ID_CB_DN_POISON,
        ID_CB_OVERLAY_JUNK, ID_CB_NT_CALLI, ID_CB_NT_JUNK,
    ];
    // anti-decompile conflicts with max (gated off) -> greyed under max too
    let all = [max_layers.as_slice(), opt_in.as_slice(), &[ID_CB_ADECOMP, ID_CB_MAX, ID_CB_AVS]].concat();
    let applicable: Vec<(i32, bool)> = if app.folder_input.is_some() || app.files.is_empty() {
        all.iter().map(|&id| (id, if id == ID_CB_AVS { app.mode != Mode::Compress } else { true })).collect()
    } else {
        // --anti-decompile only applies to managed (.NET) assemblies
        let any_dotnet = app.files.iter().any(|f| {
            if crate::pipeline::classify(f).is_some() { return false; }
            let Ok(data) = std::fs::read(f) else { return false };
            matches!(crate::advanced_obfuscator::PEFile::parse(data), Ok(pe) if crate::dotnet::is_dotnet(&pe))
        });
        let any_native_dll = app.files.iter().any(|f| {
            match crate::pipeline::classify(f) {
                Some(_) => false,
                None => {
                    let Ok(data) = std::fs::read(f) else { return false };
                    match crate::advanced_obfuscator::PEFile::parse(data) {
                        Ok(pe) => {
                            let coff = pe.pe_header_offset + 4;
                            !crate::dotnet::is_dotnet(&pe)
                                && pe.data.len() >= coff + 20
                                && u16::from_le_bytes(pe.data[coff + 18..coff + 20].try_into().unwrap()) & 0x2000 != 0
                        }
                        Err(_) => false,
                    }
                }
            }
        });
        let any_wasm = app.files.iter().any(|f| matches!(crate::pipeline::classify(f), Some(crate::pipeline::FileKind::Wasm)));
        let any_native = app.files.iter().any(|f| {
            match crate::pipeline::classify(f) {
                Some(_) => false,
                None => file_takes_code_layers(f), // native PE (non-.NET)
            }
        });
        // low-entropy strings: .NET, python and JS/TS string layers
        let any_low_ent = app.files.iter().any(|f| {
            matches!(crate::pipeline::classify(f),
                Some(crate::pipeline::FileKind::Python) | Some(crate::pipeline::FileKind::JavaScript))
        }) || any_dotnet;
        all.iter().map(|&id| {
            let ok = match id {
                // every type implements these five layers
                ID_CB_PROTECT | ID_CB_TAMPER | ID_CB_DEBUG | ID_CB_FUNCS | ID_CB_RES => true,
                // compression payloads accept stealth; obfuscation stealth is
                // a native-string-layer transform
                ID_CB_STEALTH => app.mode == Mode::Compress || any_native,
                // JS/TS + wasm take code obfuscation (always on for native)
                // encrypt-code / advanced-protection: native layers that alias
                // to their managed equivalents (--encrypt-functions / anti-debug
                // + --encrypt-functions) on .NET inputs
                ID_CB_ECODE | ID_CB_ADV => any_native || any_dotnet,
                // .NET assemblies only; the CLI no-ops it elsewhere
                // .NET only layers
                ID_CB_ADECOMP | ID_CB_DNF | ID_CB_DNLZ | ID_CB_MORD | ID_CB_PROXY
                | ID_CB_DVM | ID_CB_CONST => any_dotnet,
                // low-entropy strings: .NET + python + JS/TS
                ID_CB_LOSTR => any_low_ent,
                // header wipe: native PE and .NET alike (not scripts/wasm,
                // not compression payloads)
                ID_CB_ADUMP => app.mode != Mode::Compress && (any_native || any_dotnet),
                // anti-vm: native stub (x64+x86) or .NET vm_check lock;
                // meaningless for scripts/wasm and compression payloads
                ID_CB_AVM => app.mode != Mode::Compress && (any_native || any_dotnet),
                // decoy checks: .NET metadata decoys or a native decoy section
                ID_CB_DCHK => app.mode != Mode::Compress && (any_native || any_dotnet),
                // BitMono IL/metadata passes: managed assemblies only
                ID_CB_DN_CALLI | ID_CB_DN_OBJRET | ID_CB_DN_LOCALS | ID_CB_DN_ABP
                | ID_CB_DN_ANTIDNSPY | ID_CB_DN_ANTITOOL | ID_CB_DN_JUNKSCALE
                | ID_CB_DN_POISON => any_dotnet,
                // PE-overlay junk: any PE image
                ID_CB_OVERLAY_JUNK => any_native || any_dotnet,
                // native CallToCalli analogs: unmanaged PEs only
                ID_CB_NT_CALLI | ID_CB_NT_JUNK => any_native,
                // IL weaving for .NET; the native engine (DLLs, exported
                // call paths - the verified surface) for native libraries;
                // native exes take no layer (opt-in via EXEOBF_NWEAVE)
                ID_CB_WEAVE => any_dotnet || any_native_dll || any_wasm,
                // low-heuristic obfuscation profile (compression is packing)
                ID_CB_AVS => app.mode == Mode::Obfuscate,
                _ => true,
            };
            (id, ok)
        }).collect()
    };
    unsafe {
        for (id, ok) in applicable {
            // grid boxes and dropdown boxes share the rule
            enable_flag(app, id, ok);
        }
        // av-safe owns the entire flag set: grey every individual layer box,
        // max-protection, and the --no-* opt-outs while it is active.
        let av_on = IsDlgButtonChecked(app.hwnd, ID_CB_AVS) == 1;
        if av_on {
            for &id in max_layers.iter()
                .chain(opt_in.iter())
                .chain([ID_CB_ADECOMP, ID_CB_MAX, ID_CB_NOVM, ID_CB_NOLAZY, ID_CB_NOAT].iter())
            {
                enable_flag(app, id, false);
            }
        }
        // max-protection checked -> grey ONLY the layers it enables (plus the
        // conflicting anti-decompile). Combinable opt-in layers stay enabled so
        // the user can stack them on top of max.
        let max_on = !av_on && IsDlgButtonChecked(app.hwnd, ID_CB_MAX) == 1;
        if max_on {
            for &id in max_layers.iter().chain([ID_CB_ADECOMP].iter()) {
                enable_flag(app, id, false);
            }
        }
    }
    // disabled layer boxes double as max-profile indicators (a checked --no-
    // opt-out shows its layer unchecked); keep them in step after drops/reset
    sync_max_checks(app);
}

fn draw_panel(hdc: HDC, rc: &RECT, enabled: bool, active: bool, hover: bool, accent: u32,
              fill: u32, big: &str, small: &str, hfont: HFONT, hfont_big: HFONT) {
    unsafe {
        let (bg, border, tcolor) = if !enabled {
            (COLOR_DISABLED_BG, COLOR_DISABLED_BG, COLOR_DISABLED_TEXT)
        } else if active || hover {
            (fill, accent, COLOR_TEXT)
        } else {
            (fill, COLOR_BORDER, COLOR_TEXT)
        };
        // distinct per-side background fill first (the Rectangle outline below
        // uses NULL_BRUSH, so without this the panel is transparent)
        let fill_brush = CreateSolidBrush(bg);
        FillRect(hdc, rc, fill_brush);
        DeleteObject(fill_brush as HGDIOBJ);
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, bg);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
        // border frame
        let t = 2;
        SetDCBrushColor(hdc, border);
        let frame = RECT { left: rc.left, top: rc.top, right: rc.right, bottom: rc.bottom };
        let mut strip = frame;
        strip.bottom = frame.top + t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.top = frame.bottom - t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.right = frame.left + t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.left = frame.right - t;
        FillRect(hdc, &strip, dcbrush);

        SetBkMode(hdc, TRANSPARENT);
        let mut rc_big = RECT { left: rc.left, top: rc.top + (rc.height() * 35 / 100), right: rc.right, bottom: rc.top + (rc.height() * 62 / 100) };
        SelectObject(hdc, hfont_big as HGDIOBJ);
        SetTextColor(hdc, tcolor);
        let big_w = to_wide(big);
        DrawTextW(hdc, big_w.as_ptr(), -1, &mut rc_big, DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
        SelectObject(hdc, hfont as HGDIOBJ);
        SetTextColor(hdc, if enabled { COLOR_SUB } else { COLOR_DISABLED_TEXT });
        let mut rc_small = RECT { left: rc.left + 16, top: rc.top + (rc.height() * 64 / 100), right: rc.right - 16, bottom: rc.bottom - 12 };
        let small_w = to_wide(small);
        DrawTextW(hdc, small_w.as_ptr(), -1, &mut rc_small, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
    }
}

fn panel_labels(app: &App) -> (String, String, String, String) {
    // (left big, left small, right big, right small) - the inactive side keeps
    // its default prompt; paint() renders it in the disabled colors.
    match app.mode {
        Mode::None => (
            "Obfuscate".into(),
            "Drag and Drop files to Obfuscate".into(),
            "Compress".into(),
            "Drag and Drop files to Compress".into(),
        ),
        Mode::Obfuscate => {
            let big = if app.folder_input.is_some() {
                "Obfuscate folder".to_string()
            } else {
                let n = app.files.len();
                format!("Obfuscate {} file{}", n, if n == 1 { "" } else { "s" })
            };
            (
                big,
                "Press Start to choose the output".into(),
                "Compress".into(),
                "Drag and Drop files to Compress".into(),
            )
        }
        Mode::Compress => {
            let n = app.files.len();
            let big = format!("Compress {} file{}", n, if n == 1 { "" } else { "s" });
            (
                "Obfuscate".into(),
                "Drag and Drop files to Obfuscate".into(),
                big,
                "Press Start to choose the output".into(),
            )
        }
    }
}

fn paint(hwnd: HWND, app: &App) {
    unsafe {
        let mut ps = [0u8; 96];
        let hdc = BeginPaint(hwnd, ps.as_mut_ptr() as *mut core::ffi::c_void);
        let mut rc2 = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc2);
        let bg = CreateSolidBrush(COLOR_BG);
        FillRect(hdc, &rc2, bg);
        DeleteObject(bg as HGDIOBJ);

        let (l_enabled, r_enabled) = match app.mode {
            Mode::None => (true, true),
            Mode::Obfuscate => (true, false),
            Mode::Compress => (false, true),
        };
        let (lb, ls, rb, rs) = panel_labels(app);
        draw_panel(hdc, &app.rect_left, l_enabled, app.mode == Mode::Obfuscate, app.hover == 1 && l_enabled,
            COLOR_ACCENT_OBF, COLOR_PANEL_LEFT, &lb, &ls, app.hfont, app.hfont_big);
        draw_panel(hdc, &app.rect_right, r_enabled, app.mode == Mode::Compress, app.hover == 2 && r_enabled,
            COLOR_ACCENT_CMP, COLOR_PANEL_RIGHT, &rb, &rs, app.hfont, app.hfont_big);

        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, COLOR_SUB);
        let hint = match app.mode {
            Mode::None => "Drop files or a folder on either panel above",
            Mode::Obfuscate => "Press Start, then choose where to save the obfuscated output",
            Mode::Compress => "Press Start, then choose where to save the compressed payload",
        };
        // label directly ABOVE the extra-arguments box (box sits at y=414..440)
        let mut rc_lbl = RECT {
            left: app.s(22),
            top: app.s(386),
            right: rc2.right - app.s(20),
            bottom: app.s(408),
        };
        let lw = to_wide("Extra arguments (optional) - licensing and other value flags, passed to every job:");
        DrawTextW(hdc, lw.as_ptr(), -1, &mut rc_lbl, 0 | DT_SINGLELINE | DT_NOPREFIX); // DT_LEFT = 0
        // status hint below the box (y=448..472)
        let mut rc_hint = RECT {
            left: app.s(20),
            top: app.s(448),
            right: rc2.right - app.s(20),
            bottom: app.s(472),
        };
        let hw = to_wide(hint);
        DrawTextW(hdc, hw.as_ptr(), -1, &mut rc_hint, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);

        EndPaint(hwnd, ps.as_ptr() as *const core::ffi::c_void);
    }
}

fn draw_start_button(app: &App, dis: *mut DRAWITEMSTRUCT) {
    unsafe {
        let d = &*dis;
        let (fill, text) = if d.itemState & ODS_DISABLED != 0 {
            (COLOR_BORDER, COLOR_DISABLED_TEXT)
        } else if d.itemState & ODS_SELECTED != 0 {
            (COLOR_START_PRESS, 0x00FFFFFF)
        } else {
            (COLOR_START, 0x00FFFFFF)
        };
        let hdc = d.hDC;
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, fill);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        Rectangle(hdc, d.rcItem.left, d.rcItem.top, d.rcItem.right, d.rcItem.bottom);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, text);
        SetBkMode(hdc, TRANSPARENT);
        let mut rc = d.rcItem;
        let t = to_wide("Start");
        DrawTextW(hdc, t.as_ptr(), -1, &mut rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

fn reset(app: &mut App) {
    close_popup(app);
    app.mode = Mode::None;
    app.files.clear();
    app.folder_input = None;
    update_switch_state(app);
    refresh_more_label(app);
    unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
}

fn add_files(app: &mut App, paths: Vec<PathBuf>) {
    if paths.len() == 1 && paths[0].is_dir() {
        if app.mode == Mode::Compress {
            msg_box(app.hwnd, "Compression takes files only - drop the folder's files instead.", MB_ICONERROR);
            return;
        }
        app.mode = Mode::Obfuscate;
        app.folder_input = Some(paths[0].clone());
        app.files.clear();
        update_switch_state(app);
        unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
        return;
    }
    let files: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_file()).collect();
    if files.is_empty() {
        return;
    }
    app.folder_input = None;
    for f in files {
        if !app.files.contains(&f) {
            app.files.push(f);
        }
    }
    update_switch_state(app);
    unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
}

fn msg_box(hwnd: HWND, text: &str, style: u32) {
    unsafe {
        MessageBoxW(hwnd, to_wide(text).as_ptr(), to_wide("exe_obfuscator").as_ptr(), style | MB_OK);
    }
}

fn draw_reset_button(app: &App, dis: *mut DRAWITEMSTRUCT) {
    unsafe {
        let d = &*dis;
        let hdc = d.hDC;
        let (fill, border, text) = if d.itemState & ODS_DISABLED != 0 {
            (COLOR_DISABLED_BG, COLOR_DISABLED_BG, COLOR_DISABLED_TEXT)
        } else if d.itemState & ODS_SELECTED != 0 {
            (0x00E5E0DA, COLOR_BORDER, COLOR_TEXT)
        } else {
            (0x00F2EFEB, COLOR_BORDER, COLOR_SUB)
        };
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, fill);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        SelectObject(hdc, GetStockObject(NULL_BRUSH) as HGDIOBJ);
        Rectangle(hdc, d.rcItem.left, d.rcItem.top, d.rcItem.right, d.rcItem.bottom);
        SetDCBrushColor(hdc, border);
        let t = 1;
        let mut strip = d.rcItem;
        strip.bottom = strip.top + t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.top = strip.bottom - t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.right = strip.left + t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.left = strip.right - t;
        FillRect(hdc, &strip, dcbrush);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, text);
        SetBkMode(hdc, TRANSPARENT);
        let mut rc = d.rcItem;
        let t2 = to_wide("Reset");
        DrawTextW(hdc, t2.as_ptr(), -1, &mut rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

fn on_start(app: &mut App) {
    if app.running {
        return;
    }
    close_popup(app);
    if app.mode == Mode::None || (app.files.is_empty() && app.folder_input.is_none()) {
        msg_box(app.hwnd, "Drop files onto one of the panels first.", MB_ICONINFORMATION);
        return;
    }
    let switches = selected_switches(app);
    let mut main_entry_sel: Option<String> = None;

    let output: OutputChoice = match app.mode {
        Mode::Obfuscate => {
            if app.files.len() == 1 && app.folder_input.is_none() {
                let f = &app.files[0];
                let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                let ext = f.extension().and_then(|s| s.to_str()).unwrap_or("exe");
                match super::dlg::ask_save_file(app.hwnd, &format!("{}_obf.{}", stem, ext),
                        "Executables (*.exe;*.dll;*.wasm)\0*.exe;*.dll;*.wasm\0All files (*.*)\0*.*\0\0") {
                    Some(p) => OutputChoice::File(PathBuf::from(p)),
                    None => return,
                }
            } else {
                match super::dlg::ask_folder(app.hwnd, "Select the output folder for the obfuscated files") {
                    Some(p) => OutputChoice::Folder(PathBuf::from(p)),
                    None => return,
                }
            }
        }
        Mode::Compress => {
            if app.files.len() == 1 {
                let f = &app.files[0];
                let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                let is_wasm = f.extension().map(|e| e.eq_ignore_ascii_case("wasm")).unwrap_or(false);
                if is_wasm {
                    // WASM compression emits TWO files (the packed .wasm and
                    // its glue .js), so ask for a folder to hold both.
                    match super::dlg::ask_folder(app.hwnd, "Select the output folder for the packed .wasm and glue .js") {
                        Some(p) => OutputChoice::Folder(PathBuf::from(p)),
                        None => return,
                    }
                } else {
                    match super::dlg::ask_save_file(app.hwnd, &format!("{}.exe", stem), "Executables (*.exe)\0*.exe\0\0") {
                        Some(p) => OutputChoice::File(PathBuf::from(p)),
                        None => return,
                    }
                }
            } else {
                // multi-file: bundle into ONE exe - pick the main entry among
                // the runnable files (PE exes and script entries; the bundle
                // loader runs scripts through their interpreter)
                let exes: Vec<String> = app.files.iter()
                    .filter(|f| f.extension().and_then(|e| e.to_str()).map(|e| {
                        let e = e.to_ascii_lowercase();
                        matches!(e.as_str(), "exe" | "bat" | "cmd" | "py" | "ps1" | "js")
                    }).unwrap_or(false))
                    .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
                    .collect();
                if exes.is_empty() {
                    msg_box(app.hwnd, "Bundling needs at least one runnable file among the dropped files (.exe, .bat, .cmd, .py, .ps1 or .js - it becomes the main entry).", MB_ICONERROR);
                    return;
                }
                let main_name = if exes.len() == 1 {
                    exes[0].clone()
                } else {
                    match super::dlg::ask_main_entry(app.hwnd, &exes) {
                        Some(i) => exes[i].clone(),
                        None => return,
                    }
                };
                let main_file = app.files.iter()
                    .find(|f| f.file_name().and_then(|n| n.to_str()).map(|s| s.eq_ignore_ascii_case(&main_name)).unwrap_or(false))
                    .cloned();
                let stem = main_file.as_ref().and_then(|f| f.file_stem()).and_then(|s| s.to_str()).unwrap_or("bundle");
                match super::dlg::ask_save_file(app.hwnd, &format!("{}_bundle.exe", stem), "Executables (*.exe)\0*.exe\0\0") {
                    Some(p) => {
                        main_entry_sel = Some(main_name);
                        OutputChoice::File(PathBuf::from(p))
                    }
                    None => return,
                }
            }
        }
        Mode::None => return,
    };

    app.running = true;
    let mode = app.mode;
    let files = app.files.clone();
    let folder = app.folder_input.clone();
    let main_hwnd = app.hwnd as usize;
    // extra-arguments box: value flags (licensing, rules, report, ...) ride
    // along with every job after the checkbox switches. Read on the UI thread
    // (the App pointer is not Send).
    let extra = extra_args(app.hwnd);
    std::thread::spawn(move || {
        let switch_strings: Vec<String> = switches.iter().map(|s| s.to_string()).chain(extra.iter().cloned()).collect();
        let switches: Vec<&str> = switch_strings.iter().map(|s| s.as_str()).collect();
        let jobs = build_jobs_ex(mode, &files, folder.as_deref(), &output, &switches, main_entry_sel.as_deref(), &extra);
        let code = super::dlg::run_progress(main_hwnd as HWND, &jobs);
        app_running_done(main_hwnd as HWND, code);
    });
}

fn app_running_done(hwnd: HWND, _code: i32) {
    unsafe {
        if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
            app.running = false;
        }
        EnableWindow(hwnd, 1);
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

pub enum OutputChoice {
    File(PathBuf),
    Folder(PathBuf),
}

pub struct Job {
    pub label: String,
    pub args: Vec<std::ffi::OsString>,
}

/// Protection switches the GUI passes on EVERY obfuscation job, even though
/// they have no checkbox. The GUI contract is "maximum available protection":
/// a switch WITH a checkbox follows its checked state; a protection switch
/// WITHOUT one is always on. Deliberately excluded: --max-protection (its
/// normalization would override unchecked boxes), --stealth (explicit user
/// opt-in - it can worsen AV false positives), --encrypt-strings (alias of
/// the shown --protect-strings layer), and value switches (their defaults
/// are the recommended values). Every switch in this list must be a graceful
/// no-op on types where it has no implementation.
const GUI_ALWAYS_ON: &[&str] = &[
    // (empty today: every implementable protection layer has a checkbox)
];

fn build_jobs(mode: Mode, files: &[PathBuf], folder: Option<&std::path::Path>, out: &OutputChoice, switches: &[&str], main_entry: Option<&str>) -> Vec<Job> {
    build_jobs_ex(mode, files, folder, out, switches, main_entry, &[])
}

fn build_jobs_ex(mode: Mode, files: &[PathBuf], folder: Option<&std::path::Path>, out: &OutputChoice, switches: &[&str], main_entry: Option<&str>, extra: &[String]) -> Vec<Job> {
    let exe = std::env::current_exe().unwrap_or_default();
    let mut jobs = Vec::new();
    let push_job = |jobs: &mut Vec<Job>, label: String, mut args: Vec<std::ffi::OsString>| {
        args.insert(0, std::ffi::OsString::from("--gui-child"));
        args.insert(0, exe.as_os_str().to_os_string());
        jobs.push(Job { label, args });
    };
    match mode {
        Mode::Obfuscate => {
            if let Some(dir) = folder {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into(), dir.as_os_str().to_os_string()];
                if let OutputChoice::Folder(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate folder {}", dir.display()), args);
            } else if files.len() == 1 {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into(), files[0].as_os_str().to_os_string()];
                if let OutputChoice::File(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate {}", files[0].display()), args);
            } else {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into()];
                for f in files {
                    args.push(f.as_os_str().to_os_string());
                }
                if let OutputChoice::Folder(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate {} files", files.len()), args);
            }
        }
        Mode::Compress => {
            // The --stealth checkbox applies to compression too (XOR-encrypted payload,
            // polymorphic loader, marker-less footer); the other five switches are
            // obfuscation-only and stay ignored here.
            let stealth = switches.contains(&"--stealth");
            if let Some(main) = main_entry {
                // multi-file bundle: ONE exe that extracts everything to a temp dir
                // and runs the chosen main entry with that dir as the working directory.
                let mut args: Vec<std::ffi::OsString> = vec![
                    "-c".into(), "--bundle".into(), "-i".into(),
                ];
                for f in files {
                    args.push(f.as_os_str().to_os_string());
                }
                args.push("--main-entry".into());
                args.push(std::ffi::OsString::from(main));
                if stealth {
                    args.push("--stealth".into());
                }
                // value flags from the extra-arguments box (--level/--algo/
                // --expire-date/--serial-secret/... apply to compression too)
                for e in extra {
                    args.push(std::ffi::OsString::from(e));
                }
                if let OutputChoice::File(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                push_job(&mut jobs, format!("Bundle {} files (main {})", files.len(), main), args);
            } else {
                for f in files {
                    // --single: ONE self-contained runnable <output>.exe (loader with the
                    // payload appended) instead of a payload + .loader.exe pair.
                    let mut args: Vec<std::ffi::OsString> = vec![
                        "-c".into(), "--single".into(), "-i".into(), f.as_os_str().to_os_string(),
                    ];
                    if stealth {
                        args.push("--stealth".into());
                    }
                    for e in extra {
                        args.push(std::ffi::OsString::from(e));
                    }
                    match out {
                        OutputChoice::File(o) => {
                            args.push("-o".into());
                            args.push(o.as_os_str().to_os_string());
                        }
                        OutputChoice::Folder(o) => {
                            let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                            args.push("-o".into());
                            let ext = f.extension().and_then(|s| s.to_str()).unwrap_or("exe");
                            args.push(o.join(format!("{}.{}", stem, ext)).as_os_str().to_os_string());
                        }
                    }
                    push_job(&mut jobs, format!("Compress {}", f.display()), args);
                }
            }
        }
        Mode::None => {}
    }
    jobs
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CREATE => {
                return on_create(hwnd);
            }
            WM_APP_DELAYED => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    create_controls(hwnd, app);
                    // The controls were built at the placeholder rect (WM_SIZE
                    // fired before they existed) - lay them out for real now.
                    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    GetClientRect(hwnd, &mut rc);
                    layout_children(app, rc.right, rc.bottom);
                }
                return 0;
            }
            WM_SIZE => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    close_popup(app);
                    let cw = (lparam as u16) as i16 as i32;
                    let ch = (lparam >> 16) as u16 as i16 as i32;
                    layout_panels(app, cw, ch);
                    layout_children(app, cw, ch);
                }
                return 0;
            }
            WM_ACTIVATE => {
                // click / tab to another window closes the dropdown, unless
                // the activation is going to the popup itself
                if (wparam & 0xFFFF) == WA_INACTIVE as WPARAM {
                    if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                        if app.popup_open && lparam as HWND != app.popup {
                            close_popup(app);
                        }
                    }
                }
                return 0;
            }
            WM_MOVE => {
                // the dropdown is a popup (not a child), so it does not follow
                // the main window by itself - dock it back under the button
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    if app.popup_open && !app.popup.is_null() {
                        position_popup(app);
                    }
                }
                return 0;
            }
            WM_KEYDOWN => {
                if wparam == VK_ESCAPE as WPARAM {
                    if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                        if app.popup_open {
                            close_popup(app);
                        }
                    }
                }
                return 0;
            }
            WM_LBUTTONDOWN => {
                // a click that reaches the main window is outside the popup
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    if app.popup_open {
                        close_popup(app);
                    }
                }
                return 0;
            }
            WM_DESTROY => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let app = Box::from_raw(app);
                    super::drop::unregister(hwnd, app.drop_target as *mut super::drop::DropTarget);
                    DeleteObject(app.hfont as HGDIOBJ);
                    DeleteObject(app.hfont_big as HGDIOBJ);
                }
                PostQuitMessage(0);
                return 0;
            }
            WM_PAINT => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_ref() {
                    paint(hwnd, app);
                }
                return 0;
            }
            WM_CTLCOLORBTN => {
                // checkboxes + buttons: transparent text over the window
                // background (themed, not the default Windows button gray)
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let hdc = wparam as HDC;
                    SetBkMode(hdc, 1); // TRANSPARENT
                    SetTextColor(hdc, COLOR_TEXT);
                    return ((*app).hbrush_bg) as LRESULT;
                }
                return 0;
            }
            WM_DRAWITEM => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let dis = lparam as *mut DRAWITEMSTRUCT;
                    if (*dis).CtlID as i32 == ID_BTN_START {
                        draw_start_button(&*app, dis);
                        return 1;
                    }
                    if (*dis).CtlID as i32 == ID_BTN_RESET {
                        draw_reset_button(&*app, dis);
                        return 1;
                    }
                }
                return 0;
            }
            WM_MOUSEMOVE => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let app = &mut *app;
                    let x = (lparam as u16) as i16 as i32;
                    let y = (lparam >> 16) as u16 as i16 as i32;
                    let h = if app.rect_left.contains(x, y) || app.rect_right.contains(x, y) { 1u8 } else { 0 };
                    if h != app.hover {
                        app.hover = h;
                        InvalidateRect(hwnd, std::ptr::null(), 1);
                    }
                    if h == 1 {
                        SetCursor(LoadCursorW(std::ptr::null_mut(), IDC_HAND));
                        return 1;
                    }
                }
                return 0;
            }
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as i32;
                let app = get_window_ptr(hwnd) as *mut App;
                if app.is_null() {
                    return 0;
                }
                let restore_defaults = |app: &App, checked: bool| {
                    for (cid, dflt) in [
                        (ID_CB_PROTECT, 1), (ID_CB_TAMPER, 1), (ID_CB_DEBUG, 1),
                        (ID_CB_FUNCS, 1), (ID_CB_RES, 1), (ID_CB_ECODE, 1),
                        (ID_CB_ADV, 1), (ID_CB_DNF, 0), (ID_CB_DNLZ, 0),
                        (ID_CB_DVM, 0), (ID_CB_CONST, 0),
                        (ID_CB_MORD, 0), (ID_CB_PROXY, 0),
                    ] {
                        check_flag(app, cid, if checked { 1 } else { dflt });
                    }
                };
                match id {
                    ID_BTN_START => on_start(&mut *app),
                    ID_BTN_RESET => reset(&mut *app),
                    ID_BTN_MORE => {
                        toggle_popup(&mut *app);
                    }
                    ID_CB_AVS => {
                        // checking --av-safe drops --max-protection; unchecking
                        // it restores the standalone default layer checks.
                        let checked = IsDlgButtonChecked(hwnd, ID_CB_AVS) == 1;
                        if checked {
                            CheckDlgButton(hwnd, ID_CB_MAX, 0);
                        } else {
                            restore_defaults(&*app, false);
                        }
                        update_switch_state(&*app);
                        refresh_more_label(&*app);
                    }
                    ID_CB_MAX => {
                        // checked -> tick exactly the layers --max-protection
                        // ENABLES (then update_switch_state greys them);
                        // unchecked -> clear them and restore enabled state.
                        let checked = IsDlgButtonChecked(hwnd, ID_CB_MAX) == 1;
                        if checked {
                            CheckDlgButton(hwnd, ID_CB_AVS, 0);
                        }
                        // checked -> every max layer shows ticked; unchecked ->
                        // restore the DEFAULT profile (the seven core layers
                        // on, the opt-in .NET transforms off). The old code
                        // cleared ALL boxes on uncheck, so a plain on->off
                        // toggle silently dropped the user to zero layers.
                        restore_defaults(&*app, checked);
                        // While max governs the grid: clear the conflicting
                        // anti-decompile and reset the --no- opt-outs (max =
                        // "all layers on"). Combinable opt-in layers (stealth,
                        // weave, and the dropdown opt-ins) are LEFT as-is so
                        // the user can stack them on top of max.
                        if checked {
                            for cid in [ID_CB_ADECOMP, ID_CB_NOVM, ID_CB_NOLAZY, ID_CB_NOAT] {
                                check_flag(&*app, cid, 0);
                            }
                        }
                        sync_max_checks(&*app);
                        update_switch_state(&*app);
                        refresh_more_label(&*app);
                    }
                    // mutual exclusion: a positive layer and its --no- opt-out
                    // are opposites - checking one unchecks the other so the
                    // two can never be emitted together. The opt-out may live
                    // in the dropdown popup (cross-window pair) - flag_checked /
                    // check_flag route by id.
                    ID_CB_TAMPER | ID_CB_NOAT
                    | ID_CB_DNLZ | ID_CB_NOLAZY
                    | ID_CB_DVM | ID_CB_NOVM => {
                        let opposite = match id {
                            ID_CB_TAMPER => ID_CB_NOAT, ID_CB_NOAT => ID_CB_TAMPER,
                            ID_CB_DNLZ => ID_CB_NOLAZY, ID_CB_NOLAZY => ID_CB_DNLZ,
                            ID_CB_DVM => ID_CB_NOVM, ID_CB_NOVM => ID_CB_DVM,
                            _ => 0,
                        };
                        if opposite != 0 && flag_checked(&*app, id) {
                            check_flag(&*app, opposite, 0);
                        }
                        // under max the disabled positive box mirrors its
                        // opt-out: checking --no-X unchecks X, unchecking
                        // --no-X checks it again
                        sync_max_checks(&*app);
                        refresh_more_label(&*app);
                    }
                    // dropdown checkbox toggles: update the count label (the
                    // popup wndproc forwards its WM_COMMAND here)
                    _ if is_popup_flag(id) => {
                        refresh_more_label(&*app);
                    }
                    _ => {}
                }
                return 0;
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                return 0;
            }
            _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn on_create(hwnd: HWND) -> LRESULT {
    unsafe {
        let dpi = GetDpiForSystem().max(96);
        let hfont = CreateFontW(
            -MulDiv(12, dpi as i32, 72), 0, 0, 0, 500, 0, 0, 0, 1, 0, 0, 0, 0,
            to_wide("Segoe UI").as_ptr(),
        );
        let hfont_big = CreateFontW(
            -MulDiv(19, dpi as i32, 72), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 0, 0,
            to_wide("Segoe UI").as_ptr(),
        );
        let app = Box::new(App {
            hwnd,
            mode: Mode::None,
            files: Vec::new(),
            folder_input: None,
            hover: 0,
            hbrush_bg: CreateSolidBrush(COLOR_BG) as isize,
            drop_target: std::ptr::null_mut(),
            hfont,
            hfont_big,
            rect_left: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            rect_right: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            running: false,
            dpi,
            popup: std::ptr::null_mut(),
            popup_open: false,
        });
        set_window_ptr(hwnd, Box::into_raw(app) as *mut core::ffi::c_void);
        let app = (get_window_ptr(hwnd) as *mut App).as_mut().unwrap();
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc);
        layout_panels(app, rc.right, rc.bottom);
        // Defer control creation until the window exists (see WM_APP_DELAYED below):
        // creating child windows inside WM_CREATE leaves them with a dead
        // window procedure under the current console-subsystem + window-manager
        // combination - clicks are accepted but no message is ever processed.
        PostMessageW(hwnd, WM_APP_DELAYED, 0, 0);
        layout_children(app, rc.right, rc.bottom);
        let dt = super::drop::register(hwnd);
        let app = (get_window_ptr(hwnd) as *mut App).as_mut().unwrap();
        app.drop_target = dt as *mut core::ffi::c_void;
        if dt.is_null() {
            msg_box(hwnd, "Drag & drop registration failed - drops are unavailable.", MB_ICONERROR);
        }

        0
    }
}

/// Handle a completed file drop: `side` 1 = left (obfuscate), 2 = right (compress).
pub fn files_dropped(hwnd: HWND, side: u8, paths: Vec<PathBuf>) {
    unsafe {
        let app_ptr = get_window_ptr(hwnd) as *mut App;
        if app_ptr.is_null() {
            return;
        }
        let app = &mut *app_ptr;
        if app.running {
            return;
        }
        match (side, app.mode) {
            (1, Mode::None) | (1, Mode::Obfuscate) => {
                app.mode = Mode::Obfuscate;
                add_files(app, paths);
            }
            (2, Mode::None) | (2, Mode::Compress) => {
                app.mode = Mode::Compress;
                add_files(app, paths);
            }
            _ => {}
        }
    }
}

/// GUI entry point. Returns the process exit code.
pub fn run_gui() -> i32 {
    unsafe {
        let _dpi_ok = SetProcessDPIAware();
        let _ole = super::drop::OleInitialize(std::ptr::null_mut());
        let dpi = GetDpiForSystem().max(96);
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = to_wide("ExeObfGuiMain");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        let atom = RegisterClassExW(&wc);
        if atom == 0 {
            return 1;
        }
        // desired client size in physical pixels
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: MulDiv(D_W, dpi as i32, 96),
            bottom: MulDiv(D_H, dpi as i32, 96),
        };
        AdjustWindowRectEx(&mut rc, style, 0, 0);
        let title = to_wide("exe_obfuscator");
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - w) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - h) / 2,
            w, h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return 1;
        }
        // light professional header: themed caption + caption text
        // (Windows 11 DWM attributes; silently ignored elsewhere)
        unsafe {
            let cap = COLOR_HEADER;
            let txt = COLOR_HEADER_TEXT;
            DwmSetWindowAttribute(hwnd as usize, DWMWA_CAPTION_COLOR, &cap as *const u32 as *const core::ffi::c_void, 4);
            DwmSetWindowAttribute(hwnd as usize, DWMWA_TEXT_COLOR, &txt as *const u32 as *const core::ffi::c_void, 4);
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        msg.wParam as i32
    }
}
