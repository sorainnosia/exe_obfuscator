//! Raw Win32 FFI used by the GUI. No external crates — only system DLLs.
#![allow(non_snake_case, dead_code)]

pub type HWND = *mut core::ffi::c_void;
pub type HINSTANCE = *mut core::ffi::c_void;
pub type HMENU = *mut core::ffi::c_void;
pub type HDC = *mut core::ffi::c_void;
pub type HBRUSH = *mut core::ffi::c_void;
pub type HFONT = *mut core::ffi::c_void;
pub type HICON = *mut core::ffi::c_void;
pub type HCURSOR = *mut core::ffi::c_void;
pub type HGDIOBJ = *mut core::ffi::c_void;
pub type WPARAM = usize;
pub type LPARAM = isize;
pub type LRESULT = isize;

pub const WS_OVERLAPPED: u32 = 0x0000_0000;
pub const WS_CAPTION: u32 = 0x00C0_0000;
pub const WS_SYSMENU: u32 = 0x0008_0000;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_TABSTOP: u32 = 0x0001_0000;
pub const WS_VSCROLL: u32 = 0x0020_0000;
pub const WS_POPUP: u32 = 0x8000_0000;
pub const WS_BORDER: u32 = 0x0080_0000;
pub const WS_EX_CLIENTEDGE: u32 = 0x0000_0200;

pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_SHOWWINDOW: u32 = 0x0040;

pub const WM_ACTIVATE: u32 = 0x0006;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_KILLFOCUS: u32 = 0x0008;
pub const WM_MOVE: u32 = 0x0003;
pub const WM_VSCROLL: u32 = 0x0115;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_MOUSEWHEEL: u32 = 0x020A;
pub const WA_INACTIVE: usize = 0;
pub const VK_ESCAPE: usize = 0x1B;

pub const SB_LINEUP: usize = 0;
pub const SB_LINEDOWN: usize = 1;
pub const SB_PAGEUP: usize = 2;
pub const SB_PAGEDOWN: usize = 3;
pub const SB_THUMBPOSITION: usize = 4;
pub const SB_THUMBTRACK: usize = 5;
pub const SB_TOP: usize = 6;
pub const SB_BOTTOM: usize = 7;
pub const SIF_RANGE: u32 = 0x1;
pub const SIF_PAGE: u32 = 0x2;
pub const SIF_POS: u32 = 0x4;
pub const SW_SCROLLCHILDREN: u32 = 0x1;
pub const SW_INVALIDATE: u32 = 0x2;
pub const SW_ERASE: u32 = 0x4;

pub const BS_AUTOCHECKBOX: u32 = 0x0000_0002;
/// DWM window attributes (Windows 11 caption theming)
pub const DWMWA_CAPTION_COLOR: u32 = 35;
pub const DWMWA_TEXT_COLOR: u32 = 36;
pub const BS_CHECKBOX: u32 = 0x0000_0001;
pub const BS_PUSHBUTTON: u32 = 0x0000_0000;
pub const BS_OWNERDRAW: u32 = 0x0000_000B;

pub const ES_MULTILINE: u32 = 0x0000_0004;
pub const ES_READONLY: u32 = 0x0000_0800;
pub const ES_AUTOVSCROLL: u32 = 0x0000_0040;

pub const CS_HREDRAW: u32 = 0x0001;
pub const CS_VREDRAW: u32 = 0x0002;

pub const WM_CREATE: u32 = 0x0001;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_DESTROY: u32 = 0x0002;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_DRAWITEM: u32 = 0x002B;
pub const WM_DROPFILES: u32 = 0x0233;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_SETCURSOR: u32 = 0x0020;
pub const WM_APP_LOG: u32 = 0x8007;
pub const WM_APP_DONE: u32 = 0x8008;
pub const WM_LBUTTONDOWN: u32 = 0x0201;

pub const DT_CENTER: u32 = 0x0001;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_WORDBREAK: u32 = 0x0010;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_NOPREFIX: u32 = 0x0800;

pub const TRANSPARENT: i32 = 1;

pub const SW_SHOW: i32 = 5;
pub const SW_HIDE: i32 = 0;

pub const GWL_USERDATA: i32 = -21;

pub const ODS_SELECTED: u32 = 0x0001;
pub const ODS_DISABLED: u32 = 0x0004;

pub const DC_BRUSH: i32 = 18;
pub const NULL_BRUSH: i32 = 5;

pub const SM_CXSCREEN: i32 = 0;
pub const SM_CYSCREEN: i32 = 1;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const BIF_RETURNONLYFSDIRS: u32 = 0x0001;
pub const BIF_NEWDIALOGSTYLE: u32 = 0x0040;

pub const OFN_OVERWRITEPROMPT: u32 = 0x0000_0002;
pub const OFN_PATHMUSTEXIST: u32 = 0x0000_0800;
pub const OFN_HIDEREADONLY: u32 = 0x0000_0004;

pub const IDC_HAND: isize = 32649;
pub const IDC_ARROW: isize = 32512;

pub const EM_SETSEL: u32 = 0x00B1;
pub const EM_REPLACESEL: u32 = 0x00C2;
pub const EM_SCROLLCARET: u32 = 0x00B1;
pub const EM_SETSEL_ALL: usize = usize::MAX;

pub const MB_ICONERROR: u32 = 0x0000_0010;
pub const MB_ICONINFORMATION: u32 = 0x0000_0040;
pub const MB_OK: u32 = 0x0000_0000;

pub const GCW_ATOM: i32 = -32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SCROLLINFO {
    pub cbSize: u32,
    pub fMask: u32,
    pub nMin: i32,
    pub nMax: i32,
    pub nPage: u32,
    pub nPos: i32,
    pub nTrackPos: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct POINT {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RECT {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl RECT {
    pub fn width(&self) -> i32 {
        self.right - self.left
    }
    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }
    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

#[repr(C)]
pub struct MSG {
    pub hwnd: HWND,
    pub message: u32,
    pub wParam: WPARAM,
    pub lParam: LPARAM,
    pub time: u32,
    pub pt: POINT,
    pub lPrivate: u32,
}

#[repr(C)]
pub struct WNDCLASSEXW {
    pub cbSize: u32,
    pub style: u32,
    pub lpfnWndProc: Option<extern "system" fn(HWND, u32, WPARAM, LPARAM) -> LRESULT>,
    pub cbClsExtra: i32,
    pub cbWndExtra: i32,
    pub hInstance: HINSTANCE,
    pub hIcon: HICON,
    pub hCursor: HCURSOR,
    pub hbrBackground: HBRUSH,
    pub lpszMenuName: *const u16,
    pub lpszClassName: *const u16,
    pub hIconSm: HICON,
}

#[repr(C)]
pub struct DRAWITEMSTRUCT {
    pub CtlType: u32,
    pub CtlID: u32,
    pub itemID: u32,
    pub itemAction: u32,
    pub itemState: u32,
    pub hwndItem: HWND,
    pub hDC: HDC,
    pub rcItem: RECT,
    pub itemData: LPARAM,
}

#[repr(C)]
pub struct OPENFILENAMEW {
    pub lStructSize: u32,
    pub hwndOwner: HWND,
    pub hInstance: HINSTANCE,
    pub lpstrFilter: *const u16,
    pub lpstrCustomFilter: *mut u16,
    pub nMaxCustFilter: u32,
    pub nFilterIndex: u32,
    pub lpstrFile: *mut u16,
    pub nMaxFile: u32,
    pub lpstrFileTitle: *mut u16,
    pub nMaxFileTitle: u32,
    pub lpstrInitialDir: *const u16,
    pub lpstrTitle: *const u16,
    pub Flags: u32,
    pub nFileOffset: u16,
    pub nFileExtension: u16,
    pub lpstrDefExt: *const u16,
    pub lCustData: LPARAM,
    pub lpfnHook: *mut core::ffi::c_void,
    pub lpTemplateName: *const u16,
    pub pvReserved: *mut core::ffi::c_void,
    pub dwReserved: u32,
    pub FlagsEx: u32,
}

#[repr(C)]
pub struct BROWSEINFOW {
    pub hwndOwner: HWND,
    pub pidlRoot: *mut core::ffi::c_void,
    pub pszDisplayName: *mut u16,
    pub lpszTitle: *const u16,
    pub ulFlags: u32,
    pub lpfn: *mut core::ffi::c_void,
    pub lParam: LPARAM,
    pub iImage: i32,
}

#[link(name = "dwmapi")]
extern "system" {
    pub fn DwmSetWindowAttribute(hwnd: usize, dwAttribute: u32, pvAttribute: *const core::ffi::c_void, cbAttribute: u32) -> i32;
}
#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(lpwcx: *const WNDCLASSEXW) -> u16;
    pub fn CreateWindowExW(
        dwExStyle: u32,
        lpClassName: *const u16,
        lpWindowName: *const u16,
        dwStyle: u32,
        X: i32,
        Y: i32,
        nWidth: i32,
        nHeight: i32,
        hWndParent: HWND,
        hMenu: HMENU,
        hInstance: HINSTANCE,
        lpParam: *mut core::ffi::c_void,
    ) -> HWND;
    pub fn ShowWindow(hWnd: HWND, nCmdShow: i32) -> i32;
    pub fn SetWindowPos(hWnd: HWND, hWndInsertAfter: HWND, x: i32, y: i32, cx: i32, cy: i32, uFlags: u32) -> i32;
    pub fn SetCapture(hWnd: HWND) -> HWND;
    pub fn ReleaseCapture() -> i32;
    pub fn GetParent(hWnd: HWND) -> HWND;
    pub fn SetFocus(hWnd: HWND) -> HWND;
    pub fn GetLastError() -> u32;
    pub fn SetScrollInfo(hwnd: HWND, nBar: i32, lpsi: *const SCROLLINFO, redraw: i32) -> i32;
    pub fn ScrollWindowEx(hwnd: HWND, dx: i32, dy: i32, prcScroll: *const RECT, prcClip: *const RECT,
        hrgnUpdate: isize, prcUpdate: *mut RECT, flags: u32) -> i32;
    pub fn ClientToScreen(hWnd: HWND, lpPoint: *mut POINT) -> i32;
    pub fn UpdateWindow(hWnd: HWND) -> i32;
    pub fn GetMessageW(lpMsg: *mut MSG, hWnd: HWND, wMsgFilterMin: u32, wMsgFilterMax: u32) -> i32;
    pub fn TranslateMessage(lpMsg: *const MSG) -> i32;
    pub fn DispatchMessageW(lpMsg: *const MSG) -> LRESULT;
    pub fn PostQuitMessage(nExitCode: i32);
    pub fn DefWindowProcW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn SetWindowLongPtrW(hWnd: HWND, nIndex: i32, dwNewLong: isize) -> isize;
    pub fn GetWindowLongW(hWnd: HWND, nIndex: i32) -> i32;
    pub fn GetWindowLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
    pub fn GetClassLongPtrW(hWnd: HWND, nIndex: i32) -> isize;
    pub fn BeginPaint(hWnd: HWND, lpPaint: *mut core::ffi::c_void) -> HDC;
    pub fn EndPaint(hWnd: HWND, lpPaint: *const core::ffi::c_void) -> i32;
    pub fn GetClientRect(hWnd: HWND, lpRect: *mut RECT) -> i32;
    pub fn ScreenToClient(hWnd: HWND, lpPoint: *mut POINT) -> i32;
    pub fn FillRect(hDC: HDC, lprc: *const RECT, hbr: HBRUSH) -> i32;
    pub fn InvalidateRect(hWnd: HWND, lpRect: *const RECT, bErase: i32) -> i32;
    pub fn CreateSolidBrush(crColor: u32) -> HBRUSH;
    pub fn DeleteObject(hObject: HGDIOBJ) -> i32;
    pub fn CreateFontW(
        nHeight: i32,
        nWidth: i32,
        nEscapement: i32,
        nOrientation: i32,
        fnWeight: i32,
        bItalic: u32,
        bUnderline: u32,
        bStrikeOut: u32,
        iCharSet: u32,
        iOutPrecision: u32,
        iClipPrecision: u32,
        iQuality: u32,
        iPitchAndFamily: u32,
        pszFaceName: *const u16,
    ) -> HFONT;
    pub fn SelectObject(hdc: HDC, h: HGDIOBJ) -> HGDIOBJ;
    pub fn SetTextColor(hdc: HDC, color: u32) -> u32;
    pub fn SetBkMode(hdc: HDC, mode: i32) -> i32;
    pub fn DrawTextW(hDC: HDC, lpchText: *const u16, cchText: i32, lprc: *mut RECT, uFormat: u32) -> i32;
    pub fn Rectangle(hdc: HDC, left: i32, top: i32, right: i32, bottom: i32) -> i32;
    pub fn SetDCBrushColor(hdc: HDC, color: u32) -> u32;
    pub fn GetStockObject(i: i32) -> HGDIOBJ;
    pub fn EnableWindow(hWnd: HWND, bEnable: i32) -> i32;
    pub fn IsWindowEnabled(hWnd: HWND) -> i32;
    pub fn DragAcceptFiles(hWnd: HWND, fAccept: i32);
    pub fn DragQueryFileW(hDrop: usize, iFile: u32, lpszFile: *mut u16, cch: u32) -> u32;
    pub fn DragQueryPoint(hDrop: usize, lppt: *mut POINT) -> i32;
    pub fn DragFinish(hDrop: usize);
    pub fn MessageBoxW(hWnd: HWND, lpText: *const u16, lpCaption: *const u16, uType: u32) -> i32;
    pub fn SendMessageW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> LRESULT;
    pub fn SetWindowTextW(hWnd: HWND, lpString: *const u16) -> i32;
    pub fn GetDlgItem(hDlg: HWND, nIDDlgItem: i32) -> HWND;
    pub fn GetWindowTextW(hWnd: HWND, lpString: *mut u16, nMaxCount: i32) -> i32;
    pub fn GetWindowTextLengthW(hWnd: HWND) -> i32;
    pub fn CheckDlgButton(hDlg: HWND, nIDDlgItem: i32, nCheck: u32) -> i32;
    pub fn IsDlgButtonChecked(hDlg: HWND, nIDDlgItem: i32) -> u32;
    pub fn GetSystemMetrics(nIndex: i32) -> i32;
    pub fn GetWindowRect(hWnd: HWND, lpRect: *mut RECT) -> i32;
    pub fn SetForegroundWindow(hWnd: HWND) -> i32;
    pub fn SetCursor(hCursor: HCURSOR) -> HCURSOR;
    pub fn LoadCursorW(hInstance: HINSTANCE, lpCursorName: isize) -> HCURSOR;
    pub fn SetProcessDPIAware() -> i32;
    pub fn PostMessageW(hWnd: HWND, Msg: u32, wParam: WPARAM, lParam: LPARAM) -> i32;
    pub fn DestroyWindow(hWnd: HWND) -> i32;
    pub fn GetDpiForSystem() -> u32;
    pub fn GetDpiForWindow(hWnd: HWND) -> u32;
    pub fn AdjustWindowRectEx(lpRect: *mut RECT, dwStyle: u32, bMenu: i32, dwExStyle: u32) -> i32;
    pub fn MoveWindow(hWnd: HWND, x: i32, y: i32, nWidth: i32, nHeight: i32, bRepaint: i32) -> i32;
    pub fn IsWindow(hWnd: HWND) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(lpModuleName: *const u16) -> HINSTANCE;
    pub fn GetConsoleWindow() -> HWND;
    pub fn MulDiv(nNumber: i32, nNumerator: i32, nDenominator: i32) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn GetDeviceCaps(hdc: HDC, nIndex: i32) -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn SHBrowseForFolderW(lpbi: *mut BROWSEINFOW) -> *mut core::ffi::c_void;
    pub fn SHGetPathFromIDListW(pidl: *const core::ffi::c_void, pszPath: *mut u16) -> i32;
}

#[link(name = "comdlg32")]
extern "system" {
    pub fn GetSaveFileNameW(lpofn: *mut OPENFILENAMEW) -> i32;
}

#[link(name = "ole32")]
extern "system" {
    pub fn CoTaskMemFree(pv: *mut core::ffi::c_void);
}

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub unsafe fn set_window_ptr(hwnd: HWND, app: *mut core::ffi::c_void) {
    SetWindowLongPtrW(hwnd, GWL_USERDATA, app as isize);
}

pub unsafe fn get_window_ptr(hwnd: HWND) -> *mut core::ffi::c_void {
    GetWindowLongPtrW(hwnd, GWL_USERDATA) as *mut core::ffi::c_void
}
