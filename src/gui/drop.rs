//! IDropTarget implementation for drag-over highlight + file drops.
//! Raw COM, no crates. Registered with RegisterDragDrop; replaces
//! DragAcceptFiles (which cannot give drag-over feedback).

use super::app::files_dropped;
use super::ffi::*;
use std::sync::atomic::{AtomicI32, Ordering};

const CF_HDROP: u16 = 15;
const DVASPECT_CONTENT: u32 = 1;
const TYMED_HGLOBAL: u32 = 1;
const DROPEFFECT_NONE: u32 = 0;
const DROPEFFECT_COPY: u32 = 1;
const S_OK: i32 = 0;
const E_NOINTERFACE: i32 = -0x7FFF_FFFE; // 0x80004002

#[repr(C)]
struct Guid {
    d1: u32,
    d2: u16,
    d3: u16,
    d4: [u8; 8],
}
const IID_IUNKNOWN: Guid = Guid { d1: 0x0000_0000, d2: 0x0000, d3: 0x0000, d4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46] };
const IID_IDROPTARGET: Guid = Guid { d1: 0x0000_0122, d2: 0x0000, d3: 0x0000, d4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46] };

#[repr(C)]
struct FORMATETC {
    cfFormat: u16,
    ptd: *mut core::ffi::c_void,
    dwAspect: u32,
    lindex: i32,
    tymed: u32,
}

#[repr(C)]
struct STGMEDIUM {
    tymed: u32,
    hGlobal: usize,
    pUnkForRelease: usize,
}

// IDataObject layout (vtable only; we call GetData through it)
#[repr(C)]
struct IDataObject {
    lpVtbl: *const IDataObjectVtbl,
}
#[repr(C)]
struct IDataObjectVtbl {
    query_interface: usize,
    add_ref: usize,
    release: usize,
    get_data: usize,
    get_data_here: usize,
    query_get_data: usize,
    get_canonical_format_etc: usize,
    set_data: usize,
    enum_format_etc: usize,
    d_advise: usize,
    d_unadvise: usize,
    enum_d_advise: usize,
}

type GetDataFn = extern "system" fn(*mut IDataObject, *const FORMATETC, *mut STGMEDIUM) -> i32;
type IUnknownReleaseFn = extern "system" fn(*mut core::ffi::c_void) -> i32;

#[repr(C)]
pub struct DropTarget {
    pub lp_vtbl: *const IDropTargetVtbl,
    pub rc: AtomicI32,
    pub hwnd: HWND,
}

#[repr(C)]
pub struct IDropTargetVtbl {
    query_interface: extern "system" fn(*mut DropTarget, *const Guid, *mut *mut core::ffi::c_void) -> i32,
    add_ref: extern "system" fn(*mut DropTarget) -> i32,
    release: extern "system" fn(*mut DropTarget) -> i32,
    drag_enter: extern "system" fn(*mut DropTarget, *mut IDataObject, u32, POINT, *mut u32) -> i32,
    drag_over: extern "system" fn(*mut DropTarget, u32, POINT, *mut u32) -> i32,
    drag_leave: extern "system" fn(*mut DropTarget) -> i32,
    drop: extern "system" fn(*mut DropTarget, *mut IDataObject, u32, POINT, *mut u32) -> i32,
}

static VTBL: IDropTargetVtbl = IDropTargetVtbl {
    query_interface: qi,
    add_ref: add_ref,
    release: release,
    drag_enter: drag_enter,
    drag_over: drag_over,
    drag_leave: drag_leave,
    drop: com_drop,
};

fn guid_eq(a: &Guid, b: &Guid) -> bool {
    a.d1 == b.d1 && a.d2 == b.d2 && a.d3 == b.d3 && a.d4 == b.d4
}

extern "system" fn qi(this: *mut DropTarget, riid: *const Guid, out: *mut *mut core::ffi::c_void) -> i32 {
    unsafe {
        if guid_eq(&*riid, &IID_IUNKNOWN) || guid_eq(&*riid, &IID_IDROPTARGET) {
            *out = this as *mut core::ffi::c_void;
            add_ref(this);
            S_OK
        } else {
            *out = std::ptr::null_mut();
            E_NOINTERFACE
        }
    }
}

extern "system" fn add_ref(this: *mut DropTarget) -> i32 {
    unsafe { (&*this).rc.fetch_add(1, Ordering::Relaxed) + 1 }
}

extern "system" fn release(this: *mut DropTarget) -> i32 {
    unsafe {
        let n = (&*this).rc.fetch_sub(1, Ordering::Release) - 1;
        if n == 0 {
            drop(Box::from_raw(this));
        }
        n
    }
}

/// Which panel (if any) may accept a drop right now: 0 none, 1 left, 2 right, 3 both.
fn allowed_sides(hwnd: HWND) -> u8 {
    unsafe {
        let app = get_window_ptr(hwnd) as *mut super::app::App;
        if app.is_null() {
            return 0;
        }
        let app = &*app;
        if app.running {
            return 0;
        }
        match app.mode {
            super::app::Mode::None => 3,
            super::app::Mode::Obfuscate => 1,
            super::app::Mode::Compress => 2,
        }
    }
}

fn set_hover(hwnd: HWND, h: u8) {
    unsafe {
        let app = get_window_ptr(hwnd) as *mut super::app::App;
        if !app.is_null() && (*app).hover != h {
            (*app).hover = h;
            InvalidateRect(hwnd, std::ptr::null(), 1);
        }
    }
}

fn side_at(hwnd: HWND, pt_screen: POINT) -> u8 {
    unsafe {
        let mut pt = pt_screen;
        ScreenToClient(hwnd, &mut pt);
        let app = get_window_ptr(hwnd) as *mut super::app::App;
        if app.is_null() {
            return 0;
        }
        let app = &*app;
        if app.rect_left.contains(pt.x, pt.y) {
            1
        } else if app.rect_right.contains(pt.x, pt.y) {
            2
        } else {
            0
        }
    }
}

fn effect_for(hwnd: HWND, pt_screen: POINT) -> u32 {
    let side = side_at(hwnd, pt_screen);
    let allowed = allowed_sides(hwnd);
    let ok = side != 0 && (allowed == 3 || allowed == side);
    set_hover(hwnd, if ok { side } else { 0 });
    if ok { DROPEFFECT_COPY } else { DROPEFFECT_NONE }
}

extern "system" fn drag_enter(this: *mut DropTarget, _data: *mut IDataObject, _keys: u32, pt: POINT, effect: *mut u32) -> i32 {
    unsafe { *effect = effect_for((*this).hwnd, pt) };
    S_OK
}

extern "system" fn drag_over(this: *mut DropTarget, _keys: u32, pt: POINT, effect: *mut u32) -> i32 {
    unsafe { *effect = effect_for((*this).hwnd, pt) };
    S_OK
}

extern "system" fn drag_leave(this: *mut DropTarget) -> i32 {
    set_hover(unsafe { (*this).hwnd }, 0);
    S_OK
}

extern "system" fn com_drop(this: *mut DropTarget, data: *mut IDataObject, _keys: u32, pt: POINT, effect: *mut u32) -> i32 {
    unsafe {
        let hwnd = (*this).hwnd;
        set_hover(hwnd, 0);
        *effect = DROPEFFECT_NONE;
        if effect_for(hwnd, pt) == DROPEFFECT_NONE {
            return S_OK;
        }
        // extract CF_HDROP
        let fmt = FORMATETC {
            cfFormat: CF_HDROP,
            ptd: std::ptr::null_mut(),
            dwAspect: DVASPECT_CONTENT,
            lindex: -1,
            tymed: TYMED_HGLOBAL,
        };
        let mut med = STGMEDIUM { tymed: 0, hGlobal: 0, pUnkForRelease: 0 };
        let vtbl = &*((*data).lpVtbl);
        let get_data: GetDataFn = std::mem::transmute(vtbl.get_data);
        if get_data(data, &fmt, &mut med) != S_OK || med.hGlobal == 0 {
            return S_OK;
        }
        let hdrop = med.hGlobal;
        let count = DragQueryFileW(hdrop, 0xFFFF_FFFF, std::ptr::null_mut(), 0);
        let mut paths = Vec::new();
        for i in 0..count {
            let mut buf = vec![0u16; 520];
            let n = DragQueryFileW(hdrop, i, buf.as_mut_ptr(), 520);
            if n > 0 {
                buf.truncate(n as usize);
                if let Ok(st) = String::from_utf16(&buf) {
                    paths.push(std::path::PathBuf::from(st));
                }
            }
        }
        // release the medium / data object
        if med.pUnkForRelease != 0 {
            let punk = med.pUnkForRelease as *mut IDataObject;
            let rel: IUnknownReleaseFn = std::mem::transmute((&*((*punk).lpVtbl)).release);
            rel(punk as *mut core::ffi::c_void);
        } else {
            let irel: IUnknownReleaseFn = std::mem::transmute((&*((*data).lpVtbl)).release);
            irel(data as *mut core::ffi::c_void);
        }
        let side = side_at(hwnd, pt);
        files_dropped(hwnd, side, paths);
        *effect = DROPEFFECT_COPY;
        S_OK
    }
}

/// Create + register the drop target for `hwnd`. Returns the heap pointer
/// (keep it to revoke + free on destroy).
pub fn register(hwnd: HWND) -> *mut DropTarget {
    unsafe {
        let t = Box::new(DropTarget {
            lp_vtbl: &VTBL,
            rc: AtomicI32::new(1),
            hwnd,
        });
        let p = Box::into_raw(t);
        let hr = RegisterDragDrop(hwnd, p as *mut core::ffi::c_void);
        if hr != S_OK {
            std::mem::drop(Box::from_raw(p));
            return std::ptr::null_mut();
        }
        p
    }
}

pub fn unregister(hwnd: HWND, p: *mut DropTarget) {
    if !p.is_null() {
        unsafe {
            let _ = RevokeDragDrop(hwnd);
            let _ = release(p); // ours was the only reference
        }
    }
}

#[link(name = "ole32")]
extern "system" {
    fn RegisterDragDrop(hwnd: HWND, pDropTarget: *mut core::ffi::c_void) -> i32;
    fn RevokeDragDrop(hwnd: HWND) -> i32;
    pub fn OleInitialize(pvReserved: *mut core::ffi::c_void) -> i32;
}
