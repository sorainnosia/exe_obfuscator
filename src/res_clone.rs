//! Resource transplant for `-c`: copies the original exe's icon, version info, and manifest into
//! the loader output, so the compressed exe shows the same icon and metadata as the source.
//!
//! Uses the Win32 resource APIs directly (kernel32 is always linked; no extra crate deps):
//! the source is mapped with LoadLibraryExW(LOAD_LIBRARY_AS_DATAFILE), every RT_ICON /
//! RT_GROUP_ICON / RT_VERSION / RT_MANIFEST entry (all names, all languages) is read out, then
//! replayed into the destination with BeginUpdateResourceW/UpdateResourceW/EndUpdateResourceW.

use anyhow::Result;
use std::ffi::c_void;
use std::path::Path;

type PCWSTR = *const u16;
type PWSTR = *mut u16;
type HANDLE = *mut c_void;
type HMODULE = *mut c_void;
type BOOL = i32;
type LONG_PTR = isize;
type WORD = u16;

const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x0000_0002;

const RT_ICON: usize = 3;
const RT_GROUP_ICON: usize = 14;
const RT_VERSION: usize = 16;
const RT_MANIFEST: usize = 24;

type EnumResNameProcW = unsafe extern "system" fn(HMODULE, PCWSTR, PWSTR, LONG_PTR) -> BOOL;
type EnumResLangProcW = unsafe extern "system" fn(HMODULE, PCWSTR, PCWSTR, WORD, LONG_PTR) -> BOOL;

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(lpLibFileName: PCWSTR, hFile: HANDLE, dwFlags: u32) -> HMODULE;
    fn FreeLibrary(hLibModule: HMODULE) -> BOOL;
    fn EnumResourceNamesW(hModule: HMODULE, lpType: PCWSTR, lpEnumFunc: EnumResNameProcW, lParam: LONG_PTR) -> BOOL;
    fn EnumResourceLanguagesW(hModule: HMODULE, lpType: PCWSTR, lpName: PCWSTR, lpEnumFunc: EnumResLangProcW, lParam: LONG_PTR) -> BOOL;
    fn FindResourceExW(hModule: HMODULE, lpType: PCWSTR, lpName: PCWSTR, wLanguage: WORD) -> HANDLE;
    fn LoadResource(hModule: HMODULE, hResInfo: HANDLE) -> HANDLE;
    fn LockResource(hResData: HANDLE) -> *const c_void;
    fn SizeofResource(hModule: HMODULE, hResInfo: HANDLE) -> u32;
    fn BeginUpdateResourceW(pFileName: PCWSTR, bDeleteExistingResources: BOOL) -> HANDLE;
    fn UpdateResourceW(hUpdate: HANDLE, lpType: PCWSTR, lpName: PCWSTR, wLanguage: WORD, lpData: *const c_void, cb: u32) -> BOOL;
    fn EndUpdateResourceW(hUpdate: HANDLE, fDiscard: BOOL) -> BOOL;
}

/// Resource type/name: either a small integer id (MAKEINTRESOURCE) or a UTF-16 string.
#[derive(Clone)]
enum ResId {
    Id(u16),
    Name(Vec<u16>), // null-terminated
}

impl ResId {
    unsafe fn from_ptr(p: PCWSTR) -> ResId {
        if (p as usize) >> 16 == 0 {
            ResId::Id(p as usize as u16)
        } else {
            let mut len = 0usize;
            while *p.add(len) != 0 { len += 1; }
            let mut v = Vec::with_capacity(len + 1);
            v.extend_from_slice(std::slice::from_raw_parts(p, len));
            v.push(0);
            ResId::Name(v)
        }
    }
    fn as_ptr(&self) -> PCWSTR {
        match self {
            ResId::Id(id) => *id as PCWSTR,
            ResId::Name(v) => v.as_ptr(),
        }
    }
}

struct Entry {
    rtype: ResId,
    name: ResId,
    lang: u16,
    data: Vec<u8>,
}

struct Ctx {
    rtype: ResId, // current type being enumerated (for the lang pass)
    name: ResId,  // current name being enumerated (for the lang pass)
    out: Vec<Entry>,
}

unsafe extern "system" fn on_name(hmod: HMODULE, rtype: PCWSTR, name: PWSTR, lparam: LONG_PTR) -> BOOL {
    let ctx = &mut *(lparam as *mut Ctx);
    ctx.rtype = ResId::from_ptr(rtype);
    ctx.name = ResId::from_ptr(name);
    EnumResourceLanguagesW(hmod, rtype, name, on_lang, lparam);
    1
}

unsafe extern "system" fn on_lang(hmod: HMODULE, _rtype: PCWSTR, _name: PCWSTR, lang: WORD, lparam: LONG_PTR) -> BOOL {
    let ctx = &mut *(lparam as *mut Ctx);
    let hres = FindResourceExW(hmod, ctx.rtype.as_ptr(), ctx.name.as_ptr(), lang);
    if !hres.is_null() {
        let hdata = LoadResource(hmod, hres);
        let ptr = LockResource(hdata);
        let size = SizeofResource(hmod, hres) as usize;
        if !ptr.is_null() && size > 0 {
            let data = std::slice::from_raw_parts(ptr as *const u8, size).to_vec();
            ctx.out.push(Entry { rtype: ctx.rtype.clone(), name: ctx.name.clone(), lang, data });
        }
    }
    1
}

fn wide_path(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

/// Copy icon / version / manifest resources from `src` into `dst`. `dst` must be a complete PE on
/// disk — call BEFORE appending any overlay (the PZ1 payload footer), because the resource update
/// may rewrite the end of the image. Returns the kinds of resources copied (empty if the source
/// has none). Failures are reported as Err so the caller can warn without aborting compression.
pub fn clone_resources(src: &Path, dst: &Path) -> Result<Vec<&'static str>> {
    let src_w = wide_path(src);
    let mut out: Vec<Entry> = unsafe {
        let hmod = LoadLibraryExW(src_w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE);
        if hmod.is_null() {
            anyhow::bail!("LoadLibraryExW failed for {}", src.display());
        }
        let mut ctx = Ctx { rtype: ResId::Id(0), name: ResId::Id(0), out: Vec::new() };
        let lparam = &mut ctx as *mut Ctx as LONG_PTR;
        for rt in [RT_ICON, RT_GROUP_ICON, RT_VERSION, RT_MANIFEST] {
            EnumResourceNamesW(hmod, rt as PCWSTR, on_name, lparam);
        }
        FreeLibrary(hmod);
        ctx.out
    };

    let mut kinds: Vec<&'static str> = Vec::new();
    let mut has = |pred: &dyn Fn(&Entry) -> bool, label: &'static str, kinds: &mut Vec<&'static str>| {
        if out.iter().any(|e| pred(e)) && !kinds.contains(&label) { kinds.push(label); }
    };
    has(&|e| matches!(e.rtype, ResId::Id(i) if i == RT_ICON as u16 || i == RT_GROUP_ICON as u16), "icon", &mut kinds);
    has(&|e| matches!(e.rtype, ResId::Id(i) if i == RT_VERSION as u16), "version", &mut kinds);
    has(&|e| matches!(e.rtype, ResId::Id(i) if i == RT_MANIFEST as u16), "manifest", &mut kinds);

    if out.is_empty() {
        return Ok(kinds);
    }

    let dst_w = wide_path(dst);
    unsafe {
        let hupd = BeginUpdateResourceW(dst_w.as_ptr(), 0);
        if hupd.is_null() {
            anyhow::bail!("BeginUpdateResourceW failed for {}", dst.display());
        }
        let mut ok = true;
        for e in out.drain(..) {
            if UpdateResourceW(hupd, e.rtype.as_ptr(), e.name.as_ptr(), e.lang,
                               e.data.as_ptr() as *const c_void, e.data.len() as u32) == 0 {
                ok = false;
                break;
            }
        }
        if EndUpdateResourceW(hupd, if ok { 0 } else { 1 }) == 0 {
            anyhow::bail!("EndUpdateResourceW failed for {}", dst.display());
        }
        if !ok {
            anyhow::bail!("UpdateResourceW failed for {}", dst.display());
        }
    }
    Ok(kinds)
}
