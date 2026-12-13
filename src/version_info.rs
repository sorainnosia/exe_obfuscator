//! Post-processing metadata embed: writes a Windows VS_VERSION_INFO resource (product/company/
//! description/version/copyright) and/or an application manifest (optionally requesting admin) into
//! an ALREADY-WRITTEN output PE. This never touches the obfuscation/compression pipeline — it only
//! edits the finished file's resource directory via the Win32 resource-update API (the same
//! BeginUpdateResourceW/UpdateResourceW/EndUpdateResourceW path used by `res_clone`), so it works
//! identically for both the obfuscate output and the `-c` loader output.
//!
//! `BeginUpdateResourceW(.., bDeleteExistingResources = 0)` keeps every existing resource (icon,
//! etc.) and only replaces the RT_VERSION / RT_MANIFEST entries we write here.

use anyhow::Result;
use std::ffi::c_void;
use std::path::Path;

type PCWSTR = *const u16;
type HANDLE = *mut c_void;
type BOOL = i32;
type WORD = u16;

const RT_VERSION_ID: u16 = 16;
const RT_MANIFEST_ID: u16 = 24;
// Name id 1 = VS_VERSION_INFO resource id / CREATEPROCESS_MANIFEST_RESOURCE_ID (default manifest).
const VERSION_NAME_ID: u16 = 1;
const MANIFEST_NAME_ID: u16 = 1;
const LANG_EN_US: u16 = 0x0409; // US English; matches the StringTable key below.
const CODEPAGE_UNICODE: u16 = 0x04B0; // 1200

#[link(name = "kernel32")]
extern "system" {
    fn BeginUpdateResourceW(pFileName: PCWSTR, bDeleteExistingResources: BOOL) -> HANDLE;
    fn UpdateResourceW(hUpdate: HANDLE, lpType: PCWSTR, lpName: PCWSTR, wLanguage: WORD,
                       lpData: *const c_void, cb: u32) -> BOOL;
    fn EndUpdateResourceW(hUpdate: HANDLE, fDiscard: BOOL) -> BOOL;
    fn LoadLibraryExW(lpLibFileName: PCWSTR, hFile: HANDLE, dwFlags: u32) -> HANDLE;
    fn FreeLibrary(hLibModule: HANDLE) -> BOOL;
    fn EnumResourceLanguagesW(hModule: HANDLE, lpType: PCWSTR, lpName: PCWSTR,
                              lpEnumFunc: isize, lParam: isize) -> BOOL;
}

/// Languages of every existing RT_VERSION/NAME_ID entry in `path`. The new
/// version blob is added under LANG_EN_US; a pre-existing entry under another
/// language (csc emits neutral lang 0) would SURVIVE alongside it, and the
/// Windows version APIs keep reading the stale block - the embedded
/// ProductName/CompanyName then never shows (observed: Get-Item
/// .VersionInfo.ProductName empty on every stamped output).
fn existing_version_langs(path_w: &[u16]) -> Vec<u16> {
    const LOAD_LIBRARY_AS_DATAFILE: u32 = 0x2;
    extern "system" fn collect(_m: HANDLE, _t: PCWSTR, _n: PCWSTR, lang: WORD, lparam: isize) -> BOOL {
        unsafe { (*(lparam as *mut Vec<u16>)).push(lang) };
        1
    }
    let mut langs: Vec<u16> = Vec::new();
    unsafe {
        let h = LoadLibraryExW(path_w.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_AS_DATAFILE);
        if h.is_null() { return langs }
        EnumResourceLanguagesW(h, RT_VERSION_ID as PCWSTR, VERSION_NAME_ID as PCWSTR,
                               collect as isize, &mut langs as *mut Vec<u16> as isize);
        FreeLibrary(h);
    }
    langs
}

/// Version-info string fields (all optional — only the provided ones are written).
#[derive(Default, Clone)]
pub struct VersionFields {
    pub product_name: Option<String>,
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    pub product_version: Option<String>, // "1.0.0.0"
    pub file_version: Option<String>,    // "1.0.0.0"
    pub copyright: Option<String>,
}

impl VersionFields {
    /// True when at least one version-info string was supplied.
    pub fn any(&self) -> bool {
        self.product_name.is_some() || self.company_name.is_some() || self.file_description.is_some()
            || self.product_version.is_some() || self.file_version.is_some() || self.copyright.is_some()
    }
}

/// Embed the requested version info and/or manifest into `path` (a finished PE on disk).
/// Returns the kinds embedded (e.g. `["version", "manifest"]`), empty when nothing was requested.
pub fn embed(path: &Path, fields: &VersionFields, manifest: bool, require_admin: bool) -> Result<Vec<&'static str>> {
    // A manifest is emitted when explicitly asked for OR implied by --require-admin.
    let want_manifest = manifest || require_admin;
    if !fields.any() && !want_manifest {
        return Ok(Vec::new());
    }

    let version_blob = if fields.any() { Some(build_version_info(fields)) } else { None };
    let manifest_blob = if want_manifest { Some(build_manifest(require_admin).into_bytes()) } else { None };

    let mut kinds: Vec<&'static str> = Vec::new();
    let path_w = wide_path(path);
    unsafe {
        // bDeleteExistingResources = 0 → keep the icon/etc. that may already be present.
        let hupd = BeginUpdateResourceW(path_w.as_ptr(), 0);
        if hupd.is_null() {
            anyhow::bail!("BeginUpdateResourceW failed for {}", path.display());
        }
        let mut ok = true;
        if let Some(ref v) = version_blob {
            // delete every existing VS_VERSION_INFO (any language; NULL data
            // deletes) so the new block is the only one readers can pick
            for lang in existing_version_langs(&path_w) {
                UpdateResourceW(hupd, RT_VERSION_ID as PCWSTR, VERSION_NAME_ID as PCWSTR, lang,
                                std::ptr::null(), 0);
            }
            if UpdateResourceW(hupd, RT_VERSION_ID as PCWSTR, VERSION_NAME_ID as PCWSTR, LANG_EN_US,
                               v.as_ptr() as *const c_void, v.len() as u32) == 0 { ok = false; }
            else { kinds.push("version"); }
        }
        if ok {
            if let Some(ref m) = manifest_blob {
                // Manifests are language-neutral (lang id 0).
                if UpdateResourceW(hupd, RT_MANIFEST_ID as PCWSTR, MANIFEST_NAME_ID as PCWSTR, 0,
                                   m.as_ptr() as *const c_void, m.len() as u32) == 0 { ok = false; }
                else { kinds.push("manifest"); }
            }
        }
        if EndUpdateResourceW(hupd, if ok { 0 } else { 1 }) == 0 {
            anyhow::bail!("EndUpdateResourceW failed for {}", path.display());
        }
        if !ok {
            anyhow::bail!("UpdateResourceW failed for {}", path.display());
        }
    }
    Ok(kinds)
}

fn wide_path(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

// -------------------------------------------------------------------------------------------------
// VS_VERSION_INFO builder. The version resource is a tree of length-prefixed nodes; every node is
// 32-bit aligned. Node = [wLength u16][wValueLength u16][wType u16][szKey WCHAR*][pad4][Value][pad4]
// [children...]. wValueLength is BYTES for binary (wType=0) and WORDS incl. NUL for text (wType=1).
// -------------------------------------------------------------------------------------------------

fn wide_z(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v.push(0); v.push(0); // UTF-16 NUL terminator
    v
}

fn pad4(buf: &mut Vec<u8>) { while buf.len() % 4 != 0 { buf.push(0); } }

/// Assemble one version node. `value` is the raw value payload; `value_len_field` is the
/// wValueLength header value (bytes for binary, WORD count for text). `children` is the already
/// 4-aligned concatenation of child nodes.
fn node(key: &str, wtype: u16, value: &[u8], value_len_field: u16, children: &[u8]) -> Vec<u8> {
    let mut n: Vec<u8> = Vec::new();
    n.extend_from_slice(&0u16.to_le_bytes());              // wLength (patched below)
    n.extend_from_slice(&value_len_field.to_le_bytes());   // wValueLength
    n.extend_from_slice(&wtype.to_le_bytes());             // wType
    n.extend_from_slice(&wide_z(key));                     // szKey (NUL-terminated)
    pad4(&mut n);                                          // align Value
    n.extend_from_slice(value);
    if !value.is_empty() { pad4(&mut n); }                 // align children
    n.extend_from_slice(children);
    let len = n.len() as u16;
    n[0..2].copy_from_slice(&len.to_le_bytes());
    n
}

/// A single "String" entry (e.g. ProductName = "MyApp"). wType=1 text; wValueLength = char count
/// of the value INCLUDING the NUL terminator (0 when the value is empty).
fn string_entry(key: &str, value: &str) -> Vec<u8> {
    let val = wide_z(value);
    let words = (value.encode_utf16().count() + 1) as u16; // incl NUL
    node(key, 1, &val, words, &[])
}

fn parse_version_quad(s: &str) -> (u32, u32) {
    let mut parts = [0u16; 4];
    for (i, p) in s.split('.').take(4).enumerate() {
        parts[i] = p.trim().parse::<u16>().unwrap_or(0);
    }
    let ms = ((parts[0] as u32) << 16) | parts[1] as u32;
    let ls = ((parts[2] as u32) << 16) | parts[3] as u32;
    (ms, ls)
}

fn build_fixed_file_info(fields: &VersionFields) -> Vec<u8> {
    let (fv_ms, fv_ls) = fields.file_version.as_deref().map(parse_version_quad).unwrap_or((0, 0));
    let (pv_ms, pv_ls) = fields.product_version.as_deref().map(parse_version_quad).unwrap_or((0, 0));
    let dwords: [u32; 13] = [
        0xFEEF_04BD, // dwSignature
        0x0001_0000, // dwStrucVersion
        fv_ms, fv_ls,
        pv_ms, pv_ls,
        0x0000_003F, // dwFileFlagsMask
        0,           // dwFileFlags
        0x0004_0004, // dwFileOS = VOS_NT_WINDOWS32
        0x0000_0001, // dwFileType = VFT_APP
        0,           // dwFileSubtype
        0,           // dwFileDateMS
        0,           // dwFileDateLS
    ];
    dwords.iter().flat_map(|d| d.to_le_bytes()).collect()
}

fn build_version_info(fields: &VersionFields) -> Vec<u8> {
    // StringTable children (only the provided fields, in the canonical order).
    let mut strings: Vec<u8> = Vec::new();
    let mut push = |key: &str, val: &Option<String>| {
        if let Some(v) = val {
            let mut e = string_entry(key, v);
            pad4(&mut e); // pad each String so the next one starts 32-bit aligned
            strings.extend_from_slice(&e);
        }
    };
    push("CompanyName", &fields.company_name);
    push("FileDescription", &fields.file_description);
    // FileVersion must ALWAYS be present: System.Diagnostics.FileVersionInfo
    // (PowerShell Get-Item .VersionInfo, many installers) returns EMPTY
    // strings for every field when the FileVersion string is absent, even
    // though VerQueryValue reads the other strings fine (verified: product-
    // only builds read empty, adding FileVersion makes them all readable).
    let fv_default;
    let fv = match &fields.file_version {
        Some(v) => v,
        None => { fv_default = "0.0.0.0".to_string(); &fv_default }
    };
    push("FileVersion", &Some(fv.clone()));
    push("ProductName", &fields.product_name);
    push("ProductVersion", &fields.product_version);
    push("LegalCopyright", &fields.copyright);

    // StringTable key = 8 hex digits: langID (0409) + codepage (04B0).
    let st_key = format!("{:04x}{:04x}", LANG_EN_US, CODEPAGE_UNICODE);
    let string_table = node(&st_key, 1, &[], 0, &strings);
    let string_file_info = node("StringFileInfo", 1, &[], 0, &string_table);

    // VarFileInfo → Translation: DWORD = langID | (codepage << 16).
    let translation = ((CODEPAGE_UNICODE as u32) << 16) | LANG_EN_US as u32;
    let var = node("Translation", 0, &translation.to_le_bytes(), 4, &[]);
    let var_file_info = node("VarFileInfo", 1, &[], 0, &var);

    // Root VS_VERSIONINFO: value = VS_FIXEDFILEINFO (52 bytes, binary).
    let ffi = build_fixed_file_info(fields);
    let mut children = Vec::new();
    children.extend_from_slice(&string_file_info);
    pad4(&mut children);
    children.extend_from_slice(&var_file_info);
    node("VS_VERSION_INFO", 0, &ffi, ffi.len() as u16, &children)
}

/// A minimal side-by-side manifest. `require_admin` sets the requested execution level to
/// requireAdministrator (elevation prompt); otherwise asInvoker.
fn build_manifest(require_admin: bool) -> String {
    let level = if require_admin { "requireAdministrator" } else { "asInvoker" };
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n\
<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n\
  <trustInfo xmlns=\"urn:schemas-microsoft-com:asm.v3\">\r\n\
    <security>\r\n\
      <requestedPrivileges>\r\n\
        <requestedExecutionLevel level=\"{level}\" uiAccess=\"false\"/>\r\n\
      </requestedPrivileges>\r\n\
    </security>\r\n\
  </trustInfo>\r\n\
  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\r\n\
    <application>\r\n\
      <supportedOS Id=\"{{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}}\"/>\r\n\
      <supportedOS Id=\"{{1f676c76-80e1-4239-95bb-83d0f6d0da78}}\"/>\r\n\
      <supportedOS Id=\"{{4a2f28e3-53b9-4441-ba9c-d69d4a4a6e38}}\"/>\r\n\
      <supportedOS Id=\"{{35138b9a-5d96-4fbd-8e2d-a2440225f93a}}\"/>\r\n\
      <supportedOS Id=\"{{e2011457-1546-43c5-a5fe-008deee3d3f0}}\"/>\r\n\
    </application>\r\n\
  </compatibility>\r\n\
</assembly>\r\n"
    )
}
