//! `-c` compress command (EXE analog of wasm_obfuscator's `-c`; see src/pz1.rs for the format).
//! Two output shapes:
//!  * default : two files — <output> = PZ1 payload, <output>.loader.exe = runnable decompressor
//!              (finds the payload next to itself by stripping ".loader.exe" from its own name).
//!  * --single: ONE self-contained runnable <output>.exe = loader with the payload appended as
//!              an overlay + [u64 len]["PZ1S"] footer; it decompresses and runs in memory.
//!
//! The loader is picked by the payload's architecture (x86 vs x64) and subsystem (console vs GUI).
//! The loader maps the original PE image in memory, reconstructs its imports, applies base
//! relocations, sets section protections, calls TLS callbacks, and jumps to the OEP — no temp
//! file is extracted.

use anyhow::{Context, Result};
use rand::Rng;
use std::fs;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::av_hardening;
use crate::pz1;
use crate::res_clone;
use crate::version_info::{self, VersionFields};

/// Prebuilt loader exes (from pz1_loader/, shares src/pz1.rs). Rebuild with build_loader.bat.
static BUNDLE_LOADER: &[u8] = include_bytes!("../assets/pz1_bundle_loader.exe");
const BUNDLE_MAGIC: &[u8; 4] = b"PZ1B";
static LOADER_X64_CONSOLE: &[u8] = include_bytes!("../assets/pz1_loader.exe");
static LOADER_X64_GUI: &[u8] = include_bytes!("../assets/pz1_loader_gui.exe");
static LOADER_X86_CONSOLE: &[u8] = include_bytes!("../assets/pz1_loader_x86.exe");
static LOADER_X86_GUI: &[u8] = include_bytes!("../assets/pz1_loader_x86_gui.exe");
const FOOTER_MAGIC: &[u8; 4] = b"PZ1S";

const IMAGE_FILE_MACHINE_I386: u16 = 0x014c;
const IMAGE_SUBSYSTEM_WINDOWS_GUI: u16 = 2;

const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;

/// `level` is the compression level passed to `pz1::compress`: brotli quality 0-11, LZMA preset
/// 0-9 (10-11 clamp to 9), or nrv search effort 0-11. `algo` picks the codec (brotli = default,
/// lzma = best ratio for executables, nrv = tiny decompressor). The CLI validates both.
///
/// `vinfo`/`manifest`/`require_admin` stamp version info + an optional manifest onto the RUNNABLE
/// output (the self-contained exe for `--single`, else the `.loader.exe`). This is embedded at the
/// same point as the resource transplant — BEFORE any payload overlay is appended — because the
/// Win32 resource update rewrites the tail of the image.
///
/// `stealth` lowers the AV heuristic profile of the output: the packed payload is XOR-encrypted
/// with a per-build random key (footer/key-prefix instead of the PZ1S/PZ1B ASCII markers), the
/// loader's padding is rewritten with per-build fake code and its timestamp randomized (no byte
/// signature survives across builds), and the TLS template section gets a plausible `.tls` name.
pub fn run(input: &Path, output: &Path, single: bool, dedup: bool, level: i32, algo: pz1::Algo,
           vinfo: &VersionFields, manifest: bool, require_admin: bool, stealth: bool,
           watermark: Option<&str>,
           mut loader_hook: Option<&mut dyn FnMut(Vec<u8>) -> Result<Vec<u8>>>) -> Result<()> {
    let exe = fs::read(input).with_context(|| format!("read {}", input.display()))?;
    if exe.len() < 2 || &exe[0..2] != b"MZ" {
        anyhow::bail!("input is not a PE executable (bad MZ magic)");
    }
    if is_pz1_packed(&exe) {
        anyhow::bail!("input is already PZ1-compressed - packing a self-extracting archive nests one loader inside another and the inner loader reads the OUTER archive at runtime (crash); compress the original binary instead");
    }
    println!("[PZ1] compressing {} ({} bytes, {} level {}){}...", input.display(), exe.len(),
             match algo { pz1::Algo::Brotli => "brotli", pz1::Algo::Lzma => "lzma", pz1::Algo::Nrv => "nrv" }, level,
             if dedup { "" } else { " (dedup off)" });

    let packed = pz1::compress(&exe, dedup, level, algo);
    if pz1::decompress(&packed) != exe { anyhow::bail!("internal error: PZ1 round-trip mismatch"); }

    warn_if_avast_hooks();

    // Stealth: random per-build XOR key over the packed stream. The loader validates the
    // key by checking the PZ1R stream magic after decryption, so no footer marker is needed.
    let key: u64 = if stealth { crate::obf_rng::rng().gen() } else { 0 };
    let mut payload = packed.clone();
    if stealth {
        xor_crypt(&mut payload, key);
    }

    let info = pz1::PeInfo::parse(&exe).ok_or_else(|| anyhow::anyhow!("input is not a valid PE image"))?;
    let mut loader = select_loader(&info).to_vec();
    if stealth {
        let n = polymorph_loader(&mut loader);
        println!("[PZ1] stealth: loader polymorphism ({} padding bytes), XOR key {:016x}", n, key);
    }
    let pct = 100.0 * packed.len() as f64 / exe.len() as f64;

    // The loader's own TLS template must be patched so Windows initializes *the payload's* static TLS
    // data for every new thread (otherwise a manually-mapped PE never gets its static TLS block for
    // spawned threads and Rust's thread::current() aborts with "fatal runtime error"). CRITICAL: this
    // patch appends a `.tlscpy`/`.tls` section and writes the loader's TLS directory to point at it, so it
    // must run AFTER any resource update — `BeginUpdateResourceW` (clone_resources / embed_metadata)
    // inserts/moves sections, which would shift the section's VA out from under the already-written TLS
    // directory pointers (the payload then reads a garbage TLS template → the crash above). So write
    // the RAW loader, do all resource work, THEN patch TLS on the finished-resources file on disk.
    let tls_name: &str = if stealth { ".tls\0\0\0\0" } else { ".tlscpy\0" };

    if single {
        // ONE file: loader + payload overlay + footer. Running it maps and executes the app in memory.
        // Write the loader by itself first, transplant resources, patch TLS, then append the payload.
        let out_exe = ensure_exe_ext(output);
        fs::write(&out_exe, &loader).with_context(|| format!("write {}", out_exe.display()))?;
        let kinds = res_clone::clone_resources(input, &out_exe)
            .unwrap_or_else(|e| { println!("[PZ1] warning: resource clone failed: {e}"); Vec::new() });
        if !kinds.is_empty() { println!("[PZ1] resources: {}", kinds.join(" + ")); }
        // Stamp version info / manifest onto the loader BEFORE the payload overlay is appended (the
        // Win32 resource update rewrites the image tail). Overrides any version/manifest just cloned.
        embed_metadata(&out_exe, vinfo, manifest, require_admin);
        // Patch payload TLS LAST (after all section-shifting resource updates), before the overlay.
        finalize_loader_tls(&out_exe, &exe, &info, tls_name)?;
        // lock/guard stubs (expire/embargo/hwid/trial/anti-debug/anti-vm/
        // anti-dump) chain onto the finished loader HERE - after every
        // loader-side rewrite, BEFORE the payload overlay is appended (the
        // footer is EOF-relative, so the loader must be final first)
        if let Some(hook) = loader_hook.as_deref_mut() {
            let cur = fs::read(&out_exe).with_context(|| format!("read {}", out_exe.display()))?;
            let locked = hook(cur)?;
            fs::write(&out_exe, &locked).with_context(|| format!("write {}", out_exe.display()))?;
            println!("[PZ1] lock/guard stubs applied to the loader");
        }
        let loader_size = fs::metadata(&out_exe)?.len();
        {
            let mut f = OpenOptions::new().append(true).open(&out_exe)
                .with_context(|| format!("append payload to {}", out_exe.display()))?;
            if stealth {
                // Low-entropy gap between the loader and the payload: varies the total size and
                // shifts the payload offset per build. The footer locates the payload from EOF,
                // so the gap is transparent to the loader.
                let gap = crate::obf_rng::rng().gen_range(0..=4096usize);
                if gap > 0 {
                    let mut pad = vec![0u8; gap];
                    for b in pad.iter_mut() { *b = crate::obf_rng::rng().gen_range(0..=16); }
                    f.write_all(&pad)?;
                }
                f.write_all(&payload)?;
                f.write_all(&(payload.len() as u64).to_le_bytes())?;
                f.write_all(&key.to_le_bytes())?;
            } else {
                f.write_all(&packed)?;
                f.write_all(&(packed.len() as u64).to_le_bytes())?;
                f.write_all(FOOTER_MAGIC)?;
            }
        }
        let final_size = fs::metadata(&out_exe)?.len();
        println!("[PZ1] self-contained exe : {} ({} bytes; app {:.2}% + {} bytes loader)",
                 out_exe.display(), final_size, pct, loader_size);
        println!("[PZ1] round-trip verified byte-exact. Runs in memory.");
        if let Some(wm) = watermark {
            embed_watermark(&out_exe, wm)?;
        }
        finalize_av_hardening(&out_exe)?;
    } else {
        // Stealth two-file: key-prefixed XOR payload; legacy: raw packed stream.
        if stealth {
            let mut f = fs::File::create(output).with_context(|| format!("write {}", output.display()))?;
            f.write_all(&key.to_le_bytes())?;
            f.write_all(&payload)?;
        } else {
            fs::write(output, &packed).with_context(|| format!("write {}", output.display()))?;
        }
        let loader_path = with_suffix(output, ".loader.exe");
        fs::write(&loader_path, &loader).with_context(|| format!("write {}", loader_path.display()))?;
        let kinds = res_clone::clone_resources(input, &loader_path)
            .unwrap_or_else(|e| { println!("[PZ1] warning: resource clone failed: {e}"); Vec::new() });
        if !kinds.is_empty() { println!("[PZ1] resources: {}", kinds.join(" + ")); }
        // Stamp version info / manifest onto the loader (the runnable file). Overrides any just cloned.
        embed_metadata(&loader_path, vinfo, manifest, require_admin);
        // Patch payload TLS LAST (after all section-shifting resource updates).
        finalize_loader_tls(&loader_path, &exe, &info, tls_name)?;
        let loader_size = fs::metadata(&loader_path)?.len();
        println!("[PZ1] payload : {} ({} bytes, {:.2}% of original)", output.display(), packed.len(), pct);
        println!("[PZ1] loader  : {} ({} bytes)", loader_path.display(), loader_size);
        println!("[PZ1] round-trip verified byte-exact. Keep both files together; runs in memory.");
        if let Some(wm) = watermark {
            embed_watermark(&loader_path, wm)?;
        }
        finalize_av_hardening(&loader_path)?;
    }
    Ok(())
}

/// Per-build XOR stream over the packed payload (mirrors the loader's `xor_crypt`).
/// True when `data` is a PZ1 self-extracting exe (loader + appended payload).
/// Two footers: plain [u64 len]["PZ1S"] and stealth [u64 len][u64 xor_key]
/// (validated by un-XORing the payload's PZ1R stream magic). Re-obfuscating
/// such a file buries the EOF-relative footer under new section/overlay data
/// (the loader then reports "no embedded payload"); re-compressing it packs
/// a loader whose own-file reads hit the OUTER archive and crashes. Both
/// callers refuse with guidance instead.
pub fn is_pz1_packed(data: &[u8]) -> bool {
    let fl = data.len();
    if fl < 16 { return false }
    let lo = fl.saturating_sub(32 * 1024 * 1024);
    // legacy: [u64 len]["PZ1S"] whose payload starts with the PZ1R magic;
    // backward tail scan (up to 32 MiB): plain EOF-4 checks missed bundles
    // with version/manifest resources appended after the footer (verified:
    // the obfuscator processed such a bundle and the output silently died)
    let mut p = fl;
    while p >= lo + 12 {
        if &data[p - 4..p] != b"PZ1S" { if p == lo + 12 { break } p -= 1; continue }
        let n = u64::from_le_bytes(data[p - 12..p - 4].try_into().unwrap()) as usize;
        if n >= 4 && n + 12 <= p {
            let start = p - 12 - n;
            if start >= 4 && &data[start..start + 4] == b"PZ1R" { return true }
        }
        if p == lo + 12 { break }
        p -= 1;
    }
    // stealth: [u64 len][u64 key] - validate via the post-XOR stream magic
    let mut p = fl;
    while p >= lo + 16 {
        let n = u64::from_le_bytes(data[p - 16..p - 8].try_into().unwrap()) as usize;
        if n < 4 || n + 16 > p { if p == lo + 16 { break } p -= 1; continue }
        let start = p - 16 - n;
        if start < 4 { continue }
        let key = u64::from_le_bytes(data[p - 8..p].try_into().unwrap());
        let kb = key.to_le_bytes();
        if (0..4).all(|i| data[start + i] ^ kb[i & 7] == b"PZ1R"[i]) { return true }
        if p == lo + 16 { break }
        p -= 1;
    }
    false
}

/// Bundle variant: [u64 mstart][u64 mlen]["PZ1B"] (legacy). Same tail-scan
/// rationale as is_pz1_packed (the bundle loader's footer sits under any
/// post-pack appended data too).
pub fn is_pz1_bundle(data: &[u8]) -> bool {
    let fl = data.len();
    if fl < 24 { return false }
    let lo = fl.saturating_sub(32 * 1024 * 1024);
    // legacy: magic-tagged
    let mut p = fl;
    while p >= lo + 20 {
        if &data[p - 4..p] != b"PZ1B" { if p == lo + 20 { break } p -= 1; continue }
        let ms = u64::from_le_bytes(data[p - 20..p - 12].try_into().unwrap()) as usize;
        let ml = u64::from_le_bytes(data[p - 12..p - 4].try_into().unwrap()) as usize;
        if ml >= 8 && ms.checked_add(ml).map_or(false, |e| e <= p - 20) {
            return true;
        }
        if p == lo + 20 { break }
        p -= 1;
    }
    // stealth: [u64 mstart][u64 mlen][u64 xor_key]; validate by fully parsing
    // the post-XOR manifest (entry names + offsets) - the header sanity alone
    // false-fired on the obfuscator's own image (an embedded loader blob
    // forms a plausible-looking candidate inside 13 MB of code)
    let mut p = fl;
    while p >= lo + 24 {
        let ms = u64::from_le_bytes(data[p - 24..p - 16].try_into().unwrap()) as usize;
        let ml = u64::from_le_bytes(data[p - 16..p - 8].try_into().unwrap()) as usize;
        if ml >= 8 && ms.checked_add(ml).map_or(false, |e| e <= p - 24) {
            let key = u64::from_le_bytes(data[p - 8..p].try_into().unwrap());
            let kb = key.to_le_bytes();
            let dec = |i: usize| data[i] ^ kb[i & 7];
            let count = u32::from_le_bytes([dec(ms), dec(ms + 1), dec(ms + 2), dec(ms + 3)]) as usize;
            let main_index = u32::from_le_bytes([dec(ms + 4), dec(ms + 5), dec(ms + 6), dec(ms + 7)]) as usize;
            if count >= 1 && count <= 4096 && main_index < count {
                // full manifest walk, new (footer-relative) format first, old
                // (absolute) format as fallback - both are live in the wild
                let mut ok = false;
                for rel_base in [Some(ms), None] {
                    let mut pos = ms + 8;
                    let mend = ms + ml;
                    let mut all = true;
                    for _ in 0..count {
                        if pos + 4 > mend { all = false; break }
                        let nl = u32::from_le_bytes([dec(pos), dec(pos + 1), dec(pos + 2), dec(pos + 3)]) as usize;
                        pos += 4;
                        if nl == 0 || nl > 512 || pos + nl + 16 > mend { all = false; break }
                        if !(0..nl).all(|k| { let c = dec(pos + k); c >= 0x20 && c < 0x7f }) { all = false; break }
                        pos += nl;
                        let off = u64::from_le_bytes((0..8).map(|k| dec(pos + k)).collect::<Vec<u8>>().try_into().unwrap());
                        let elen = u64::from_le_bytes((0..8).map(|k| dec(pos + 8 + k)).collect::<Vec<u8>>().try_into().unwrap());
                        pos += 16;
                        let abs_end = match rel_base {
                            Some(base) => base as u64 + off + elen,
                            None => off + elen,
                        };
                        if abs_end > (p - 24) as u64 { all = false; break }
                    }
                    if all && pos == mend { ok = true; break }
                }
                if ok { return true }
            }
        }
        if p == lo + 24 { break }
        p -= 1;
    }
    false
}

fn xor_crypt(buf: &mut [u8], key: u64) {
    let kb = key.to_le_bytes();
    for (i, b) in buf.iter_mut().enumerate() {
        *b ^= kb[i & 7];
    }
}

/// Loader polymorphism for --stealth: rewrite INT3/NOP padding in the loader's executable
/// sections with random fake code / opaque predicates and randomize the COFF timestamp, so
/// the embedded loader template leaves no byte signature across compressed outputs.
/// Returns the number of padding bytes rewritten.
fn polymorph_loader(loader: &mut Vec<u8>) -> usize {
    use crate::advanced_obfuscator::PEFile;
    let taken = std::mem::take(loader);
    let mut pe = match PEFile::parse(taken) {
        Ok(p) => p,
        Err(_) => return 0,
    };
    let n = crate::native_shield::obfuscate_padding(&mut pe, 4);
    // COFF TimeDateStamp sits at pe_header_offset + 4 (COFF) + 4. Plausible recent-past date.
    let now = if crate::obf_rng::is_seeded() {
        1_700_000_000u32 // fixed base keeps --seed output reproducible
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as u32).unwrap_or(1_700_000_000)
    };
    let ts = crate::obf_rng::rng().gen_range(1_577_836_800u32..=now.max(1_577_836_800));
    let off = pe.pe_header_offset + 8;
    if off + 4 <= pe.data.len() {
        pe.data[off..off + 4].copy_from_slice(&ts.to_le_bytes());
    }
    *loader = pe.data;
    n
}

/// Apply the payload-TLS template patch to a loader file ON DISK. Must run AFTER any resource update
/// (BeginUpdateResourceW inserts/moves sections, which would otherwise leave the loader's TLS
/// directory pointing at the pre-shift `.tlscpy` VA — the payload then reads a garbage TLS template
/// and Rust aborts with "fatal runtime error: something is badly broken"). Run BEFORE the overlay is
/// appended (patch_loader_tls parses the loader PE and appends a section).
fn finalize_loader_tls(path: &Path, payload: &[u8], info: &pz1::PeInfo, sec_name: &str) -> Result<()> {
    let mut bytes = fs::read(path).with_context(|| format!("read back {}", path.display()))?;
    patch_loader_tls(&mut bytes, payload, info, sec_name)?;
    fs::write(path, &bytes).with_context(|| format!("rewrite {}", path.display()))?;
    Ok(())
}

/// Embed version info / manifest into a written loader file. Warn (don't abort) on failure; the
/// PE checksum is refreshed later by `finalize_av_hardening`.
fn embed_metadata(path: &Path, vinfo: &VersionFields, manifest: bool, require_admin: bool) {
    match version_info::embed(path, vinfo, manifest, require_admin) {
        Ok(kinds) if !kinds.is_empty() => println!("[PZ1] embedded metadata: {}", kinds.join(" + ")),
        Ok(_) => {}
        Err(e) => println!("[PZ1] warning: version-info embed failed: {e}"),
    }
}

/// Append a recoverable watermark to a runnable output (before the checksum
/// is refreshed so the stamped bytes are covered by it).
fn embed_watermark(path: &Path, wm: &str) -> Result<()> {
    let mut d = fs::read(path).with_context(|| format!("read back {}", path.display()))?;
    crate::watermark::embed_binary(&mut d, wm);
    fs::write(path, &d).with_context(|| format!("rewrite {}", path.display()))?;
    println!("[PZ1] watermark: {wm}");
    Ok(())
}

/// Strip any Authenticode certificate table and refresh the PE checksum on a written output.
/// A modified file advertising an invalidated certificate is reported as "corrupted" by
/// Windows and weighted heavily by AV engines; a stale checksum is a cheap tamper flag.
fn finalize_av_hardening(path: &Path) -> Result<()> {
    let mut data = fs::read(path).with_context(|| format!("read back {}", path.display()))?;
    let mut changed = false;
    if av_hardening::strip_certificate(&mut data).unwrap_or(false) {
        println!("[PZ1] stripped Authenticode certificate (modifications invalidate it)");
        println!("[PZ1] re-sign the output with signtool to restore a valid signature");
        changed = true;
    }
    if av_hardening::recompute_checksum(&mut data).unwrap_or(false) {
        changed = true;
    }
    if changed {
        fs::write(path, &data).with_context(|| format!("rewrite {}", path.display()))?;
    }
    Ok(())
}

/// Note when Avast (or AVG, same engine) is installed. Its driver injects aswhook.dll into every
/// process at creation — that injection itself is harmless. The old per-thread-start tax
/// (~190 ms) was NOT caused by this injection but by the loader's TLS directory having a NULL
/// AddressOfCallBacks field (see PZ1_COMPRESS.md, "Antivirus interaction"); that was fixed in
/// patch_loader_tls by keeping the field non-zero and emptying the callback array instead.
fn warn_if_avast_hooks() {
    let markers = [
        ("C:\\Program Files\\Avast Software\\Avast\\aswhook.dll", "Avast"),
        ("C:\\Program Files (x86)\\Avast Software\\Avast\\aswhook.dll", "Avast"),
        ("C:\\Program Files\\AVG\\Antivirus\\aswhook.dll", "AVG"), // same engine as Avast
    ];
    for (path, name) in markers {
        if Path::new(path).exists() {
            println!("[PZ1] note: {name} is installed ({path}).", );
            println!("[PZ1] Its aswhook.dll is injected into packed processes, but the previous");
            println!("[PZ1] thread-start slowdown is FIXED (TLS AddressOfCallBacks fix) — no");
            println!("[PZ1] exclusion should be needed. If you still see stutter, file a bug.");
        }
    }
}

fn select_loader(info: &pz1::PeInfo) -> &'static [u8] {    let x86 = info.machine == IMAGE_FILE_MACHINE_I386;
    let gui = info.subsystem == IMAGE_SUBSYSTEM_WINDOWS_GUI;
    match (x86, gui) {
        (true, true) => LOADER_X86_GUI,
        (true, false) => LOADER_X86_CONSOLE,
        (false, true) => LOADER_X64_GUI,
        (false, false) => LOADER_X64_CONSOLE,
    }
}

fn ensure_exe_ext(p: &Path) -> PathBuf {
    if p.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")) == Some(true) {
        p.to_path_buf()
    } else {
        p.with_extension("exe")
    }
}

/// "<output>" -> "<output><suffix>" on the FULL file name (not the stem), so the loader can strip
/// ".loader.exe" from its own name and land back on the payload path exactly.
fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let name = p.file_name().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    p.with_file_name(format!("{}{}", name, suffix))
}

// -------------------------------------------------------------------------------------------------
// Loader TLS-template patching: make the Windows loader treat the payload's .tls raw data as the
// loader's own static TLS template.  Then every new thread gets a TLS block whose layout matches the
// payload, and the loader's runtime reads the same slot index from the loader's _tls_index variable.
// -------------------------------------------------------------------------------------------------

fn patch_loader_tls(loader: &mut Vec<u8>, payload: &[u8], payload_info: &pz1::PeInfo,
                    sec_name: &str) -> Result<()> {
    let loader_info = pz1::PeInfo::parse(loader).ok_or_else(|| anyhow::anyhow!("loader is not a valid PE"))?;
    if loader_info.pe32 != payload_info.pe32 || loader_info.machine != payload_info.machine {
        anyhow::bail!("loader/payload architecture mismatch");
    }
    let payload_tls = match payload_info.dir(IMAGE_DIRECTORY_ENTRY_TLS) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => return Ok(()), // payload has no static TLS -> nothing to patch
    };
    let loader_tls = match loader_info.dir(IMAGE_DIRECTORY_ENTRY_TLS) {
        Some(d) if d.0 != 0 && d.1 > 0 => d,
        _ => anyhow::bail!("loader has no TLS directory, cannot patch"),
    };

    // 1. Read the payload's TLS directory and locate its raw template bytes.
    let payload_tls_dir_off = rva_to_file_offset(payload_tls.0, &payload_info.sections)
        .ok_or_else(|| anyhow::anyhow!("payload TLS directory outside sections"))?;
    let pdir = &payload[payload_tls_dir_off..payload_tls_dir_off + payload_tls.1 as usize];

    let (p_start_raw, p_end_raw, p_zero_fill) = if payload_info.pe32 {
        (read_u32(pdir, 0) as u64, read_u32(pdir, 4) as u64, read_u32(pdir, 16))
    } else {
        (read_u64(pdir, 0), read_u64(pdir, 8), read_u32(pdir, 32))
    };
    let raw_size = (p_end_raw.wrapping_sub(p_start_raw)) as usize;
    let zero_fill = p_zero_fill as usize;
    let total_tls_size = raw_size + zero_fill;
    if total_tls_size == 0 {
        return Ok(());
    }
    let p_start_rva = p_start_raw.wrapping_sub(payload_info.image_base) as u32;
    let p_raw_off = rva_to_file_offset(p_start_rva, &payload_info.sections)
        .ok_or_else(|| anyhow::anyhow!("payload TLS raw data outside sections"))?;
    if p_raw_off + raw_size > payload.len() {
        anyhow::bail!("payload TLS raw data runs past file");
    }
    let payload_tls_raw = &payload[p_raw_off..p_raw_off + raw_size];

    // 2. Parse loader headers.
    let pe = read_u32(loader, 0x3C) as usize;
    if loader.get(pe..pe + 4) != Some(b"PE\0\0") {
        anyhow::bail!("loader missing PE signature");
    }
    let opt = pe + 24;
    let opt_size = read_u16(loader, pe + 20) as usize;
    let section_table = opt + opt_size;
    let nsec = read_u16(loader, pe + 6) as usize;
    let section_align = read_u32(loader, opt + 0x20) as usize;
    let file_align = read_u32(loader, opt + 0x24) as usize;
    let size_of_image_off = opt + 0x38;
    let size_of_headers = read_u32(loader, opt + 0x3C) as usize;

    // 3. Find a place for the new TLS-template section after the last existing section.
    let (last_va_end, last_raw_end) = loader_info.sections.iter().fold((0usize, 0usize), |(ve, re), s| {
        let ve2 = (s.virtual_address as usize) + (s.virtual_size.max(s.raw_size) as usize);
        let re2 = (s.raw_ptr as usize) + (s.raw_size as usize);
        (ve.max(ve2), re.max(re2))
    });
    let new_va = align_up(last_va_end, section_align);
    let new_raw_off = align_up(last_raw_end, file_align) as u32;
    let new_raw_size = align_up(raw_size, file_align) as u32;

    // 4. Add the new section header.
    if section_table + (nsec + 1) * 40 > size_of_headers {
        anyhow::bail!("no room in loader PE header for an extra TLS section");
    }
    let header_off = section_table + nsec * 40;
    let name_bytes = sec_name.as_bytes();
    let mut name_buf = [0u8; 8];
    name_buf[..name_bytes.len().min(8)].copy_from_slice(&name_bytes[..name_bytes.len().min(8)]);
    loader[header_off..header_off + 8].copy_from_slice(&name_buf);
    write_u32(loader, header_off + 8, total_tls_size as u32); // VirtualSize
    write_u32(loader, header_off + 12, new_va as u32);         // VirtualAddress
    write_u32(loader, header_off + 16, new_raw_size);           // SizeOfRawData
    write_u32(loader, header_off + 20, new_raw_off);            // PointerToRawData
    write_u32(loader, header_off + 24, 0);                      // PointerToRelocations
    write_u32(loader, header_off + 28, 0);                      // PointerToLineNumbers
    write_u16(loader, header_off + 32, 0);                     // NumberOfRelocations
    write_u16(loader, header_off + 34, 0);                     // NumberOfLineNumbers
    write_u32(loader, header_off + 36, IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ);
    write_u16(loader, pe + 6, (nsec + 1) as u16);

    // 5. Write the raw TLS template bytes into the new section slot (zero-fill region stays zero
    //    from the resize). New threads started by the payload get this template at the loader's
    //    TLS slot, so static TLS variables keep their initial values off the main thread too.
    let write_end = new_raw_off as usize + new_raw_size as usize;
    if loader.len() < write_end {
        loader.resize(write_end, 0);
    }
    loader[new_raw_off as usize..new_raw_off as usize + raw_size].copy_from_slice(payload_tls_raw);

    // 6. Update loader SizeOfImage.
    let new_size_of_image = align_up(new_va + total_tls_size, section_align) as u32;
    write_u32(loader, size_of_image_off, new_size_of_image);

    // 7. Rewrite the loader's TLS directory to point at the new template.
    //    AddressOfIndex is left untouched (Windows writes the slot index there; the loader reads it).
    //    AddressOfCallBacks: the FIELD must stay non-zero — a NULL field is exactly what triggers
    //    Avast's per-thread deep scan (~190 ms per thread start; measured 2026-09-27: the tax
    //    follows AddressOfCallBacks==0 alone — start/end/zero-fill changes are all fast). To keep
    //    the original "no callbacks run over the payload TLS layout" semantics robustly (whatever
    //    the linker put in the array), truncate the ARRAY to empty by zeroing its first entry.
    let loader_tls_dir_off = rva_to_file_offset(loader_tls.0, &loader_info.sections)
        .ok_or_else(|| anyhow::anyhow!("loader TLS directory outside sections"))?;
    let new_start_va = loader_info.image_base + new_va as u64;
    let new_end_va = new_start_va + raw_size as u64;
    if payload_info.pe32 {
        let cb_rva = (read_u32(loader, loader_tls_dir_off + 12) as u64)
            .checked_sub(loader_info.image_base)
            .ok_or_else(|| anyhow::anyhow!("TLS callbacks VA below image base"))? as u32;
        let cb_off = rva_to_file_offset(cb_rva, &loader_info.sections)
            .ok_or_else(|| anyhow::anyhow!("TLS callback array outside sections"))?;
        write_u32(loader, cb_off, 0); // empty array: no callbacks run
        write_u32(loader, loader_tls_dir_off + 0, new_start_va as u32);
        write_u32(loader, loader_tls_dir_off + 4, new_end_va as u32);
        write_u32(loader, loader_tls_dir_off + 16, p_zero_fill);
    } else {
        let cb_rva = read_u64(loader, loader_tls_dir_off + 24)
            .checked_sub(loader_info.image_base)
            .ok_or_else(|| anyhow::anyhow!("TLS callbacks VA below image base"))? as u32;
        let cb_off = rva_to_file_offset(cb_rva, &loader_info.sections)
            .ok_or_else(|| anyhow::anyhow!("TLS callback array outside sections"))?;
        write_u64(loader, cb_off, 0); // empty array: no callbacks run
        write_u64(loader, loader_tls_dir_off + 0, new_start_va);
        write_u64(loader, loader_tls_dir_off + 8, new_end_va);
        write_u32(loader, loader_tls_dir_off + 32, p_zero_fill);
    }

    Ok(())
}

fn rva_to_file_offset(rva: u32, sections: &[pz1::PeSection]) -> Option<usize> {
    for s in sections {
        let start = s.virtual_address;
        let end = s.virtual_address + s.virtual_size.max(s.raw_size);
        if rva >= start && rva < end {
            return Some((s.raw_ptr + (rva - start)) as usize);
        }
    }
    None
}

fn align_up(v: usize, align: usize) -> usize {
    if align == 0 { return v; }
    (v + align - 1) & !(align - 1)
}

fn read_u16(b: &[u8], off: usize) -> u16 { u16::from_le_bytes(b[off..off + 2].try_into().unwrap()) }
fn read_u32(b: &[u8], off: usize) -> u32 { u32::from_le_bytes(b[off..off + 4].try_into().unwrap()) }
fn read_u64(b: &[u8], off: usize) -> u64 { u64::from_le_bytes(b[off..off + 8].try_into().unwrap()) }
fn write_u16(b: &mut [u8], off: usize, v: u16) { b[off..off + 2].copy_from_slice(&v.to_le_bytes()); }
fn write_u32(b: &mut [u8], off: usize, v: u32) { b[off..off + 4].copy_from_slice(&v.to_le_bytes()); }
fn write_u64(b: &mut [u8], off: usize, v: u64) { b[off..off + 8].copy_from_slice(&v.to_le_bytes()); }

/// `-c --bundle`: pack several files into ONE self-contained exe. Layout:
/// legacy  : [bundle loader][manifest][payloads][u64 manifest_start][u64 manifest_len]["PZ1B"]
/// stealth : [bundle loader][XOR(manifest+payloads)][u64 mstart][u64 mlen][u64 xor_key]
/// At runtime the loader extracts every file into a fresh %TEMP% directory and
/// launches the `--main-entry` file with that directory as its working directory.
pub fn run_bundle(inputs: &[PathBuf], main_name: &str, output: &Path, dedup: bool, level: i32,
                  algo: pz1::Algo, vinfo: &VersionFields, embed_manifest: bool,
                  require_admin: bool, stealth: bool, watermark: Option<&str>) -> Result<()> {
    anyhow::ensure!(inputs.len() >= 2, "--bundle packs two or more files ({})", inputs.len());
    let mut names: Vec<String> = Vec::new();
    for i in inputs {
        let n = i.file_name().and_then(|s| s.to_str())
            .ok_or_else(|| anyhow::anyhow!("input {} has no file name", i.display()))?;
        anyhow::ensure!(!names.iter().any(|x| x == n), "duplicate file name '{}'", n);
        names.push(n.to_string());
    }
    let main_index = names.iter().position(|n| n.eq_ignore_ascii_case(main_name))
        .ok_or_else(|| anyhow::anyhow!("--main-entry '{}' is not one of the input files [{}]",
                                       main_name, names.join(", ")))?;

    // compress + round-trip verify every payload up front
    let mut payloads: Vec<Vec<u8>> = Vec::new();
    for (i, p) in inputs.iter().enumerate() {
        let exe = fs::read(p).with_context(|| format!("read {}", p.display()))?;
        let packed = pz1::compress(&exe, dedup, level, algo);
        anyhow::ensure!(pz1::decompress(&packed) == exe, "internal error: PZ1 round-trip mismatch on {}", p.display());
        println!("[PZ1B] [{}] {} -> {} bytes ({:.1}%)", i + 1, names[i], packed.len(),
                 100.0 * packed.len() as f64 / exe.len().max(1) as f64);
        payloads.push(packed);
    }

    // manifest: u32 count, u32 main_index, then per file u32 name_len, name, u64 off, u64 len.
    // Entry offsets are relative to the MANIFEST START, and the footer stores
    // the manifest's distance BEHIND the footer (mback) - both shift-invariant,
    // so post-pack appends/inserts (obfuscator stub sections, Authenticode,
    // overlay junk) cannot orphan the payloads (verified by obfuscating
    // bundles with the full stub-layer set; loaders fall back to the old
    // absolute format for pre-change bundles).
    let build_manifest = || -> Vec<u8> {
        let mut m = Vec::new();
        m.extend_from_slice(&(inputs.len() as u32).to_le_bytes());
        m.extend_from_slice(&(main_index as u32).to_le_bytes());
        let mlen = 8 + names.iter().map(|n| 4 + n.len() + 16).sum::<usize>() as u64;
        let mut cur = mlen; // relative to manifest start
        for (n, p) in names.iter().zip(payloads.iter()) {
            m.extend_from_slice(&(n.len() as u32).to_le_bytes());
            m.extend_from_slice(n.as_bytes());
            m.extend_from_slice(&cur.to_le_bytes());
            m.extend_from_slice(&(p.len() as u64).to_le_bytes());
            cur += p.len() as u64;
        }
        m
    };

    let out_exe = ensure_exe_ext(output);
    let mut loader = BUNDLE_LOADER.to_vec();
    if stealth {
        let n = polymorph_loader(&mut loader);
        println!("[PZ1B] stealth: loader polymorphism ({} padding bytes)", n);
    }
    fs::write(&out_exe, &loader).with_context(|| format!("write {}", out_exe.display()))?;
    // resources/metadata from the MAIN ENTRY (the app's icon/version travel with the bundle)
    let main_input = &inputs[main_index];
    let kinds = res_clone::clone_resources(main_input, &out_exe)
        .unwrap_or_else(|e| { println!("[PZ1B] warning: resource clone failed: {e}"); Vec::new() });
    if !kinds.is_empty() { println!("[PZ1B] resources: {}", kinds.join(" + ")); }
    embed_metadata(&out_exe, vinfo, embed_manifest, require_admin);
    // watermark rides INSIDE the loader region: the bundle footer lives at
    // EOF, so a trailing append would orphan it.
    if let Some(wm) = watermark {
        embed_watermark(&out_exe, wm)?;
    }
    finalize_av_hardening(&out_exe)?;

    // Stealth: random per-build XOR key over the whole manifest+payload region; the footer
    // becomes [u64 mstart][u64 mlen][u64 xor_key] — no ASCII marker (the loader validates
    // the exact region fit plus a post-decrypt manifest sanity parse).
    let key: u64 = if stealth { crate::obf_rng::rng().gen() } else { 0 };

    // append manifest + payloads (+XOR) + footer. Footer field 1 is mback =
    // distance from the footer start back to the manifest (shift-invariant).
    let mstart = fs::metadata(&out_exe)?.len();
    let manifest = build_manifest();
    let footer_pos = mstart + manifest.len() as u64 + payloads.iter().map(|p| p.len() as u64).sum::<u64>();
    let mback = footer_pos - mstart;
    {
        let mut f = OpenOptions::new().append(true).open(&out_exe)?;
        let mut region = manifest.clone();
        for p in &payloads { region.extend_from_slice(p); }
        if stealth {
            let mut region = region;
            xor_crypt(&mut region, key);
            f.write_all(&region)?;
        } else {
            f.write_all(&region)?;
        }
        f.write_all(&mback.to_le_bytes())?;
        f.write_all(&(manifest.len() as u64).to_le_bytes())?;
        if stealth {
            f.write_all(&key.to_le_bytes())?;
        } else {
            f.write_all(BUNDLE_MAGIC)?;
        }
    }

    // verify the written bundle end-to-end (new format: footer field 1 is
    // mback = manifest distance behind the footer; entry offsets are relative
    // to the manifest start)
    let check = fs::read(&out_exe)?;
    let fl = check.len();
    let footer_len = if stealth { 24usize } else { 20usize };
    anyhow::ensure!(fl >= footer_len, "bundle too small");
    let mback = u64::from_le_bytes(check[fl - footer_len..fl - footer_len + 8].try_into().unwrap()) as usize;
    let cmlen = u64::from_le_bytes(check[fl - footer_len + 8..fl - footer_len + 16].try_into().unwrap()) as usize;
    let footer_pos = fl - footer_len;
    anyhow::ensure!(mback <= footer_pos && cmlen >= 8 && mback >= cmlen,
                    "bundle manifest outside region");
    let cstart = footer_pos - mback;
    let mut check = check;
    if stealth {
        let kb = key.to_le_bytes();
        for (i, b) in check[cstart..footer_pos].iter_mut().enumerate() {
            *b ^= kb[i & 7];
        }
    } else {
        anyhow::ensure!(&check[fl - 4..] == BUNDLE_MAGIC, "bundle footer missing");
    }
    let m = &check[cstart..cstart + manifest.len()];
    anyhow::ensure!(m == manifest.as_slice(), "bundle manifest mismatch");
    let mut pos = 8usize;
    for (i, n) in names.iter().enumerate() {
        let nl = u32::from_le_bytes(m[pos..pos + 4].try_into().unwrap()) as usize; pos += 4;
        anyhow::ensure!(&m[pos..pos + nl] == n.as_bytes(), "bundle name mismatch"); pos += nl;
        let off = u64::from_le_bytes(m[pos..pos + 8].try_into().unwrap()) as usize; pos += 8;
        let len = u64::from_le_bytes(m[pos..pos + 8].try_into().unwrap()) as usize; pos += 8;
        let abs = cstart + off;
        anyhow::ensure!(abs + len <= footer_pos, "bundle payload outside region");
        anyhow::ensure!(pz1::decompress(&check[abs..abs + len]) == fs::read(&inputs[i])?,
                        "bundle payload {} mismatch", n);
    }
    println!("[PZ1B] bundle : {} ({} files, main '{}', {} bytes). Extracts to a temp dir and runs '{}' on launch.",
             out_exe.display(), inputs.len(), names[main_index], fl, names[main_index]);
    Ok(())
}
