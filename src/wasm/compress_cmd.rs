//! `-c` compress command. Two output shapes:
//!  * default : two files — <output> = WZ1 payload, <output>.loader.wasm = decompressor (+ glue .js).
//!  * --single: ONE self-contained <output>.wasm = the loader with the compressed payload embedded as a
//!              custom section ("wz1"); it decompresses itself. (+ glue .js showing transparent usage.)
//!
//! A .wz1 payload is NOT a runnable module — it must be decompressed first. The loader wasm does that in
//! ~0.1s; the generated glue reduces "usage" to a single call that returns the ORIGINAL module instance.

use anyhow::{Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

use super::wz1;

/// Prebuilt loader wasm (from wz1_loader/, shares src/wz1.rs). Rebuild with build_loader.bat.
static LOADER_WASM: &[u8] = include_bytes!("../../assets/wz1_loader.wasm");
const PAYLOAD_SECTION: &str = "wz1";

thread_local! {
    static EXPIRE_MS: std::cell::RefCell<Option<u64>> = std::cell::RefCell::new(None);
    static TAMPER_FNV: std::cell::RefCell<Option<u32>> = std::cell::RefCell::new(None);
    static SERIAL_SEED: std::cell::RefCell<Option<u32>> = std::cell::RefCell::new(None);
    static PWD_DIGEST: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);
}

/// --serial-secret / --password for the compressed-wasm glue: the same
/// prompt-based gates the JS pipeline emits (Node reads fd 0, browsers use
/// prompt(); workers skip, fail-open).
fn lock_gates_js() -> String {
    let (seed, pwd) = (SERIAL_SEED.with(|s| *s.borrow()), PWD_DIGEST.with(|p| p.borrow().clone()));
    if seed.is_none() && pwd.is_none() { return String::new() }
    let mut g = String::new();
    g.push_str("(function(){\n");
    g.push_str("var _isN=typeof process!=='undefined'&&process.versions&&process.versions.node;\n");
    g.push_str("var _die=function(){if(_isN){process.exit(1);}throw new Error('denied');};\n");
    g.push_str("var _rl=null;\n");
    g.push_str("if(_isN){_rl=function(pr){process.stdout.write(pr);var b=Buffer.alloc(1);var s='';for(;;){var n;try{n=require('fs').readSync(0,b,0,1,null);}catch(e){if(e.code==='EAGAIN')continue;break;}if(!n)break;var c=b.toString();if(c==='\\n')break;if(c!=='\\r')s+=c;if(s.length>256)break;}return s;};}\n");
    g.push_str("else if(typeof prompt==='function'){_rl=function(pr){var r=prompt(pr);return r===null?'':r;};}\n");
    g.push_str("else{return;}\n");
    if let Some(useed) = seed {
        g.push_str(&format!(
            "var _s=_rl('Enter serial: ').trim().toUpperCase();var _ok=false;\
if(_s.length===17&&_s[8]==='-'){{var _a={useed};for(var _i=0;_i<8;_i++){{_a=(_a*31+_s.charCodeAt(_i))>>>0;}}if(('00000000'+_a.toString(16).toUpperCase()).slice(-8)===_s.slice(9))_ok=true;}}\
if(!_ok)_die();\n"));
    }
    if let Some(dig) = pwd {
        g.push_str("function _sha1(s){var m=unescape(encodeURIComponent(s)),l=m.length,H=[0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0],w=new Array(80),ml=l*8,i,t;");
        g.push_str("m+=String.fromCharCode(0x80);while(m.length%64!=56)m+=String.fromCharCode(0);");
        g.push_str("m+=String.fromCharCode(0,0,0,0,(ml>>>24)&255,(ml>>>16)&255,(ml>>>8)&255,ml&255);");
        g.push_str("for(var blk=0;blk<m.length;blk+=64){for(t=0;t<16;t++)w[t]=(m.charCodeAt(blk+t*4)<<24)|(m.charCodeAt(blk+t*4+1)<<16)|(m.charCodeAt(blk+t*4+2)<<8)|m.charCodeAt(blk+t*4+3);");
        g.push_str("for(t=16;t<80;t++){var x=w[t-3]^w[t-8]^w[t-14]^w[t-16];w[t]=(x<<1)|(x>>>31);}");
        g.push_str("var a=H[0],b=H[1],c=H[2],d=H[3],e=H[4];");
        g.push_str("for(t=0;t<80;t++){var f,k;if(t<20){f=(b&c)|(~b&d);k=0x5A827999;}else if(t<40){f=b^c^d;k=0x6ED9EBA1;}else if(t<60){f=(b&c)|(b&d)|(c&d);k=0x8F1BBCDC;}else{f=b^c^d;k=0xCA62C1D6;}");
        g.push_str("var tmp=((((a<<5)|(a>>>27))+f+e+k+w[t])|0);e=d;d=c;c=(b<<30)|(b>>>2);b=a;a=tmp;}");
        g.push_str("H[0]=(H[0]+a)|0;H[1]=(H[1]+b)|0;H[2]=(H[2]+c)|0;H[3]=(H[3]+d)|0;H[4]=(H[4]+e)|0;}");
        g.push_str("var out='';for(i=0;i<5;i++){var hh=(H[i]>>>0).toString(16);while(hh.length<8)hh='0'+hh;out+=hh;}return out.toUpperCase();}\n");
        g.push_str(&format!(
            "var _pw=_rl('Enter password: ');\
if(_sha1(_pw)!=='{dig}')_die();\n"));
    }
    g.push_str("})();\n");
    g
}

/// --anti-tamper / --self-defending for the compressed-wasm route: FNV-1a-32
/// of the packed payload, verified in the glue before decompression.
fn tamper_guard_js() -> String {
    TAMPER_FNV.with(|t| match *t.borrow() {
        Some(h) => format!(
            "function _wz1Verify(b){{var h=0x811c9dc5;for(var i=0;i<b.length;i++){{h^=b[i];h=Math.imul(h,0x01000193)>>>0;}}if(h!==0x{h:08x})throw new Error('tampered payload');}}\n",
            h = h),
        None => String::new(),
    })
}

/// --expire-date guard for the generated glue (browser/Node both have
/// Date.now, so the compressed-wasm route gains the distribution lock even
/// though a bare .wasm module has no time source).
fn expire_guard_js() -> String {
    EXPIRE_MS.with(|e| match *e.borrow() {
        Some(ms) => format!("if(Date.now()>{ms}){{throw new Error('expired');}}\n"),
        None => String::new(),
    })
}

pub fn run(input: &Path, output: &Path, single: bool, dedup: bool, quiet: bool, expire_ms: Option<u64>, tamper: bool,
           serial_seed: Option<i32>, password_digest: Option<String>) -> Result<()> {
    EXPIRE_MS.with(|e| *e.borrow_mut() = expire_ms);
    SERIAL_SEED.with(|s| *s.borrow_mut() = serial_seed.map(|v| v as u32));
    PWD_DIGEST.with(|p| *p.borrow_mut() = password_digest);
    let wasm = fs::read(input).with_context(|| format!("read {}", input.display()))?;
    if wasm.len() < 8 || &wasm[0..4] != b"\0asm" {
        anyhow::bail!("input is not a .wasm module (bad magic)");
    }
    if !quiet { println!("[WZ1] compressing {} ({} bytes){}...", input.display(), wasm.len(),
                          if dedup {""} else {" (dedup off)"}); }

    let packed = wz1::compress(&wasm, dedup);
    if wz1::decompress(&packed) != wasm { anyhow::bail!("internal error: WZ1 round-trip mismatch"); }
    if tamper {
        let mut h: u32 = 0x811c_9dc5;
        for &b in &packed { h ^= b as u32; h = h.wrapping_mul(0x0100_0193); }
        TAMPER_FNV.with(|t| *t.borrow_mut() = Some(h));
    }

    let pct = 100.0 * packed.len() as f64 / wasm.len() as f64;
    // wasm-bindgen module? (foo_bg.wasm with a sibling foo.js glue) — then the
    // generated loader is a DROP-IN for the glue's init(): it decompresses the
    // container and hands the original bytes to the glue, re-exporting the
    // glue's whole API (same pattern as a hand-written app.js loader).
    let bindgen_glue = bindgen_glue_path(input);
    if single {
        // ONE file: loader + payload custom section. Instantiating it runs the LOADER; the glue extracts
        // the payload from the same file, decompresses, and instantiates the original module.
        let self_wasm = append_custom_section(LOADER_WASM, PAYLOAD_SECTION, &packed);
        let out_wasm = ensure_wasm_ext(output);
        fs::write(&out_wasm, &self_wasm).with_context(|| format!("write {}", out_wasm.display()))?;
        let mut js = with_suffix(&out_wasm, ".js");
        let js_txt = match &bindgen_glue {
            Some(glue) => {
                let gname = copy_glue_beside(glue, &out_wasm)?;
                let loader_name = js.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if loader_name == gname {
                    // output named like the glue itself: keep both files distinct
                    js = with_suffix(&out_wasm, ".loader.js");
                }
                bindgen_loader_js(&out_wasm, &gname, None)
            }
            None => single_glue_js(&out_wasm),
        };
        fs::write(&js, js_txt).ok();
        if !quiet {
            println!("[WZ1] self-contained wasm : {} ({} bytes; app {:.2}% + loader)", out_wasm.display(), self_wasm.len(), pct);
            println!("[WZ1] usage glue          : {}{}", js.display(),
                if bindgen_glue.is_some() { " (wasm-bindgen drop-in: import init from this file)" } else { "" });
            println!("[WZ1] round-trip verified byte-exact.");
        }
    } else {
        fs::write(output, &packed).with_context(|| format!("write {}", output.display()))?;
        let loader_path = with_suffix(output, ".loader.wasm");
        fs::write(&loader_path, LOADER_WASM).with_context(|| format!("write {}", loader_path.display()))?;
        let mut js = with_suffix(output, ".loader.js");
        let js_txt = match &bindgen_glue {
            Some(glue) => {
                let gname = copy_glue_beside(glue, output)?;
                let loader_name = js.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                if loader_name == gname {
                    js = with_suffix(output, ".bindgen.js");
                }
                bindgen_loader_js(output, &gname, Some(&loader_path))
            }
            None => two_file_glue_js(output, &loader_path),
        };
        fs::write(&js, js_txt).ok();
        if !quiet {
            println!("[WZ1] payload : {} ({} bytes, {:.2}% of original)", output.display(), packed.len(), pct);
            println!("[WZ1] loader  : {} ({} bytes)", loader_path.display(), LOADER_WASM.len());
            println!("[WZ1] glue    : {}{}", js.display(),
                if bindgen_glue.is_some() { " (wasm-bindgen drop-in: import init from this file)" } else { "" });
            println!("[WZ1] round-trip verified byte-exact.");
        }
    }
    Ok(())
}

/// wasm-bindgen sibling glue for `foo_bg.wasm` -> `foo.js` (or `.mjs`) next to
/// the input. Only the `_bg` convention qualifies: we generate an
/// `import init from "./<glue>"`, which requires the wasm-bindgen default
/// export to exist.
fn bindgen_glue_path(input: &Path) -> Option<PathBuf> {
    let stem = input.file_stem()?.to_string_lossy().into_owned();
    let base = stem.strip_suffix("_bg")?;
    let dir = input.parent().unwrap_or_else(|| Path::new("."));
    for cand in [format!("{}.js", base), format!("{}.mjs", base)] {
        let p = dir.join(&cand);
        if p.is_file() { return Some(p); }
    }
    None
}

/// Copy the wasm-bindgen glue next to the compressed output (skipped when it
/// already lives there) and return its file name for the import specifier.
fn copy_glue_beside(glue: &Path, out_wasm: &Path) -> Result<String> {
    let gname = glue.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let gdst = out_wasm.parent().unwrap_or_else(|| Path::new(".")).join(&gname);
    let same = fs::canonicalize(glue).ok()
        == fs::canonicalize(&gdst).ok().filter(|_| gdst.exists());
    if !same {
        fs::copy(glue, &gdst).with_context(|| format!("copy glue to {}", gdst.display()))?;
    }
    Ok(gname)
}

/// Drop-in wasm-bindgen loader: decompress the WZ1 container, hand the
/// original module bytes to the glue's init(), re-export the glue API.
/// `loader_wasm` is Some for the two-file layout (separate decompressor
/// module), None for the self-contained single file.
fn bindgen_loader_js(out_wasm: &Path, glue_name: &str, loader_wasm: Option<&Path>) -> String {
    let guard = format!("{}{}{}", expire_guard_js(), tamper_guard_js(), lock_gates_js());
    let wn = out_wasm.file_name().unwrap().to_string_lossy();
    let stem = out_wasm.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let decompress_body = match loader_wasm {
        None => format!(r#"  const bytes = await _wz1Fetch(new URL('{wn}', import.meta.url));
  const payload = wz1ExtractSection(bytes, '{sec}');
  if (typeof _wz1Verify === "function") _wz1Verify(payload);
  const {{ instance: loader }} = await WebAssembly.instantiate(bytes, {{}}); // custom section ignored
  return _wz1RunLoader(loader, payload);"#, wn = wn, sec = PAYLOAD_SECTION),
        Some(lp) => {
            let ln = lp.file_name().unwrap().to_string_lossy();
            format!(r#"  const [loaderBytes, payload] = await Promise.all([
    _wz1Fetch(new URL('{ln}', import.meta.url)),
    _wz1Fetch(new URL('{wn}', import.meta.url)),
  ]);
  if (typeof _wz1Verify === "function") _wz1Verify(payload);
  const {{ instance: loader }} = await WebAssembly.instantiate(loaderBytes, {{}});
  return _wz1RunLoader(loader, payload);"#, wn = wn, ln = ln)
        }
    };
    format!(r#"{guard}// WZ1 compressed wasm + wasm-bindgen loader (generated by exe_obfuscator).
// Drop-in replacement for the wasm-bindgen glue: point your existing import at
// THIS file and everything else stays the same -
//   import init, {{ /* your exports */ }} from "./{stem}.js";
//   await init();            // fetches + decompresses the container, then boots
// The glue's named exports are re-exported here unchanged.
import init from "./{glue}";
export * from "./{glue}";

async function _wz1Fetch(url) {{
  if (typeof process !== "undefined" && process.versions && process.versions.node) {{
    const {{ readFile }} = await import("fs/promises");
    return new Uint8Array(await readFile(url));
  }}
  return new Uint8Array(await (await fetch(url)).arrayBuffer());
}}
function wz1ExtractSection(bytes, name) {{
  let p = 8; // skip  asm + version
  const uleb = () => {{ let r=0,s=0,b; do {{ b=bytes[p++]; r|=(b&0x7f)<<s; s+=7; }} while (b&0x80); return r>>>0; }};
  while (p < bytes.length) {{
    const id = bytes[p++], size = uleb(), end = p + size;
    if (id === 0) {{ const nlen = uleb(); const nm = new TextDecoder().decode(bytes.subarray(p, p+nlen)); p += nlen;
                     if (nm === name) return bytes.subarray(p, end); }}
    p = end;
  }}
  throw new Error("WZ1 payload section not found");
}}
function _wz1RunLoader(loader, payload) {{
  const {{ wz1_alloc, wz1_decompress, wz1_out_len, memory }} = loader.exports;
  const p = wz1_alloc(payload.length);
  new Uint8Array(memory.buffer, p, payload.length).set(payload);
  const outPtr = wz1_decompress(p, payload.length), outLen = wz1_out_len();
  // .slice() copies out before any later memory growth detaches the view.
  return new Uint8Array(memory.buffer, outPtr, outLen).slice();
}}
export async function decompressWz1() {{
{decompress_body}
}}
export default async function initCompressed(module_or_path) {{
  const bytes = module_or_path !== undefined ? module_or_path : await decompressWz1();
  try {{ return await init({{ module_or_path: bytes }}); }}
  catch (_) {{ return await init(bytes); }}
}}
"#, guard = guard, glue = glue_name, stem = stem, decompress_body = decompress_body)
}

// ---- wasm custom-section append (valid trailing section; ignored by WebAssembly.instantiate) ----
fn enc_uleb(mut v: u64, out: &mut Vec<u8>) {
    loop { let b = (v & 0x7f) as u8; v >>= 7; if v != 0 { out.push(b | 0x80); } else { out.push(b); break; } }
}
fn append_custom_section(module: &[u8], name: &str, data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    enc_uleb(name.len() as u64, &mut body);
    body.extend_from_slice(name.as_bytes());
    body.extend_from_slice(data);
    let mut out = module.to_vec();
    out.push(0); // custom section id
    enc_uleb(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    out
}

fn ensure_wasm_ext(p: &Path) -> PathBuf {
    if p.extension().and_then(|e| e.to_str()) == Some("wasm") { p.to_path_buf() } else { p.with_extension("wasm") }
}
fn with_suffix(p: &Path, suffix: &str) -> PathBuf {
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    p.with_file_name(format!("{}{}", stem, suffix))
}

fn two_file_glue_js(payload: &Path, loader: &Path) -> String {
    let tguard = format!("{}{}", tamper_guard_js(), lock_gates_js());
    let guard = expire_guard_js();
    let pn = payload.file_name().unwrap().to_string_lossy();
    let ln = loader.file_name().unwrap().to_string_lossy();
    format!(r#"{guard}{tguard}// WZ1 loader glue (two-file). fetch payload -> loader.decompress -> instantiate original.
export async function loadCompressedWasm(imports = {{}}) {{
  const [loaderBytes, payload] = await Promise.all([
    fetch('{ln}').then(r => r.arrayBuffer()),
    fetch('{pn}').then(r => r.arrayBuffer()),
  ]);
  return wz1Run(new Uint8Array(loaderBytes), new Uint8Array(payload), imports);
}}
export async function wz1Run(loaderBytes, payload, imports = {{}}) {{
  if(typeof _wz1Verify==='function')_wz1Verify(payload);
  const {{ instance: loader }} = await WebAssembly.instantiate(loaderBytes, {{}});
  const {{ wz1_alloc, wz1_decompress, wz1_out_len, memory }} = loader.exports;
  const p = wz1_alloc(payload.length);
  new Uint8Array(memory.buffer, p, payload.length).set(payload);
  const outPtr = wz1_decompress(p, payload.length), outLen = wz1_out_len();
  const wasmBytes = new Uint8Array(memory.buffer, outPtr, outLen).slice();
  return WebAssembly.instantiate(wasmBytes, imports); // {{ module, instance }} of the ORIGINAL wasm
}}
"#)
}

fn single_glue_js(out_wasm: &Path) -> String {
    let fn_ = out_wasm.file_name().unwrap().to_string_lossy();
    let guard = format!("{}{}{}", expire_guard_js(), tamper_guard_js(), lock_gates_js());
    format!(r#"{guard}// WZ1 self-contained glue. The single .wasm holds the loader + the compressed app (custom
// section "{sec}"). Instantiating the file runs the LOADER; we pull the payload out of the same bytes,
// let the loader decompress itself, then instantiate the ORIGINAL module. One call, one file.
function extractCustomSection(bytes, name) {{
  let p = 8; // skip \0asm + version
  const uleb = () => {{ let r=0,s=0,b; do {{ b=bytes[p++]; r|=(b&0x7f)<<s; s+=7; }} while (b&0x80); return r>>>0; }};
  while (p < bytes.length) {{
    const id = bytes[p++], size = uleb(), end = p + size;
    if (id === 0) {{ const nlen = uleb(); const nm = new TextDecoder().decode(bytes.subarray(p, p+nlen)); p += nlen;
                     if (nm === name) return bytes.subarray(p, end); }}
    p = end;
  }}
  throw new Error('WZ1 payload section not found');
}}
export async function load(imports = {{}}) {{
  const bytes = new Uint8Array(await fetch('{fn_}').then(r => r.arrayBuffer()));
  const payload = extractCustomSection(bytes, '{sec}');
  if(typeof _wz1Verify==='function')_wz1Verify(payload);
  const {{ instance: loader }} = await WebAssembly.instantiate(bytes, {{}}); // custom section is ignored here
  const {{ wz1_alloc, wz1_decompress, wz1_out_len, memory }} = loader.exports;
  const p = wz1_alloc(payload.length);
  new Uint8Array(memory.buffer, p, payload.length).set(payload);
  const outPtr = wz1_decompress(p, payload.length), outLen = wz1_out_len();
  const wasmBytes = new Uint8Array(memory.buffer, outPtr, outLen).slice();
  return WebAssembly.instantiate(wasmBytes, imports); // {{ module, instance }} of the ORIGINAL wasm
}}
"#, sec = PAYLOAD_SECTION, fn_ = fn_)
}
