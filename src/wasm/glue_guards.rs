//! JS guard emitters for the plain-obfuscate wasm path (ESM-safe).
//!
//! The compress path (compress_cmd.rs) has its own CJS-flavoured gates; these
//! are written for wasm-bindgen ESM glue: Node built-ins load through
//! top-level `await import(...)` (legal in every module that can contain the
//! bindgen `export` statements), browsers take the `fetch`/`localStorage`
//! branches, and workers/unknown hosts fail open where a check cannot run.
//!
//! Every guard is a statement sequence prepended to the carried glue (or
//! emitted as a standalone side-effect module for glue-less wasm), so a
//! failed check throws during module evaluation - before init() can run.

/// Node-only sync file read helper + fail helper, shared by the guards below.
fn prelude_head() -> &'static str {
    "// exe_obfuscator runtime guards (wasm)\n\
     const _g_node = typeof process !== 'undefined' && !!(process.versions && process.versions.node);\n\
     const _g_fs = _g_node ? await import('fs') : null;\n\
     const _g_die = (m) => { if (_g_node) { console.error(m); process.exit(1); } throw new Error(m); };\n"
}

/// --expire-date: refuse to run after the deadline (unix ms).
pub fn expire_guard(ms: u64) -> String {
    format!("if (Date.now() > {ms}) _g_die('This software has expired.');\n")
}

/// --not-before: refuse to run before the start date (unix ms).
pub fn not_before_guard(ms: u64) -> String {
    format!("if (Date.now() < {ms}) _g_die('This software is not yet valid.');\n")
}

/// --password: SHA-1 prompt gate (digest computed at protect time).
/// Requires `_g_rl` from serial_gate_setup().
pub fn password_gate(digest: &str) -> String {
    let mut g = String::new();
    g.push_str("function _g_sha1(s){var m=unescape(encodeURIComponent(s)),l=m.length,ml=l*8,H=[0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0],w=new Array(80),i,t;");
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
        "if (_g_rl) {{ const _pw = _g_rl('Enter password: '); if (_g_sha1(_pw) !== '{digest}') _g_die('Wrong password.'); }}\n"));
    g
}

/// --anti-tamper (whole-file): FNV-1a-32 of the FINAL wasm bytes, verified
/// against the file the host actually loads. Node verifies synchronously and
/// exits on mismatch; browsers verify asynchronously (best effort - the check
/// races init but a tampered file still kills the page's module graph).
pub fn tamper_guard(wasm_name: &str, fnv: u32) -> String {
    format!(
        "const _g_tamper = async () => {{\n\
         const _vf = async () => {{\n\
         if (_g_node) {{ return new Uint8Array(_g_fs.readFileSync(new URL('{wasm_name}', import.meta.url))); }}\n\
         return new Uint8Array(await (await fetch(new URL('{wasm_name}', import.meta.url))).arrayBuffer());\n\
         }};\n\
         try {{ const b = await _vf(); let h = 0x811c9dc5; for (let i = 0; i < b.length; i++) {{ h ^= b[i]; h = Math.imul(h, 0x01000193) >>> 0; }}\n\
         if (h !== 0x{fnv:08x}) _g_die('Tampered module.'); }} catch (e) {{ if (String(e).includes('Tampered')) throw e; }}\n\
         }};\n\
         if (_g_node) {{ await _g_tamper(); }} else {{ _g_tamper(); }}\n")
}

/// --anti-vm: conservative environment checks. Browser: webdriver/headless/
/// phantom artifacts. Node: no reliable signal without native calls, so the
/// check fails open there (documented).
pub fn antivm_guard() -> String {
    "if (typeof navigator !== 'undefined') {\n\
     if (navigator.webdriver) _g_die('Automated environment detected.');\n\
     const _ua = navigator.userAgent || '';\n\
     if (/HeadlessChrome|PhantomJS|SlimerJS/i.test(_ua)) _g_die('Headless environment detected.');\n\
     if (typeof window !== 'undefined' && (window.callPhantom || window._phantom || window.__phantomas)) _g_die('Automated environment detected.');\n\
     if (typeof document !== 'undefined' && document.documentElement && document.documentElement.getAttribute('webdriver')) _g_die('Automated environment detected.');\n\
     }\n"
        .to_string()
}

/// --trial-runs / --trial-days: usage counters. Node keeps a dotfile next to
/// the module; browsers use localStorage. First run stamps the start time.
pub fn trial_guard(runs: Option<u32>, days: Option<u32>, key: u32) -> String {
    let mut g = String::new();
    g.push_str(&format!("const _g_tk = 'wz1trial_{key:08x}';\n"));
    g.push_str(
        "let _g_ts = null;\n\
         try {\n\
         if (_g_node) {\n\
         const _p = new URL('.wxl_' + _g_tk, import.meta.url);\n\
         try { _g_ts = JSON.parse(_g_fs.readFileSync(_p, 'utf8')); } catch {}\n\
         if (!_g_ts) _g_ts = { n: 0, t0: Date.now() };\n\
         _g_ts.n += 1;\n\
         } else if (typeof localStorage !== 'undefined') {\n\
         try { _g_ts = JSON.parse(localStorage.getItem(_g_tk)); } catch {}\n\
         if (!_g_ts) _g_ts = { n: 0, t0: Date.now() };\n\
         _g_ts.n += 1;\n\
         }\n\
         } catch {}\n");
    if let Some(n) = runs {
        g.push_str(&format!("if (_g_ts && _g_ts.n > {n}) _g_die('Trial run limit reached.');\n"));
    }
    if let Some(d) = days {
        g.push_str(&format!(
            "if (_g_ts && Date.now() - _g_ts.t0 > {d} * 86400000) _g_die('Trial period expired.');\n"));
    }
    g.push_str(
        "try {\n\
         if (_g_ts) {\n\
         if (_g_node) { _g_fs.writeFileSync(new URL('.wxl_' + _g_tk, import.meta.url), JSON.stringify(_g_ts)); }\n\
         else if (typeof localStorage !== 'undefined') { localStorage.setItem(_g_tk, JSON.stringify(_g_ts)); }\n\
         }\n\
         } catch {}\n");
    g
}

/// Assemble the full prelude. Returns empty string when no guard applies.
pub struct GuardSpec {
    pub expire_ms: Option<u64>,
    pub not_before_ms: Option<u64>,
    pub serial_seed: Option<u32>,
    pub password_digest: Option<String>,
    pub tamper: Option<(String, u32)>, // (wasm file name, fnv)
    pub anti_vm: bool,
    pub trial_runs: Option<u32>,
    pub trial_days: Option<u32>,
}

impl GuardSpec {
    pub fn any(&self) -> bool {
        self.expire_ms.is_some() || self.not_before_ms.is_some() || self.serial_seed.is_some()
            || self.password_digest.is_some() || self.tamper.is_some() || self.anti_vm
            || self.trial_runs.is_some() || self.trial_days.is_some()
    }
    pub fn emit(&self) -> String {
        if !self.any() { return String::new() }
        let mut g = String::from(prelude_head());
        if let Some(ms) = self.expire_ms { g.push_str(&expire_guard(ms)); }
        if let Some(ms) = self.not_before_ms { g.push_str(&not_before_guard(ms)); }
        if self.anti_vm { g.push_str(&antivm_guard()); }
        if let Some((name, fnv)) = &self.tamper { g.push_str(&tamper_guard(name, *fnv)); }
        if self.trial_runs.is_some() || self.trial_days.is_some() {
            let key = self.serial_seed.unwrap_or(0x5EED_5EED);
            g.push_str(&trial_guard(self.trial_runs, self.trial_days, key));
        }
        // prompt gates last so hard locks (expiry/tamper) fire without asking
        if self.serial_seed.is_some() || self.password_digest.is_some() {
            // _g_rl must exist even when only the password gate is active
            g.push_str(&serial_gate_setup());
            if let Some(seed) = self.serial_seed { g.push_str(&serial_check(seed)); }
            if let Some(d) = &self.password_digest { g.push_str(&password_gate(d)); }
        }
        g
    }
}

/// reader setup only (split out so password-only configs still get _g_rl)
fn serial_gate_setup() -> String {
    "var _g_rl = null;\n\
     if (_g_node) { _g_rl = (pr) => { _g_fs.writeSync(1, pr); const b = Buffer.alloc(1); let s = ''; for (;;) { let n; try { n = _g_fs.readSync(0, b, 0, 1, null); } catch (e) { if (e.code === 'EAGAIN') continue; break; } if (!n) break; const c = b.toString(); if (c === '\\n') break; if (c !== '\\r') s += c; if (s.length > 256) break; } return s; }; }\n\
     else if (typeof prompt === 'function') { _g_rl = (pr) => { const r = prompt(pr); return r === null ? '' : r; }; }\n"
        .to_string()
}

fn serial_check(seed: u32) -> String {
    format!(
        "if (_g_rl) {{\n\
         const _s = _g_rl('Enter serial: ').trim().toUpperCase(); let _ok = false;\n\
         if (_s.length === 17 && _s[8] === '-') {{ let _a = {seed}; for (let _i = 0; _i < 8; _i++) {{ _a = (_a * 31 + _s.charCodeAt(_i)) >>> 0; }} if (('00000000' + _a.toString(16).toUpperCase()).slice(-8) === _s.slice(9)) _ok = true; }}\n\
         if (!_ok) _g_die('Invalid serial.');\n\
         }}\n")
}
