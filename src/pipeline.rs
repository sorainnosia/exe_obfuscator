//! File-type pipelines: one trait implementation per input family, a shared
//! classifier, and the per-kind obfuscation-option builders (previously
//! duplicated across the dispatch sites in main.rs).
//!
//! Dispatch contract: `classify()` maps a path to its `FileKind`; a set of
//! inputs whose kinds all match ONE pipeline routes to that pipeline; a set
//! spanning several script-family pipelines routes to the mixed coordinator.
//! Everything else falls through to the native/.NET/compression paths.

use std::path::Path;

use anyhow::Result;

use crate::{py_obf, script_obf, Args};

/// Input families the tool obfuscates/minifies. `NativeBinary` covers PE
/// files (native and .NET alike - the obfuscator sniffs the difference); the
/// dispatch never classifies those here, they fall through to the PE paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FileKind {
    Wasm,
    Python,
    /// Compiled bytecode (`.pyc`) - the Python pipeline handles single files,
    /// but it never mixes with other kinds (concatenation cannot apply).
    PythonBytecode,
    JavaScript,
    Html,
    Css,
    Batch,
    PowerShell,
}

/// Extension-based classification (case-insensitive).
pub fn classify(p: &Path) -> Option<FileKind> {
    let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    Some(match ext.as_str() {
        "wasm" => FileKind::Wasm,
        "py" => FileKind::Python,
        "pyc" => FileKind::PythonBytecode,
        "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx" => FileKind::JavaScript,
        "html" | "htm" | "hta" | "xhtml" => FileKind::Html,
        "css" => FileKind::Css,
        "bat" | "cmd" => FileKind::Batch,
        "ps1" | "psm1" | "psd1" => FileKind::PowerShell,
        _ => return None,
    })
}

/// Grouping used for MIXED-SET decisions: kinds that may obfuscate together in
/// one invocation. `PythonBytecode` gets its own group so a set containing it
/// never routes to the mixed coordinator (concatenation cannot apply) - it
/// only ever routes alone to the Python pipeline.
pub fn mix_group(k: FileKind) -> Option<&'static str> {
    Some(match k {
        FileKind::Python => "python",
        FileKind::JavaScript => "js",
        FileKind::Batch | FileKind::PowerShell => "script",
        FileKind::Html | FileKind::Css => "markup",
        FileKind::Wasm => "wasm",
        FileKind::PythonBytecode => "pbc",
    })
}

/// A handler for one input family. `run` receives every input (already known
/// to match) plus the output path and takes the whole job - single-file,
/// multi-file folder mode, and `-c` minify/bundle are decided inside, exactly
/// as before the trait existed.
pub trait Pipeline {
    fn name(&self) -> &'static str;
    fn matches(&self, k: FileKind) -> bool;
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()>;
}

pub struct WasmPipeline;
pub struct PythonPipeline;
pub struct JsPipeline;
pub struct ScriptPipeline;

impl Pipeline for WasmPipeline {
    fn name(&self) -> &'static str { "wasm" }
    fn matches(&self, k: FileKind) -> bool { k == FileKind::Wasm }
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()> {
        crate::run_wasm(&inputs[0], output, args.compress, args)
    }
}

impl Pipeline for PythonPipeline {
    fn name(&self) -> &'static str { "python" }
    fn matches(&self, k: FileKind) -> bool {
        matches!(k, FileKind::Python | FileKind::PythonBytecode)
    }
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()> {
        crate::run_python(inputs, output, args)
    }
}

impl Pipeline for JsPipeline {
    fn name(&self) -> &'static str { "js" }
    fn matches(&self, k: FileKind) -> bool { k == FileKind::JavaScript }
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()> {
        crate::run_js(inputs, output, args)
    }
}

pub struct MarkupPipeline;

impl Pipeline for MarkupPipeline {
    fn name(&self) -> &'static str { "markup" }
    fn matches(&self, k: FileKind) -> bool { matches!(k, FileKind::Html | FileKind::Css) }
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()> {
        crate::run_markup(inputs, output, args)
    }
}

impl Pipeline for ScriptPipeline {
    fn name(&self) -> &'static str { "script" }
    fn matches(&self, k: FileKind) -> bool {
        matches!(k, FileKind::Batch | FileKind::PowerShell)
    }
    fn run(&self, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<()> {
        crate::run_scripts(inputs, output, args)
    }
}

/// Every script-family pipeline, in dispatch priority order.
pub fn registry() -> Vec<Box<dyn Pipeline>> {
    vec![
        Box::new(PythonPipeline),
        Box::new(JsPipeline),
        Box::new(MarkupPipeline),
        Box::new(ScriptPipeline),
    ]
}

/// Route a single-kind input set to its pipeline. Returns false when no
/// pipeline claims the kind (caller falls through to the PE paths).
pub fn run_single_kind(k: FileKind, inputs: &[std::path::PathBuf], output: &Path, args: &Args) -> Result<bool> {
    for p in registry() {
        if p.matches(k) {
            p.run(inputs, output, args)?;
            return Ok(true);
        }
    }
    if WasmPipeline.matches(k) && inputs.len() == 1 {
        WasmPipeline.run(inputs, output, args)?;
        return Ok(true);
    }
    Ok(false)
}

// ---- per-kind option builders (single source for the layer-switch mapping) ----

/// --hwid-lock value for the script preludes (same hex the CLI documents).
pub fn parse_hwid_arg(args: &Args) -> Option<u64> {
    args.hwid_lock.as_ref().and_then(|hs| {
        let t = hs.trim().trim_start_matches("0x").trim_start_matches("0X");
        u64::from_str_radix(t, 16).ok()
    })
}

/// --password -> uppercase hex SHA-1 for the script password gates.
pub fn parse_pwd_arg(args: &Args) -> Option<String> {
    args.password.as_ref().map(|pw| {
        crate::sn_sign::sha1(pw.as_bytes()).iter().map(|b| format!("{:02X}", b)).collect()
    })
}

/// --license-key -> (base64 CAPI PUBLICKEYBLOB, signature byte count) for the
/// script preludes; None when no key is given or it cannot be read (the
/// native/managed paths report that error themselves).
pub fn parse_lic_arg(args: &Args) -> Option<(String, usize)> {
    let kp = args.license_key.as_ref()?;
    let bytes = std::fs::read(kp).ok()?;
    let k = crate::sn_sign::parse_snk(&bytes).ok()?;
    if k.blob.len() <= 12 { return None }
    Some((crate::zlib_b64::b64_encode(&k.blob[12..]), k.bits / 8))
}

/// Python obfuscation options from the CLI switches. Callers apply their
/// extra gates on top (strategy-rule `strings: off`, `--no-encrypt-strings`,
/// the compress-path's unconditional string layer).
pub fn py_opts(args: &Args, keep: std::collections::HashSet<String>) -> py_obf::PyOptions {
    let any_layer = args.encrypt_strings || args.protect_strings || args.anti_tamper
        || args.anti_debug || args.encrypt_functions || args.encrypt_resources
        || args.max_protection || args.stealth;
    py_obf::PyOptions {
        // default preset (no layer switches) still protects strings; any
        // explicit layer set implies the string layer only when asked
        obfuscate_strings: !any_layer || args.protect_strings || args.encrypt_strings || args.max_protection,
        obfuscate_numbers: true,
        junk: true,
        rename_identifiers: args.encrypt_functions || args.max_protection,
        anti_debug: (args.anti_debug || args.max_protection) && !args.no_anti_debug,
        // value flag (like the watermark), not a layer: applies whenever given
        expire_unix: args.expire_date.as_ref().and_then(|ds| {
            crate::expiry_lock::expiry_filetime(ds).ok().map(|ft| ft / 10_000_000 - 11_644_473_600)
        }),
        lock_hwid: parse_hwid_arg(args),
        lock_lic: parse_lic_arg(args),
        serial_seed: args.serial_secret.as_ref().map(|s| crate::serial_rolling_seed(s)),
        password_digest: parse_pwd_arg(args),
        host_lock: args.js_domain_lock.clone(),
        low_entropy: args.low_entropy_strings,
        encrypt_resources: args.encrypt_resources || args.max_protection,
        anti_tamper: (args.anti_tamper || args.max_protection) && !args.no_anti_tamper,
        // pyminifier-style whole-module bootstrap (self-decoding launcher;
        // the script analogue of selfDefending)
        // --steal-oep encrypts the native entry bytes; a script's whole
        // body behind the self-decoding bootstrap is the same idea
        bootstrap: args.self_defending || args.max_protection || args.steal_oep,
        watermark: args.watermark.clone(),
        keep_literals: keep,
    }
}

/// Batch/PowerShell obfuscation options from the CLI switches.
pub fn batps_opts(args: &Args) -> script_obf::ScriptOptions {
    // scripts have no separate resource segment: --encrypt-resources folds
    // into the string layer (same contract as run_script's per-file path).
    // --no-encrypt-strings is an explicit opt-out of that layer.
    let use_str = args.protect_strings || args.encrypt_strings
        || args.encrypt_resources || args.max_protection;
    let use_mangle = args.encrypt_functions || args.max_protection;
    if args.encrypt_resources && !(args.protect_strings || args.encrypt_strings) {
        println!("  [i] encrypt-resources: no separate resource layer in scripts - applying the string layer");
    }
    script_obf::ScriptOptions {
        rename_vars: true,
        obfuscate_strings: use_str && !args.no_encrypt_strings,
        case_mangle: use_mangle,
        junk: use_mangle,
        anti_debug: (args.anti_debug || args.max_protection) && !args.no_anti_debug,
        anti_tamper: (args.anti_tamper || args.max_protection) && !args.no_anti_tamper,
        expire: args.expire_date.clone(),
        lock_hwid: parse_hwid_arg(args),
        lock_lic: parse_lic_arg(args),
        serial_seed: args.serial_secret.as_ref().map(|s| crate::serial_rolling_seed(s)),
        password_digest: parse_pwd_arg(args),
        host_lock: args.js_domain_lock.clone(),
        low_entropy: args.low_entropy_strings,
        // script analogue of JS selfDefending: rolled base64 behind a
        // launcher; --self-defending / --max-protection enable it
        wrap_layers: if args.self_defending || args.max_protection || args.steal_oep { 2 } else { 0 },
        watermark: args.watermark.clone(),
    }
}
