//! Batch / PowerShell script obfuscation - the text-script pipeline.
//!
//! There is no full parser here (and deliberately so): both languages are
//! obfuscated by conservative, line/token-level transforms that are provably
//! semantics-preserving, and the caller is expected to differential-test the
//! output (run original vs obfuscated, compare stdout + exit code).
//!
//! Batch (.bat/.cmd):
//!   * variable renaming - `set NAME=` definitions and `%NAME%` / `!NAME!`
//!     references (incl. `for %%i` loop variables) rename consistently;
//!     special variables (PATH, ERRORLEVEL, ~modifiers, ...) never touched
//!   * command case randomization - cmd is case-insensitive; only the command
//!     keyword of a line is re-cased (never echo text, never after rem/::)
//!   * junk `rem` lines
//!   * string splitting for simple `set "VAR=value"` values: the value is
//!     built from concatenated fragments so literals no longer appear whole
//!
//! PowerShell (.ps1/.psm1):
//!   * variable renaming - `$name` tokens; automatic variables, scoped
//!     variables ($script:x, $env:x, $using:x, ...) and pipeline `$_` are
//!     never touched
//!   * string obfuscation - plain string literals become [char]N+... chains
//!     (expandable strings containing $ or ` and here-strings are skipped)
//!   * cmdlet/keyword case randomization (PowerShell is case-insensitive)
//!   * junk comment lines

use anyhow::Result;
use rand::Rng;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, PartialEq)]
pub enum ScriptKind {
    Batch,
    PowerShell,
}

impl ScriptKind {
    pub fn from_name(name: &str) -> Option<Self> {
        let n = name.to_ascii_lowercase();
        if n.ends_with(".bat") || n.ends_with(".cmd") {
            Some(ScriptKind::Batch)
        } else if n.ends_with(".ps1") || n.ends_with(".psm1") || n.ends_with(".psd1") {
            Some(ScriptKind::PowerShell)
        } else {
            None
        }
    }
}

/// Push the UTF-8 character starting at byte index `i` onto `out`, returning
/// how many bytes it occupied. Byte-oriented scanners must not reinterpret
/// multibyte sequences byte-by-byte (`b[i] as char` = Latin-1 mangle): any
/// re-emitted source content goes through this so non-ASCII string literals
/// survive obfuscation.
fn push_utf8_at(out: &mut String, s: &str, i: usize) -> usize {
    let b = s.as_bytes();
    if b[i] < 0x80 {
        out.push(b[i] as char);
        1
    } else {
        let ch = s[i..].chars().next().unwrap();
        out.push(ch);
        ch.len_utf8()
    }
}

#[derive(Clone, Debug)]
pub struct ScriptOptions {
    pub rename_vars: bool,
    pub obfuscate_strings: bool,
    pub case_mangle: bool,
    pub junk: bool,
    /// Debugger-present check prepended to the script.
    pub anti_debug: bool,
    /// Distribution expiry (--expire-date, YYYY-MM-DD): the script exits at
    /// startup once the local date passes the given day.
    pub expire: Option<String>,
    /// --hwid-lock: SHA1(MachineGuid)[0..8] LE that must match.
    pub lock_hwid: Option<u64>,
    /// --license-key: (base64 CAPI PUBLICKEYBLOB, signature byte count).
    pub lock_lic: Option<(String, usize)>,
    /// --serial-secret: rolling-hash seed for the offline serial prompt.
    pub serial_seed: Option<i32>,
    /// --password: uppercase hex SHA-1 of the password.
    pub password_digest: Option<String>,
    /// --js-domain-lock as a host lock (DNS hostname must match).
    pub host_lock: Vec<String>,
    /// --low-entropy-strings: PS literals store as rotated printable strings
    /// with a tiny decoder instead of [char] chains (long numeric chains are
    /// a known AV signature).
    pub low_entropy: bool,
    /// Self-hash: a tampered file exits at startup.
    pub anti_tamper: bool,
    /// Watermark marker embedded before the anti-tamper hash covers the file.
    pub watermark: Option<String>,
    /// Layered self-decoding wrapper (the script-in-a-script basic-tool
    /// feature): the obfuscated script is base64-rolled N times behind an
    /// outer launcher (certutil for .bat, [Convert]::FromBase64String for
    /// .ps1). Any edit breaks a layer's decoding.
    pub wrap_layers: u32,
}

impl Default for ScriptOptions {
    fn default() -> Self {
        Self {
            rename_vars: true,
            obfuscate_strings: false,
            case_mangle: true,
            junk: true,
            anti_debug: false,
            expire: None,
            lock_hwid: None,
            lock_lic: None,
            serial_seed: None,
            password_digest: None,
            host_lock: Vec::new(),
            low_entropy: false,
            anti_tamper: false,
            wrap_layers: 0,
            watermark: None,
        }
    }
}

// Batch variables that must never be renamed.
const BATCH_SPECIALS: &[&str] = &[
    "ERRORLEVEL", "PATH", "PATHEXT", "COMSPEC", "SystemRoot", "SYSTEMROOT", "WINDIR",
    "TEMP", "TMP", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "HOME", "CD", "DATE", "TIME",
    "RANDOM", "PROMPT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "APPDATA",
    "LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "PUBLIC",
    "USERNAME", "USERDOMAIN", "COMPUTERNAME", "OS", "ComSpec", "DPATH", "DIRCMD",
    "CMDEXTVERSION", "CMDCMDLINE", "ALLUSERSPROFILE", "DriverData", "FPS_BROWSER_APP_PROFILE_STRING",
    "HOTKEYS", "SESSIONNAME", "SystemDrive", "USERDNSDOMAIN", "LOGONSERVER", "OneDrive",
    "POWERSHELL_DISTRIBUTION_CHANNEL", "PROCESSOR_IDENTIFIER", "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION", "PROMPT", "PSModulePath", "PUBLIC", "UATDATA", "VBOX_MSI_INSTALL_PATH",
    "CommonProgramFiles", "CommonProgramFiles(x86)", "CommonProgramW6432", "ProgramW6432",
    "IDEA_INITIAL_DIRECTORY", "TERMINAL_EMULATOR", "TERM_SESSION_ID", "__COMPAT_LAYER",
    "NODE", "NODE_EXE", "NPM_CLI_JS", "npm_config_prefix", "npm_node_execpath",
    "PYCHARM_DISPLAY_PORT", "PYTHONUNBUFFERED", "PYTHONIOENCODING", "PYTHON_EXECUTION_MODE",
    "CI", "CONTINUOUS_INTEGRATION", "BUILD_NUMBER", "RUNNER_DEBUG", "GITHUB_*",
];
// dotnet test env and friends - match by prefix for GITHUB_*, keep list exact for the rest.

fn batch_special(name: &str) -> bool {
    if name.starts_with("GITHUB_") || name.starts_with("PYTHON") || name.starts_with("npm_")
        || name.starts_with("VSCODE_") || name.starts_with("IDEA_") || name.starts_with("FPS_") {
        return true;
    }
    BATCH_SPECIALS.iter().any(|s| s.eq_ignore_ascii_case(name))
}

// PowerShell automatic / contextual variables that must never be renamed.
const PS_SPECIALS: &[&str] = &[
    "_", "args", "this", "input", "host", "matches", "PSItem", "PSCmdlet", "PSBoundParameters",
    "MyInvocation", "PSScriptRoot", "PSCommandPath", "Error", "StackTrace", "true", "false",
    "null", "HOME", "PID", "ShellId", "PsHome", "ExecutionContext", "null", "Host",
    "foreach", "switch", "QuestionMark", "IsLinux", "IsWindows", "IsMacOS", "IsCoreCLR",
    "DebugPreference", "VerbosePreference", "ErrorActionPreference", "WarningPreference",
    "InformationPreference", "ProgressPreference", "ConfirmPreference", "ErrorView",
    "FormatEnumerationLimit", "MaximumAliasCount", "MaximumDriveCount", "MaximumFunctionCount",
    "MaximumHistoryCount", "MaximumVariableCount", "OFS", "OutputEncoding", "Profile",
    "PSSessionOption", "HashDefault", "NestedPromptLevel", "ReportErrorShowExceptionClass",
    "ReportErrorShowInnerException", "ReportErrorShowScriptStackTrace", "ReportErrorShowSource",
    "LastExitCode", "exit",
];

fn ps_special(name: &str) -> bool {
    PS_SPECIALS.iter().any(|s| s.eq_ignore_ascii_case(name))
        || name.starts_with("PS")
        || name.chars().all(|c| c.is_ascii_uppercase()) // $TRUE/$FALSE/$NULL/$PID style
}

/// set "NAME=value" with a safe literal value -> fragments concatenated via
/// helper variables so the literal no longer appears whole. None when the
/// line is not a candidate (unquoted forms, unsafe chars, short values).
fn split_set_value(line: &str, rng: &mut impl Rng) -> Option<String> {
    let t = line.trim_start();
    let low = t.to_ascii_lowercase();
    if !low.starts_with("set \"") {
        return None;
    }
    let inner = &t[5..];
    let eq = inner.find('=')?;
    let name = &inner[..eq];
    if name.is_empty() || name.contains(' ') || name.starts_with('/') {
        return None;
    }
    let after_eq = &inner[eq + 1..];
    let value = after_eq.strip_suffix('"')?;
    if value.len() < 4 || value.len() > 64 {
        return None;
    }
    let safe = |b: u8| b.is_ascii_alphanumeric() || b == b' ' || matches!(b, b'.' | b',' | b'_' | b'-' | b'=');
    if !value.bytes().all(safe) {
        return None;
    }
    let cut = rng.gen_range(1..value.len());
    let (a, b) = value.split_at(cut);
    let va = format!("_0xsf{:04x}", rng.gen::<u16>());
    let vb = format!("_0xsg{:04x}", rng.gen::<u16>());
    let lead = &line[..line.len() - t.len()];
    // NOTE: separate lines, not "&"-chained - %var% inside a compound
    // line expands at parse time (before any set runs) and would be empty.
    Some(format!(
        "{}set \"{}={}\"\n{}set \"{}={}\"\n{}set \"{}=%{}%%{}%\"",
        lead, va, a, lead, vb, b, lead, name, va, vb
    ))
}

/// Rename `%%~<modifiers><old>` loop-variable modifier forms to the new name.
/// Modifiers are the letters/digits/commas between `%%~` and the variable.
fn rename_tilde_var(line: &str, old: &str, new: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let b = line.as_bytes();
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'%' && i + 1 < b.len() && b[i + 1] == b'%' && i + 2 < b.len() && b[i + 2] == b'~' {
            let mut j = i + 3;
            while j < b.len()
                && (b[j].is_ascii_alphanumeric() || b[j] == b',' || b[j] == b'-')
            {
                j += 1;
            }
            if line[j..].starts_with(old) {
                let after = j + old.len();
                let boundary = after >= b.len()
                    || !(b[after].is_ascii_alphanumeric() || b[after] == b'_');
                if boundary {
                    out.push_str(&line[i..j]);
                    out.push_str(new);
                    i = after;
                    continue;
                }
            }
            out.push_str(&line[i..j]);
            i = j;
            continue;
        }
        i += push_utf8_at(&mut out, line, i);
    }
    out
}

/// Apply every (old -> new) rename as whole-word replacements.
fn replace_words(s: &str, renames: &HashMap<String, String>) -> String {
    let mut out = s.to_string();
    for (old, new) in renames {
        out = replace_word(&out, old, new);
    }
    out
}

/// Replace whole-word occurrences of `old` (not preceded/followed by identifier
/// chars) with `new`.
fn replace_word(s: &str, old: &str, new: &str) -> String {
    if old.is_empty() {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let mut i = 0usize;
    let b = s.as_bytes();
    while i < b.len() {
        if s[i..].starts_with(old) {
            let before_ok = i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_');
            let after = i + old.len();
            let after_ok = after >= b.len() || !(b[after].is_ascii_alphanumeric() || b[after] == b'_');
            if before_ok && after_ok {
                out.push_str(new);
                i = after;
                continue;
            }
        }
        i += push_utf8_at(&mut out, s, i);
    }
    out
}

fn hex_name(rng: &mut impl Rng, counter: &mut u64) -> String {
    *counter += 1;
    format!("_0x{:04x}", rng.gen_range(0x1000u64..0xfffff) ^ *counter)
}

// ---------------------------------------------------------------- batch ----

pub struct BatchPlan {
    pub renames: HashMap<String, String>,
    used: HashSet<String>,
    counter: u64,
}

/// Build one rename plan across several batch files: every `set NAME=` /
/// `for %%var` definition in ANY file maps to the same generated name, so
/// scripts that `call` each other (variables are session-global in cmd)
/// keep working after obfuscation.
pub fn batch_plan(sources: &[&str], opts: &ScriptOptions) -> BatchPlan {
    let mut rng = crate::obf_rng::rng();
    let mut plan = BatchPlan { renames: HashMap::new(), used: HashSet::new(), counter: 0 };
    if !opts.rename_vars {
        return plan;
    }
    for src in sources {
        batch_collect(src, &mut plan, &mut rng);
    }
    plan
}

fn batch_collect(src: &str, plan: &mut BatchPlan, rng: &mut impl rand::Rng) {
    let renames = &mut plan.renames;
    let used = &mut plan.used;
    let counter = &mut plan.counter;
    // 1) collect variable definitions:  set "NAME=value" / set NAME=value
    //    (excluding /a arithmetic and special forms), and for-loop variables.
    {
        for line in src.lines() {
            let t = line.trim_start();
            if t.len() < 4 || !t[..4].eq_ignore_ascii_case("set ") {
                continue;
            }
            let rest = &t[4..];
            let rest = rest.trim_start();
            // set "NAME=...", set NAME=..., set /a NAME=..., set /p NAME=...
            let rest2 = {
                let low = rest.to_ascii_lowercase();
                if low.starts_with("/a ") || low.starts_with("/p ") {
                    &rest[3..]
                } else {
                    rest
                }
            };
            let name_end = rest2.find('=').unwrap_or(0);
            if name_end == 0 {
                continue;
            }
            let name: String = rest2[..name_end]
                .trim_matches('"')
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() || batch_special(&name) || name.len() > 64 {
                continue;
            }
            // skip switches like "set /p X=" -> name would be empty already; skip ~modifiers
            if rest.starts_with('/') && !rest[..name_end].trim_start_matches('/').chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false) {
                continue;
            }
            if !renames.contains_key(&name) {
                let mut nn = hex_name(rng, counter);
                while used.contains(&nn) {
                    nn = hex_name(rng, counter);
                }
                used.insert(nn.clone());
                renames.insert(name, nn);
            }
        }
        // for-loop variables:  for %x in / for %%x in  (case-insensitive 'for')
        for line in src.lines() {
            let lower = line.to_ascii_lowercase();
            let idx = match lower.find("for ") {
                Some(i) => i,
                None => continue,
            };
            let after = &line[idx + 4..];
            let mut it = after.trim_start().chars();
            let pct = match it.next() {
                Some('%') => '%',
                Some(c) if c.is_ascii_alphabetic() || c == '_' => continue,
                _ => continue,
            };
            let name: String = it
                .by_ref()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if name.is_empty() || batch_special(&name) {
                continue;
            }
            let key = name.clone();
            if !renames.contains_key(&key) {
                let mut nn = hex_name(rng, counter);
                while used.contains(&nn) {
                    nn = hex_name(rng, counter);
                }
                used.insert(nn.clone());
                renames.insert(key, nn);
            }
            let _ = pct;
        }
    }

}

pub fn obfuscate_batch(src: &str, opts: &ScriptOptions) -> Result<String> {
    let plan = batch_plan(&[src], opts);
    obfuscate_batch_with(src, opts, &plan)
}

/// Obfuscate several batch files with ONE shared rename plan.
pub fn obfuscate_batch_multi(sources: &[String], opts: &ScriptOptions) -> Result<Vec<String>> {
    let refs: Vec<&str> = sources.iter().map(|s| s.as_str()).collect();
    let plan = batch_plan(&refs, opts);
    let mut out = Vec::with_capacity(sources.len());
    for s in sources {
        out.push(obfuscate_batch_with(s, opts, &plan)?);
    }
    Ok(out)
}

/// Full-range substring no-op: `%NAME%` -> `%NAME:~0%`, `!NAME!` ->
/// `!NAME:~0!`. `~0` extracts the whole string, so semantics are identical,
/// but plain-text greps for the reference break and the reader must evaluate
/// the expansion. Only named variables are rewritten: %% loop vars, `%1..%9`
/// args, `%*` and existing `~`/`:` modifier forms are skipped.
fn bat_substring_noop(l: &str) -> String {
    let b = l.as_bytes();
    let mut out = String::with_capacity(l.len() + 8);
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if (c == b'%' || c == b'!') && i + 1 < b.len()
            && (b[i + 1].is_ascii_alphabetic() || b[i + 1] == b'_')
        {
            let j = i + 1 + b[i + 1..].iter().position(|&x| !(x.is_ascii_alphanumeric() || x == b'_')).unwrap_or(b.len() - i - 1);
            if j < b.len() && b[j] == c {
                // matched %NAME% / !NAME! with no modifier
                let name = &l[i + 1..j];
                out.push(c as char);
                out.push_str(name);
                out.push_str(":~0");
                out.push(c as char);
                i = j + 1;
                continue;
            }
        }
        out.push(c as char);
        i += 1;
    }
    out
}

fn obfuscate_batch_with(src: &str, opts: &ScriptOptions, plan: &BatchPlan) -> Result<String> {
    let mut rng = crate::obf_rng::rng();
    let renames = &plan.renames;
    // 2) transform line by line
    const CMDS: &[&str] = &[
        "set", "echo", "if", "for", "goto", "call", "start", "rem", "cd", "chdir", "dir",
        "copy", "xcopy", "del", "erase", "move", "ren", "rename", "type", "pause", "exit",
        "setlocal", "endlocal", "title", "color", "mode", "path", "prompt", "ver", "vol",
        "attrib", "assoc", "ftype", "mklink", "md", "mkdir", "rd", "rmdir", "tree",
        "find", "findstr", "sort", "more", "compact", "robocopy", "where", "choice",
        "shift", "cls", "break", "verify", "date", "time", "pushd", "popd", "gpresult",
    ];
    let mut out = String::with_capacity(src.len() + 1024);
    for line in src.lines() {
        let mut l = line.to_string();

        // variable substitution (%NAME% and !NAME!) - longest names first so
        // that `_0x1` never clobbers `_0x12`; skip %NAME:~...% modifiers.
        if opts.rename_vars {
            let mut names: Vec<(&String, &String)> = renames.iter().collect();
            names.sort_by_key(|(k, _)| std::cmp::Reverse(k.len()));
            for (old, new) in names {
                // %NAME% not followed by ':' (modifier) and !NAME!
                let pct_old = format!("%{}%", old);
                let pct_new = format!("%{}%", new);
                l = l.replace(&pct_old, &pct_new);
                // substring/replacement modifiers: %NAME:~0,3% / %NAME:a=b%
                let mod_old = format!("%{}:", old);
                let mod_new = format!("%{}:", new);
                l = l.replace(&mod_old, &mod_new);
                let bang_old = format!("!{}!", old);
                let bang_new = format!("!{}!", new);
                l = l.replace(&bang_old, &bang_new);
                // batch-file loop variables are written %%name; modifier
                // forms are %%~nX / %%~dpX suffixes on the variable
                l = replace_word(&l, &format!("%%{}", old), &format!("%%{}", new));
                l = rename_tilde_var(&l, old, new);
            }
            // definitions: set "OLD=" / set OLD= / whole-word in set /a + set /p
            for (old, new) in renames {
                let def1 = format!("set \"{}=", old);
                let def1n = format!("set \"{}=", new);
                l = l.replace(&def1, &def1n);
                let def2 = format!("set {}=", old);
                let def2n = format!("set {}=", new);
                // avoid rewriting the already-quoted form
                if !l.trim_start().to_ascii_lowercase().starts_with(&format!("set \"{}", new).to_ascii_lowercase()) {
                    l = l.replace(&def2, &def2n);
                }
            }
            // arithmetic / prompt forms: rename whole-word occurrences
            let tl = l.to_ascii_lowercase();
            if tl.contains("set /a") || tl.contains("set /p") {
                for (old, new) in renames {
                    l = replace_word(&l, old, new);
                }
            }
            // `if defined NAME` existence checks
            if let Some(dpos) = tl.find("defined") {
                let head = l[..dpos].to_string();
                let tail = replace_words(&l[dpos..], &renames);
                l = head + tail.as_str();
            }
            // `for /f ... ('set NAME')` subcommands run real commands
            {
                let fw: String = l.trim_start().chars().take_while(|c| c.is_ascii_alphabetic()).collect();
                if fw.eq_ignore_ascii_case("for") && l.to_ascii_lowercase().contains("set ") {
                    l = replace_words(&l, &renames);
                }
            }
            // `set NAME` print form (no '='): prints that variable
            {
                let tr = l.trim_start();
                let tlow = tr.to_ascii_lowercase();
                if tlow.starts_with("set ") && !tlow[4..].contains('=') {
                    let lead = l.len() - tr.len();
                    let after = &tr[4..];
                    let skip = if after.to_ascii_lowercase().starts_with("/a ") || after.to_ascii_lowercase().starts_with("/p ") { 3 } else { 0 };
                    let rest = &after[skip..];
                    let name: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                    if !name.is_empty() {
                        if let Some(nn) = renames.get(&name) {
                            l = format!("{}{} {}{}", &l[..lead], &tr[..4], &after[..skip], replace_word(rest, &name, nn));
                        }
                    }
                }
            }
        }

        // full-range substring no-ops on variable references (string layer)
        if opts.obfuscate_strings {
            l = bat_substring_noop(&l);
        }

        // command case randomization (never inside echo text / after rem/::)
        if opts.case_mangle {
            let trimmed = l.trim_start();
            let tlow = trimmed.to_ascii_lowercase();
            let is_comment = tlow.starts_with("rem ") || tlow == "rem" || trimmed.starts_with("::") || trimmed.starts_with(":@");
            let is_echo_text = {
                let e = tlow.trim_start();
                e.starts_with("echo ") || e == "echo" || e.starts_with("echo.")
            };
            if !is_comment && !is_echo_text {
                let lead_len = l.len() - l.trim_start().len();
                let first_word: String = trimmed
                    .chars()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect();
                if !first_word.is_empty()
                    && CMDS.iter().any(|c| c.eq_ignore_ascii_case(&first_word))
                {
                    let cased: String = first_word
                        .chars()
                        .map(|c| {
                            if rng.gen_bool(0.5) {
                                c.to_ascii_uppercase()
                            } else {
                                c.to_ascii_lowercase()
                            }
                        })
                        .collect();
                    l.replace_range(lead_len..lead_len + first_word.len(), &cased);
                }
            }
        }

        // string obfuscation: split simple set "NAME=value" literals into
        // concatenated fragments (the value no longer appears whole)
        if opts.obfuscate_strings {
            if let Some(rebuilt) = split_set_value(&l, &mut rng) {
                l = rebuilt;
            }
        }

        out.push_str(&l);
        out.push('\n');

        // junk rem lines after random lines
        if opts.junk && rng.gen_bool(0.25) {
            out.push_str(&format!("rEm _0xj{:06x}\n", rng.gen::<u32>()));
        }
    }

    Ok(out)
}

// ----------------------------------------------------------- powershell ----

fn ps_xor_decoder_def(name: &str, k: u32, c: u32) -> String {
    // per-index XOR keystream (K + i*C) & 255, same family as the Python and
    // .NET string layers
    format!("function {name}($a,$k,$c){{$i=0;-join($a|%{{[char]($_-bxor(($k+$i*$c)-band 255));$i++}})}}")
}

fn obfuscate_powershell(src: &str, opts: &ScriptOptions) -> Result<String> {
    let mut rng = crate::obf_rng::rng();
    let dk: u32 = rng.gen();
    let dc: u32 = rng.gen_range(1..0xFFFFu32) | 1;
    let dname = format!("_dx{:08x}", rng.gen::<u32>());
    let mut used_d = false;
    let mut used_dr = false;
    let mut renames: HashMap<String, String> = HashMap::new();
    let mut used: HashSet<String> = HashSet::new();
    let mut counter = 0u64;

    // 0) the param() block is the script's PUBLIC interface: callers bind its
    // variables by name (script.ps1 -n value). Renaming them would break
    // every named-argument invocation, so collect them first and never
    // register them for renaming.
    let mut param_keeps: HashSet<String> = HashSet::new();
    if opts.rename_vars {
        let b = src.as_bytes();
        let mut i = 0usize;
        let mut word = String::new();
        while i < b.len() {
            let c = b[i] as char;
            // skip string/comment content so a param inside text is ignored
            if c == '\'' || c == '"' {
                let q = b[i];
                i += 1;
                while i < b.len() && b[i] != q { i += 1; }
                i += 1;
                continue;
            }
            if c == '#' {
                while i < b.len() && b[i] != b'\n' { i += 1; }
                continue;
            }
            if c.is_ascii_alphabetic() || c == '_' {
                word.push(c);
                i += 1;
                continue;
            }
            if !word.is_empty() {
                if word.eq_ignore_ascii_case("param") {
                    let mut j = i;
                    while j < b.len() && (b[j] as char).is_whitespace() { j += 1; }
                    if j < b.len() && b[j] == b'(' {
                        // depth-scan to the matching paren, collecting $names
                        let mut depth = 1i32;
                        let mut k = j + 1;
                        while k < b.len() && depth > 0 {
                            match b[k] {
                                b'(' => depth += 1,
                                b')' => depth -= 1,
                                b'\'' | b'"' => {
                                    let q = b[k];
                                    k += 1;
                                    while k < b.len() && b[k] != q { k += 1; }
                                }
                                b'$' => {
                                    let m = k + 1;
                                    if m < b.len() && (b[m].is_ascii_alphabetic() || b[m] == b'_') {
                                        let mut e = m;
                                        while e < b.len() && (b[e].is_ascii_alphanumeric() || b[e] == b'_') { e += 1; }
                                        let nm = &src[m..e];
                                        if e >= b.len() || b[e] != b':' {
                                            param_keeps.insert(nm.to_string());
                                        }
                                        k = e;
                                        continue;
                                    }
                                }
                                _ => {}
                            }
                            k += 1;
                        }
                        i = k;
                        word.clear();
                        continue;
                    }
                }
                word.clear();
            }
            i += 1;
        }
    }

    // 1) collect variable names: $name not preceded by a scope, not special.
    // Everything inside a `class` region is left alone: property declarations
    // and constructor parameters are indistinguishable by prefix, and renaming
    // one without the other breaks the class.
    if opts.rename_vars {
        let mut i = 0usize;
        let b = src.as_bytes();
        let mut depth = 0i32;
        let mut class_bases: Vec<i32> = Vec::new();
        let mut pending_class = false;
        let mut word = String::new();
        while i < b.len() {
            let c = b[i] as char;
            if c.is_ascii_alphabetic() || c == '_' {
                word.push(c);
                i += 1;
                continue;
            }
            if !word.is_empty() {
                if word.eq_ignore_ascii_case("class") {
                    pending_class = true;
                }
                word.clear();
            }
            if c == '{' {
                depth += 1;
                if pending_class {
                    class_bases.push(depth);
                    pending_class = false;
                }
            } else if c == '}' {
                if class_bases.last() == Some(&depth) {
                    class_bases.pop();
                }
                depth -= 1;
            }
            if !class_bases.is_empty() {
                i += 1;
                continue; // inside a class region: never register names
            }
            if b[i] == b'$' {
                // member access ($obj.Prop) is not a variable
                let prev = if i == 0 { 0u8 } else { b[i - 1] };
                if prev == b'.' {
                    i += 1;
                    continue;
                }
                let start = i + 1;
                // scoped ($script:x / $env:x / ...) - skip entirely
                let mut j = start;
                let first = b.get(j).copied().unwrap_or(0);
                if first.is_ascii_alphabetic() || first == b'_' {
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_' || b[j] == b'?') {
                        j += 1;
                    }
                    if j < b.len() && b[j] == b':' {
                        i = j + 1;
                        continue;
                    }
                    let name = &src[start..j];
                    if !name.is_empty()
                        && !param_keeps.contains(name)
                        && !ps_special(name)
                        && name.len() <= 64
                        && !name.chars().next().map(|c| c.is_ascii_digit()).unwrap_or(false)
                    {
                        if !renames.contains_key(name) {
                            let mut nn = format!("$__0x{:04x}", rng.gen_range(0x1000u64..0xfffff) ^ counter);
                            counter += 1;
                            while used.contains(&nn) {
                                nn = format!("$__0x{:04x}", rng.gen_range(0x1000u64..0xfffff) ^ counter);
                                counter += 1;
                            }
                            used.insert(nn.clone());
                            renames.insert(name.to_string(), nn);
                        }
                    }
                    i = j;
                    continue;
                }
            }
            i += 1;
        }
    }

    // 2) line transform with string-literal awareness (state machine over the
    //    whole source so we never touch inside strings/comments).
    let mut out = String::with_capacity(src.len() * 2);
    let b = src.as_bytes();
    let mut param_depth: i32 = 0;
    let mut i = 0usize;
    // states: code, s-quote, d-quote, line-comment, block-comment, here-string
    #[derive(PartialEq)]
    enum St {
        Code,
        SQuote,
        DQuote,
        HereString,
        LineComment,
        BlockComment,
    }
    let mut st = St::Code;
    let mut token = String::new(); // identifier/cmdlet being accumulated
    let mut hs_dquote = false; // @"..." vs @'...' here-string
    let mut depth = 0i32;
    let mut class_bases: Vec<i32> = Vec::new();
    let mut pending_class = false;
    let mut cls_word = String::new();
    macro_rules! in_class {
        () => { !class_bases.is_empty() }
    }
    // track braces in code state (comments/strings handled by their states)
    fn cls_track(c: char, depth: &mut i32, bases: &mut Vec<i32>, pending: &mut bool, word: &mut String) {
        if c.is_ascii_alphabetic() || c == '_' {
            word.push(c);
            return;
        }
        if !word.is_empty() {
            if word.eq_ignore_ascii_case("class") {
                *pending = true;
            }
            word.clear();
        }
        if c == '{' {
            *depth += 1;
            if *pending {
                bases.push(*depth);
                *pending = false;
            }
        } else if c == '}' {
            if bases.last() == Some(depth) {
                bases.pop();
            }
            *depth -= 1;
        }
    }

    fn flush_token(
        token: &mut String,
        out: &mut String,
        renames: &HashMap<String, String>,
        case_mangle: bool,
        rng: &mut impl Rng,
    ) {
        if token.is_empty() {
            return;
        }
        // cmdlet-like Verb-Noun: randomize case (case-insensitive language);
        // operators like -lt start with '-' and are left alone
        let letter_start = token.chars().next().map(|c| c.is_ascii_alphabetic()).unwrap_or(false);
        const KEYWORDS: &[&str] = &[
            "function", "param", "if", "else", "elseif", "foreach", "for", "while",
            "do", "until", "switch", "try", "catch", "finally", "throw", "trap",
            "return", "process", "begin", "end", "in", "data", "enum", "filter",
            "class", "using", "dynamicparam", "exit", "break", "continue",
        ];
        let is_keyword = KEYWORDS.contains(&token.to_ascii_lowercase().as_str());
        if case_mangle && letter_start && (token.contains('-') || is_keyword) {
            let cased: String = token
                .chars()
                .map(|c| {
                    if c.is_ascii_alphabetic() {
                        if rng.gen_bool(0.5) {
                            c.to_ascii_uppercase()
                        } else {
                            c.to_ascii_lowercase()
                        }
                    } else {
                        c
                    }
                })
                .collect();
            out.push_str(&cased);
        } else if token.starts_with('$') {
            let name = &token[1..];
            if let Some(nn) = renames.get(name) {
                out.push('$');
                out.push_str(&nn[1..]); // renames include leading $
            } else {
                out.push_str(token);
            }
        } else {
            out.push_str(token);
        }
        token.clear();
    }

    while i < b.len() {
        let c = b[i] as char;
        match st {
            St::Code => {
                // param(...) default values must be CONSTANT expressions - no
                // decoder calls allowed inside. Track the (first) param block
                // and pass its string literals through verbatim. A false
                // positive (any other call named param(...)) only skips
                // obfuscation - the safe direction.
                if param_depth > 0 {
                    if c == '(' { param_depth += 1; }
                    if c == ')' { param_depth -= 1; }
                } else if c == '(' {
                    let t = token.trim_start();
                    if t.len() >= 5 && t[t.len() - 5..].eq_ignore_ascii_case("param")
                        && t[..t.len() - 5].chars().last().map(|ch| !(ch.is_ascii_alphanumeric() || ch == '_')).unwrap_or(true)
                    {
                        param_depth = 1;
                    }
                }
                if c == '\'' {
                    // string literal: obfuscate simple ones
                    let mut j = i + 1;
                    let mut content = String::new();
                    let mut closed = false;
                    while j < b.len() {
                        if b[j] == b'\'' {
                            if j + 1 < b.len() && b[j + 1] == b'\'' {
                                content.push('\'');
                                j += 2;
                                continue;
                            }
                            closed = true;
                            break;
                        }
                        j += push_utf8_at(&mut content, src, j);
                    }
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    let obfuscatable = closed
                        && param_depth == 0
                        && opts.obfuscate_strings
                        && content.len() >= 4
                        && content.len() <= 48
                        && content.is_ascii()
                        && !content.contains(|ch: char| ch == '$' || ch == '`' || ch == '@' || ch == '#');
                    if obfuscatable && !content.is_empty() {
                        if opts.low_entropy && content.bytes().all(|b| (32..=126).contains(&b)) {
                            // rotated printable storage + the rot decoder
                            let k = (dk % 94) + 1;
                            let rot: String = content.bytes().map(|b| {
                                (32 + ((b as u32 - 32 + k) % 95) as u8) as char
                            }).collect();
                            let mut lit = String::with_capacity(rot.len() + 2);
                            lit.push(39 as char);
                            for ch in rot.chars() {
                                if ch == (39 as char) { lit.push(39 as char); }
                                lit.push(ch);
                            }
                            lit.push(39 as char);
                            out.push_str(&format!("(& {dname}_r {lit} {k})"));
                            used_dr = true;
                        } else {
                            let enc: Vec<String> = content.bytes().enumerate()
                                .map(|(n, by)| (by as u32 ^ (dk.wrapping_add(n as u32 * dc) & 0xFF)).to_string())
                                .collect();
                            out.push_str(&format!("(& {dname} (@({})) {dk} {dc})", enc.join(",")));
                            used_d = true;
                        }
                    } else {
                        out.push('\'');
                        out.push_str(&content);
                        if closed {
                            out.push('\'');
                        }
                    }
                    i = if closed { j + 1 } else { j };
                    continue;
                } else if c == '"' {
                    // expandable string: only safe if no $ or ` inside
                    let mut j = i + 1;
                    let mut content = String::new();
                    let mut closed = false;
                    let mut has_interp = false;
                    while j < b.len() {
                        let ch = b[j] as char;
                        if ch == '`' || ch == '$' {
                            has_interp = true;
                        }
                        if ch == '"' {
                            closed = true;
                            break;
                        }
                        j += push_utf8_at(&mut content, src, j);
                    }
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    // rename known variables inside expandable strings
                    // (skip scoped $name:... forms - never registered)
                    let mut content2 = String::with_capacity(content.len());
                    {
                        let cb = content.as_bytes();
                        let mut k = 0usize;
                        while k < cb.len() {
                            if cb[k] == b'$' {
                                let mut j = k + 1;
                                while j < cb.len() && (cb[j].is_ascii_alphanumeric() || cb[j] == b'_') {
                                    j += 1;
                                }
                                let nm = &content[k + 1..j];
                                let scoped = j < cb.len() && cb[j] == b':';
                                if !nm.is_empty() && !scoped {
                                    if let Some(nn) = renames.get(nm) {
                                        content2.push('$');
                                        content2.push_str(&nn[1..]);
                                        k = j;
                                        continue;
                                    }
                                }
                            }
                            k += push_utf8_at(&mut content2, &content, k);
                        }
                    }
                    // pure literal (no $ / backtick interpolation): emit [char] chain
                    if closed
                        && param_depth == 0
                        && !has_interp
                        && opts.obfuscate_strings
                        && !content.is_empty()
                        && content.len() <= 48
                        && content.is_ascii()
                        && !content.contains(|ch: char| ch == '@' || ch == '#' || ch == '"')
                    {
                        if opts.low_entropy && content.bytes().all(|b| (32..=126).contains(&b)) {
                            // rotated printable storage + the rot decoder
                            let k = (dk % 94) + 1;
                            let rot: String = content.bytes().map(|b| {
                                (32 + ((b as u32 - 32 + k) % 95) as u8) as char
                            }).collect();
                            let mut lit = String::with_capacity(rot.len() + 2);
                            lit.push(39 as char);
                            for ch in rot.chars() {
                                if ch == (39 as char) { lit.push(39 as char); }
                                lit.push(ch);
                            }
                            lit.push(39 as char);
                            out.push_str(&format!("(& {dname}_r {lit} {k})"));
                            used_dr = true;
                        } else {
                            let enc: Vec<String> = content.bytes().enumerate()
                                .map(|(n, by)| (by as u32 ^ (dk.wrapping_add(n as u32 * dc) & 0xFF)).to_string())
                                .collect();
                            out.push_str(&format!("(& {dname} (@({})) {dk} {dc})", enc.join(",")));
                            used_d = true;
                        }
                    } else {
                        out.push('"');
                        out.push_str(&content2);
                        if closed {
                            out.push('"');
                        }
                    }
                    i = if closed { j + 1 } else { j };
                    continue;
                } else if c == '@' && (src[i..].starts_with("@\"") || src[i..].starts_with("@'")) {
                    // here-string: @"..." (expandable, $var interpolation) or @'...' (literal)
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    hs_dquote = src[i..].starts_with("@\"");
                    st = St::HereString;
                    out.push('@');
                    out.push(if hs_dquote { '"' } else { '\'' });
                    i += 2;
                    continue;
                } else if c == '#' {
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    st = St::LineComment;
                    out.push(c);
                    i += 1;
                    continue;
                } else if c == '<' && src[i..].starts_with("<#") {
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    st = St::BlockComment;
                    out.push_str("<#");
                    i += 2;
                    continue;
                } else if in_class!() {
                    // class region: emit verbatim (token flush then char)
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle && false, &mut rng);
                    cls_track(c, &mut depth, &mut class_bases, &mut pending_class, &mut cls_word);
                    out.push(c);
                    i += 1;
                    continue;
                } else if c == '$' && token.is_empty() {
                    let prev = if i == 0 { '\x00' } else { src.as_bytes()[i - 1] as char };
                    if prev == '.' {
                        out.push('$');
                        i += 1;
                        continue;
                    }
                    token.push('$');
                    i += 1;
                    continue;
                } else if c == '-' && token.starts_with('$') && token.len() > 1 {
                    // decrement/operator after a variable: $i-- / $x -gt
                    flush_token(&mut token, &mut out, &renames, false, &mut rng);
                    cls_track(c, &mut depth, &mut class_bases, &mut pending_class, &mut cls_word);
                    out.push(c);
                    i += 1;
                    continue;
                } else if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    token.push(c);
                    if c.is_ascii_alphabetic() || c == '_' {
                        cls_word.push(c);
                    } else if !cls_word.is_empty() {
                        // 'class1' is not the class keyword
                        cls_word.clear();
                    }
                    i += 1;
                    continue;
                } else {
                    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);
                    cls_track(c, &mut depth, &mut class_bases, &mut pending_class, &mut cls_word);
                    out.push(c);
                    i += 1;
                    continue;
                }
            }
            St::SQuote | St::DQuote => unreachable!(),
            St::HereString => {
                // close at line-start "@ (or '@); interpolate $var in @"..." form
                let closer = if hs_dquote { "\"@" } else { "'@" };
                if out.ends_with('\n') && src[i..].starts_with(closer) {
                    out.push(if hs_dquote { '"' } else { '\'' });
                    out.push('@');
                    st = St::Code;
                    i += 2;
                    continue;
                }
                if hs_dquote && c == '$' {
                    let mut j = i + 1;
                    while j < b.len() && (b[j].is_ascii_alphanumeric() || b[j] == b'_') {
                        j += 1;
                    }
                    let nm = &src[i + 1..j];
                    let scoped = j < b.len() && b[j] == b':';
                    if !nm.is_empty() && !scoped {
                        if let Some(nn) = renames.get(nm) {
                            out.push('$');
                            out.push_str(&nn[1..]);
                            i = j;
                            continue;
                        }
                    }
                }
                i += push_utf8_at(&mut out, src, i);
            }
            St::LineComment => {
                out.push(c);
                if c == '\n' {
                    st = St::Code;
                }
                i += 1;
            }
            St::BlockComment => {
                if src[i..].starts_with("#>") {
                    out.push_str("#>");
                    i += 2;
                    st = St::Code;
                } else {
                    out.push(c);
                    i += 1;
                }
            }
        }
    }
    flush_token(&mut token, &mut out, &renames, opts.case_mangle, &mut rng);

    // junk comments
    if opts.junk {
        let mut junk = String::new();
        for _ in 0..rng.gen_range(2..6) {
            junk.push_str(&format!("# _0xj{:06x}\n", rng.gen::<u32>()));
        }
        out = junk + out.as_str();
    }

    if used_dr {
        // rot decoder: un-rotate printable chars, pass everything else through
        let def = format!(
            "function {dname}_r($s,$k){{-join ($s.ToCharArray() | %{{ $c=[int]$_; if($c -ge 32 -and $c -le 126){{ [char](32+((($c-32-$k)%95+95)%95)) }} else {{ $_ }} }})}}");
        let lb = out.find('\n').map(|n| n + 1).unwrap_or(0);
        out.insert_str(lb, &(def + "\n"));
    }
    if used_d {
        // decoder must be defined before first use: place it after the header
        // (shebang/#Requires/comments, a leading param() block, using lines)
        let def = ps_xor_decoder_def(&dname, dk, dc);
        let lb = out.find('\n').map(|n| n + 1).unwrap_or(0);
        let mut at = 0usize;
        // skip comment/blank/requires lines
        let bytes = out.as_bytes();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let eol = out[pos..].find('\n').map(|n| pos + n + 1).unwrap_or(bytes.len());
            let line = &out[pos..eol];
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') { pos = eol; continue; }
            break;
        }
        at = pos;
        // skip a leading param(...) block (possibly preceded by attribute lines)
        {
            let mut q = at;
            loop {
                let eol = out[q..].find('\n').map(|n| q + n + 1).unwrap_or(bytes.len());
                let line = out[q..eol].trim().to_string();
                if line.starts_with('[') && !line.to_ascii_lowercase().starts_with("[par") {
                    q = eol; continue; // attribute line
                }
                if line.to_ascii_lowercase().starts_with("param") || line.starts_with("param") {
                    // consume until paren depth returns to 0
                    let mut depth = 0i32;
                    let mut r = q;
                    while r < bytes.len() {
                        match bytes[r] {
                            b'(' => depth += 1,
                            b')' => { depth -= 1; if depth == 0 { r += 1; break; } }
                            _ => {}
                        }
                        r += 1;
                    }
                    at = out[r..].find('\n').map(|n| r + n + 1).unwrap_or(r);
                }
                break;
            }
        }
        out.insert_str(at, &format!("{}
", def));
        let _ = lb;
    }
    Ok(out)
}

pub fn obfuscate_script(source: &str, kind: ScriptKind, opts: &ScriptOptions) -> Result<String> {
    let mut out = match kind {
        ScriptKind::Batch => obfuscate_batch(source, opts)?,
        ScriptKind::PowerShell => obfuscate_powershell(source, opts)?,
    };
    // watermark rides INSIDE the tamper-covered region (appending after the
    // self-hash would trip the checker)
    if let Some(wm) = &opts.watermark {
        let m = crate::watermark::marker(wm);
        match kind {
            ScriptKind::Batch => out.push_str(&format!("
rem {m}
")),
            ScriptKind::PowerShell => out.push_str(&format!("
# {m}
")),
        }
    }
    // anti-debug first, anti-tamper LAST: the K-skip checker must sit at the
    // very top of the file so its fixed line count holds from line 1
    if opts.anti_debug {
        out = prepend_script_anti_debug(&out, kind);
    }
    if let Some(day) = &opts.expire {
        out = prepend_script_expiry(&out, kind, day);
    }
    if opts.lock_hwid.is_some() || opts.lock_lic.is_some() {
        out = prepend_script_locks(&out, kind, opts.lock_hwid, opts.lock_lic.as_ref());
    }
    if let Some(seed) = opts.serial_seed {
        out = prepend_script_serial(&out, kind, seed);
    }
    if let Some(dig) = &opts.password_digest {
        out = prepend_script_password(&out, kind, dig);
    }
    if !opts.host_lock.is_empty() {
        out = prepend_script_hostlock(&out, kind, &opts.host_lock);
    }
    if opts.anti_tamper {
        out = apply_script_anti_tamper(&out, kind);
    }
    for _ in 0..opts.wrap_layers {
        out = match kind {
            ScriptKind::Batch => crate::script_wrap::wrap_batch_layer(&out),
            ScriptKind::PowerShell => crate::script_wrap::wrap_ps_layer(&out),
        };
    }
    Ok(out)
}

/// End of a PowerShell script's leading header: blank/comment/#Requires
/// lines plus a leading param(...) block (with its attribute lines). The
/// anti-tamper checker and string decoder must be inserted AFTER this point
/// so `#Requires` stays effective and `param` stays the first statement.
fn ps_header_end(text: &str) -> usize {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while pos < bytes.len() {
        let eol = text[pos..].find(NL).map(|n| pos + n + 1).unwrap_or(bytes.len());
        let t = text[pos..eol].trim();
        if t.is_empty() || t.starts_with('#') { pos = eol; continue; }
        break;
    }
    let mut q = pos;
    loop {
        let eol = text[q..].find(NL).map(|n| q + n + 1).unwrap_or(bytes.len());
        let line = text[q..eol].trim().to_string();
        if line.starts_with('[') && !line.to_ascii_lowercase().starts_with("[par") {
            q = eol; continue;
        }
        if line.to_ascii_lowercase().starts_with("param") {
            let mut depth = 0i32;
            let mut r = q;
            while r < bytes.len() {
                match bytes[r] {
                    b'(' => depth += 1,
                    b')' => { depth -= 1; if depth == 0 { r += 1; break; } }
                    _ => {}
                }
                r += 1;
            }
            return text[r..].find(NL).map(|n| r + n + 1).unwrap_or(r);
        }
        break;
    }
    pos
}

/// Anti-tamper for scripts: embed a SHA-256 (taken with the marker line
/// replaced by a placeholder) and a startup check that recomputes it.
fn apply_script_anti_tamper(text: &str, kind: ScriptKind) -> String {
    // Layout: checker block (fixed K lines) + body + trailing marker line.
    // Embedded SHA-256 covers body+marker with the hash field placeholdered;
    // the runtime skips K lines, byte-replaces the marker, hashes the rest
    // and compares. The checker itself is never inside the hashed region, so
    // there is no circularity. Any byte-level edit exits 1.
    let tag = format!("__AT_{:08x}__", crate::obf_rng::rng().gen::<u32>());
    let marker_prefix = match kind {
        ScriptKind::Batch => format!("rem {tag} "),
        ScriptKind::PowerShell => format!("# {tag} "),
    };
    let placeholder_line = format!("{marker_prefix}PLACEHOLDER");
    let with_ph = format!("{text}{placeholder_line}
");
    let hash = crate::sha256::sha256_hex(with_ph.as_bytes());
    let real_line = format!("{marker_prefix}{hash}");

    let checker = match kind {
        ScriptKind::PowerShell => {
            // Marker-anchored: a `# __AT_tag__` comment on line 1 (legal
            // before #Requires), then the original header (#Requires / param),
            // then this checker. The runtime locates the start marker (the
            // tag followed by a newline, so the trailing `# tag HASH` marker
            // does not match) and only then skips the fixed K checker lines -
            // so a param() script keeps param in first-statement position.
            let start_prefix = format!("# {tag}");
            let start_line = format!("{start_prefix}
");
            let start_bytes = start_prefix.clone();
            let lines: Vec<String> = [
                "$_atp = $MyInvocation.MyCommand.Path",
                "if ($_atp) {",
                "    $_atb = [System.IO.File]::ReadAllBytes($_atp)",
                "    $_ats = [Text.Encoding]::UTF8.GetBytes('@START@')",
                "    $_atq = -1",
                "    for ($x = 0; $x -le $_atb.Length - 1; $x++) { $m = $true; for ($y = 0; $y -lt $_ats.Length; $y++) { if ($_atb[$x + $y] -ne $_ats[$y]) { $m = $false; break } }; if ($m -and $_atb[$x + $_ats.Length] -eq 10) { $_atq = $x + $_ats.Length + 1; break } }",
                "    if ($_atq -lt 0) { exit 1 }",
                "    $_atk = @K@",
                "    $_ati = $_atq",
                "    while ($_atk -gt 0 -and $_ati -lt $_atb.Length) { if ($_atb[$_ati] -eq 10) { $_atk-- }; $_ati++ }",
                "    $_atr = [Text.Encoding]::UTF8.GetBytes('@REAL@')",
                "    $_atpl = [Text.Encoding]::UTF8.GetBytes('@PH@')",
                "    $_atj = -1",
                "    for ($i = $_ati; $i -le $_atb.Length - $_atr.Length; $i++) { $m = $true; for ($j = 0; $j -lt $_atr.Length; $j++) { if ($_atb[$i + $j] -ne $_atr[$j]) { $m = $false; break } }; if ($m) { $_atj = $i; break } }",
                "    if ($_atj -ge 0) {",
                "        $_ms = New-Object 'System.IO.MemoryStream'",
                "        $_ms.Write($_atb, $_ati, $_atj - $_ati)",
                "        $_ms.Write($_atpl, 0, $_atpl.Length)",
                "        $_rest = $_atj + $_atr.Length",
                "        if ($_rest -lt $_atb.Length) { $_ms.Write($_atb, $_rest, $_atb.Length - $_rest) }",
                "        $_h = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($_ms.ToArray()) | ForEach-Object { $_.ToString('x2') }) -join ''",
                "        if ($_h -ne '@HASH@') { exit 1 }",
                "    }",
                "}",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            let k = lines.len();
            let joined = lines
                .join("
")
                .replace("@K@", &k.to_string())
                .replace("@START@", &start_bytes)
                .replace("@REAL@", &real_line)
                .replace("@PH@", &placeholder_line)
                .replace("@HASH@", &hash);
            format!("{joined}
")
        }
        ScriptKind::Batch => {
            // two-line checker: a PowerShell one-liner does the byte-exact
            // K-skip + marker replace + SHA-256 (certutil would re-encode the
            // file through the console codepage and break non-ASCII hashes)
            let ps = format!(
                "$b=[IO.File]::ReadAllBytes('%~f0');$k=@K@;$i=0;while($k -gt 0 -and $i -lt $b.Length){{if($b[$i] -eq 10){{$k--}};$i++}};$r=[Text.Encoding]::UTF8.GetBytes('{real}');$p=[Text.Encoding]::UTF8.GetBytes('{ph}');$j=-1;for($x=$i;$x -le $b.Length-$r.Length;$x++){{$m=1;for($y=0;$y -lt $r.Length;$y++){{if($b[$x+$y] -ne $r[$y]){{$m=0;break}}}};if($m){{$j=$x;break}}}};if($j -ge 0){{$ms=New-Object IO.MemoryStream;$ms.Write($b,$i,$j-$i);$ms.Write($p,0,$p.Length);$e=$j+$r.Length;if($e -lt $b.Length){{$ms.Write($b,$e,$b.Length-$e)}};$h=([Security.Cryptography.SHA256]::Create().ComputeHash($ms.ToArray())|ForEach-Object{{$_.ToString('x2')}})-join '';if($h -ne '{h}'){{exit 1}}}}",
                real = real_line, ph = placeholder_line, h = hash
            );
            let chk = format!("@echo off
powershell -NoProfile -Command \"{ps}\"
if errorlevel 1 exit /b 1
");
            // K = checker line count (3); substituted into the one-liner
            let k = chk.matches('\n').count();
            chk.replace("@K@", &k.to_string())
        }
    };
    match kind {
        ScriptKind::PowerShell => {
            let at = ps_header_end(&text);
            // the hashed region is [checker .. trailing marker): the header
            // stays outside (it is positionally protected by being first)
            let rest = &text[at..];
            let with_ph = format!("{rest}{placeholder_line}
");
            let hash2 = crate::sha256::sha256_hex(with_ph.as_bytes());
            let real_line = format!("{marker_prefix}{hash2}");
            let start_line = format!("# {tag}
");
            format!("{start_line}{head}{checker}{rest}{real_line}
", head = &text[..at])
        }
        ScriptKind::Batch => format!("{checker}{text}{real_line}
"),
    }
}

/// Debugger-present check prepended before the (obfuscated) script body.
/// Host-lock prelude (--js-domain-lock on scripts): the DNS hostname must
/// match one of the entries (exact or parent-domain suffix).
fn prepend_script_hostlock(text: &str, kind: ScriptKind, hosts: &[String]) -> String {
    let arr = hosts.iter()
        .map(|h| format!("'{}'", h.trim().trim_start_matches("http://").trim_start_matches("https://").split('/').next().unwrap_or("").to_lowercase().replace('\'', "")))
        .collect::<Vec<_>>().join(",");
    let ps = format!(
        "$_h = [Net.Dns]::GetHostName().ToLower()\n\
$_ok = $false\n\
foreach ($_d in @({arr})) {{ if ($_h -eq $_d -or $_h.EndsWith('.' + $_d)) {{ $_ok = $true }} }}\n\
if (!$_ok) {{ exit 1 }}\n");
    match kind {
        ScriptKind::PowerShell => {
            let at = ps_header_end(text);
            format!("{head}{ps}{rest}", head = &text[..at], rest = &text[at..])
        }
        ScriptKind::Batch => {
            let utf16: Vec<u8> = ps.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let enc = crate::zlib_b64::b64_encode(&utf16);
            format!(
                "@echo off\r\npowershell -NoProfile -EncodedCommand {enc}\r\nif errorlevel 1 exit /b 1\r\n{}",
                text
            )
        }
    }
}

/// Password-gate prelude: prompt + SHA-1 digest compare.
fn prepend_script_password(text: &str, kind: ScriptKind, digest_hex: &str) -> String {
    let ps = format!(
        "$_p = Read-Host 'Enter password'\n\
$_h = ([BitConverter]::ToString([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($_p)))).Replace('-', '')\n\
if ($_h -ne '{digest_hex}') {{ exit 1 }}\n");
    match kind {
        ScriptKind::PowerShell => {
            let at = ps_header_end(text);
            format!("{head}{ps}{rest}", head = &text[..at], rest = &text[at..])
        }
        ScriptKind::Batch => {
            let utf16: Vec<u8> = ps.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let enc = crate::zlib_b64::b64_encode(&utf16);
            format!(
                "@echo off\r\npowershell -NoProfile -EncodedCommand {enc}\r\nif errorlevel 1 exit /b 1\r\n{}",
                text
            )
        }
    }
}

/// Serial-gate prelude: prompt + offline rolling-hash validation (managed
/// parity). Batch delegates to an encoded PowerShell block.
fn prepend_script_serial(text: &str, kind: ScriptKind, seed: i32) -> String {
    let useed = seed as u32;
    let ps = format!(
        "$_s = (Read-Host 'Enter serial').Trim().ToUpper()\n\
if ($_s.Length -ne 17 -or $_s[8] -ne '-') {{ exit 1 }}\n\
$_a = [uint64]{useed}\n\
foreach ($_c in $_s.Substring(0, 8).ToCharArray()) {{ $_a = ($_a * 31 + [int]$_c) % 4294967296 }}\n\
if (('{{0:X8}}' -f $_a) -ne $_s.Substring(9, 8)) {{ exit 1 }}\n");
    match kind {
        ScriptKind::PowerShell => {
            let at = ps_header_end(text);
            format!("{head}{ps}{rest}", head = &text[..at], rest = &text[at..])
        }
        ScriptKind::Batch => {
            let utf16: Vec<u8> = ps.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let enc = crate::zlib_b64::b64_encode(&utf16);
            format!(
                "@echo off\r\npowershell -NoProfile -EncodedCommand {enc}\r\nif errorlevel 1 exit /b 1\r\n{}",
                text
            )
        }
    }
}

/// Machine/license lock prelude. PowerShell uses the registry provider and
/// RSACryptoServiceProvider (exactly the managed LockSpec semantics); Batch
/// delegates to an encoded PowerShell block reading the script path from an
/// environment variable.
fn prepend_script_locks(text: &str, kind: ScriptKind, hwid: Option<u64>, lic: Option<&(String, usize)>) -> String {
    let mut ps = String::new();
    ps.push_str("function _g { try { (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Cryptography').MachineGuid } catch { $null } }\n");
    if let Some(hw) = hwid {
        ps.push_str(&format!(
            "$_v = _g\nif ($_v) {{ $_h = [BitConverter]::ToUInt64([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($_v)), 0); if ($_v -and $_h -ne {hw}) {{ exit 1 }} }}\n"));
    }
    if let Some((blob64, siglen)) = lic {
        ps.push_str(&format!(
            "$_p = [IO.Path]::ChangeExtension($env:_LX, '.lic')\n\
if (!(Test-Path $_p)) {{ exit 1 }}\n\
$_d = [IO.File]::ReadAllBytes($_p)\n\
if ($_d.Length -lt {min} -or [BitConverter]::ToUInt32($_d, 0) -ne 0x3143494C) {{ exit 1 }}\n\
$_e = [BitConverter]::ToInt64($_d, 12)\n\
if ($_e -ne 0 -and [DateTime]::Now -gt [DateTime]$_e) {{ exit 1 }}\n\
$_m = [BitConverter]::ToUInt64($_d, 4)\n\
if ($_m -ne 0) {{ $_v = _g; if (!$_v) {{ exit 1 }}; if ([BitConverter]::ToUInt64([Security.Cryptography.SHA1]::Create().ComputeHash([Text.Encoding]::UTF8.GetBytes($_v)), 0) -ne $_m) {{ exit 1 }} }}\n\
$_r = New-Object Security.Cryptography.RSACryptoServiceProvider\n\
$_r.ImportCspBlob([Convert]::FromBase64String('{blob64}'))\n\
if (!$_r.VerifyData($_d[0..19], (New-Object Security.Cryptography.SHA1Managed), $_d[20..{sigend}])) {{ exit 1 }}\n",
            min = 20 + siglen, blob64 = blob64, sigend = 20 + siglen - 1));
    }
    match kind {
        ScriptKind::PowerShell => {
            // $PSCommandPath plays the role of %~f0
            let body = ps.replace("$env:_LX", "$PSCommandPath");
            let at = ps_header_end(text);
            format!("{head}{body}{rest}", head = &text[..at], rest = &text[at..])
        }
        ScriptKind::Batch => {
            // -EncodedCommand wants base64 of the UTF-16LE script
            let utf16: Vec<u8> = ps.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
            let enc = crate::zlib_b64::b64_encode(&utf16);
            format!(
                "@echo off
set \"_LX=%~f0\"
powershell -NoProfile -EncodedCommand {enc}
if errorlevel 1 exit /b 1
{}",
                text
            )
        }
    }
}


/// Expiry prelude: valid THROUGH `day` (local time). Batch delegates the
/// date math to PowerShell (present on every supported Windows) because
/// %DATE% parsing is locale-dependent.
fn prepend_script_expiry(text: &str, kind: ScriptKind, day: &str) -> String {
    match kind {
        ScriptKind::Batch => format!(
            "@echo off\r\nfor /f %%i in ('powershell -NoProfile -C \"if((Get-Date) -ge (Get-Date '{day}').AddDays(1)){{1}}else{{0}}\"') do if %%i==1 exit /b 1\r\n{}",
            text
        ),
        ScriptKind::PowerShell => {
            let at = ps_header_end(text);
            format!(
                "{head}if ((Get-Date) -ge (Get-Date '{day}').AddDays(1)) {{ exit 1 }}\n{rest}",
                head = &text[..at],
                rest = &text[at..]
            )
        },
    }
}

fn prepend_script_anti_debug(text: &str, kind: ScriptKind) -> String {
    match kind {
        ScriptKind::Batch => format!(
            "@echo off
tasklist | findstr /i \"x64dbg.exe x32dbg.exe ollydbg.exe windbg.exe idaq.exe idaq64.exe\" >nul
if not errorlevel 1 exit /b 1
{}",
            text
        ),
        ScriptKind::PowerShell => {
            // must stay AFTER #Requires/param: param has to remain the first
            // statement, #Requires the first directive
            let at = ps_header_end(text);
            format!(
                "{head}if ([System.Diagnostics.Debugger]::IsAttached) {{ exit 1 }}
if ($Host.Name -match 'ISE|Visual Studio') {{ exit 1 }}
{rest}",
                head = &text[..at],
                rest = &text[at..]
            )
        },
    }
}

// ---------------------------------------------------------------- tests ----
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_basic() {
        let src = "@echo off
set NAME=world
set /a COUNT=1
echo Hello %NAME% %COUNT%
if \"%NAME%\"==\"world\" echo yes
";
        let out = obfuscate_batch(src, &ScriptOptions::default()).unwrap();
        assert!(!out.contains("%NAME%"), "NAME refs renamed");
        assert!(!out.contains("COUNT"), "COUNT refs renamed");
        assert!(out.contains("_0x"), "rename applied");
        assert!(out.to_lowercase().contains("hello"));
    }

    #[test]
    fn ps_vars_and_strings() {
        let src = "$name = 'secret-value'\nWrite-Output $name\n";
        let opts = ScriptOptions { obfuscate_strings: true, ..Default::default() };
        let out = obfuscate_powershell(src, &opts).unwrap();
        assert!(!out.contains("$name"));
        assert!(!out.contains("'secret-value'"));
        assert!(out.contains("[char]"));
    }

    #[test]
    fn ps_specials_untouched() {
        let src = "$_ | ForEach-Object { $env:PATH; $script:x = 1; $true }\n";
        let out = obfuscate_powershell(src, &ScriptOptions::default()).unwrap();
        assert!(out.contains("$_"));
        assert!(out.contains("$env:PATH"));
        assert!(out.contains("$script:x"));
        assert!(out.contains("$true"));
    }
}

// ============================================================ minify ======

/// Minify a script for the -c (compression) path: comments and blank lines
/// removed, trailing whitespace stripped - nothing that changes execution.
/// Batch: `rem`/`::` comment lines dropped. PowerShell: full-line `#`
/// comments dropped with block-comment (`<# #>`) and here-string
/// (`@"..."@` / `@'...'@`) awareness; inline trailing comments are NOT
/// touched (string-safety requires a real parser).
pub fn minify_script(source: &str, kind: ScriptKind) -> Result<String> {
    match kind {
        ScriptKind::Batch => Ok(minify_batch(source)),
        ScriptKind::PowerShell => Ok(minify_powershell(source)),
    }
}

fn minify_batch(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    for line in source.lines() {
        let stripped = line.trim_end();
        if stripped.trim().is_empty() {
            continue;
        }
        // comment lines: optional '@' then 'rem ...' or ':: ...'
        let body = stripped.trim_start();
        let body_noat = body.strip_prefix('@').map(str::trim_start).unwrap_or(body);
        if body_noat.len() >= 3 && body_noat[..3].eq_ignore_ascii_case("rem")
            && body_noat.as_bytes().get(3).map(|&b| b == b' ' || b == b'\t').unwrap_or(true)
        {
            continue;
        }
        if body_noat.starts_with("::") {
            continue;
        }
        out.push_str(stripped);
        out.push('\n');
    }
    out
}

fn minify_powershell(source: &str) -> String {
    let mut out = String::with_capacity(source.len());
    let mut in_block = false;   // <# ... #>
    let mut in_hstring = false; // @"..."@ / @'...'@
    let mut h_dquote = false;
    for line in source.lines() {
        let stripped = line.trim_end();
        if in_block {
            if stripped.contains("#>") {
                in_block = false;
            }
            continue;
        }
        if in_hstring {
            let closer = if h_dquote { DQ_CLOSE } else { "'@" };
            if stripped.starts_with(closer) {
                in_hstring = false;
                out.push_str(stripped);
                out.push(NL);
            } else if !stripped.trim().is_empty() {
                out.push_str(stripped);
                out.push(NL);
            }
            continue;
        }
        if stripped.trim().is_empty() {
            continue;
        }
        let body = stripped.trim_start();
        if body.starts_with("<#") && !body.contains("#>") {
            in_block = true;
            continue;
        }
        if body.starts_with("#") {
            continue; // full-line comment
        }
        // here-string opener: '@"' (or '@'') whose closer is not on the same line
        let opener = if body.contains(DQ_OPEN) { Some((body.find(DQ_OPEN).unwrap(), true)) }
            else if body.contains("@'") { Some((body.find("@'").unwrap(), false)) }
            else { None };
        if let Some((at, dq)) = opener {
            let rest = &body[at + 2..];
            let closes_same = if dq { rest.contains(DQ_CLOSE) } else { rest.contains("'@") };
            if !closes_same {
                in_hstring = true;
                h_dquote = dq;
                out.push_str(stripped);
                out.push(NL);
                continue;
            }
        }
        out.push_str(stripped);
        out.push(NL);
    }
    out
}

const NL: char = '\n';
const DQ_OPEN: &str = "@\"";
const DQ_CLOSE: &str = "\"@";
