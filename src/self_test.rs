//! --self-test: after the output is written, run the ORIGINAL and the
//! OBFUSCATED file side by side and compare behavior.
//!
//! - console executables / scripts: same arguments, compare exit code and
//!   stdout bytes (stderr is ignored - obfuscated builds may legitimately
//!   print different diagnostics there)
//! - GUI-subsystem executables: launch both, wait a few seconds, and require
//!   the same liveness classification (both still running -> killed -> pass,
//!   or both exited with the same code)
//! - scripts run through their interpreter when it is on PATH (node/python)
//!
//! Purely opt-in; intended for CI ("did the protection break my app?").

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

enum Outcome {
    Done { code: i32, stdout: Vec<u8> },
    Alive, // GUI probe: still running when the grace period ended
    Timeout,
    SpawnErr(String),
}

fn run_captured(mut cmd: Command, timeout: Duration, gui_probe: bool) -> Outcome {
    cmd.stdout(Stdio::piped()).stderr(Stdio::null()).stdin(Stdio::null());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::SpawnErr(e.to_string()),
    };
    // drain stdout on a thread so a full pipe never deadlocks the child
    let mut out_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(p) = out_pipe.as_mut() {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                let stdout = reader.join().unwrap_or_default();
                return Outcome::Done { code: st.code().unwrap_or(-1), stdout };
            }
            Ok(None) => {
                if start.elapsed() > timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    return if gui_probe { Outcome::Alive } else { Outcome::Timeout };
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                let _ = child.kill();
                return Outcome::SpawnErr(e.to_string());
            }
        }
    }
}

/// Locate an interpreter on PATH (node / python).
fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for cand in [format!("{name}.exe"), format!("{name}.bat"), name.to_string()] {
            let p = dir.join(&cand);
            if p.is_file() {
                return Some(p);
            }
        }
    }
    None
}

/// PE subsystem: 2 = WINDOWS_GUI, 3 = CONSOLE. None when not a parseable PE.
fn pe_is_gui(path: &Path) -> Option<bool> {
    let d = std::fs::read(path).ok()?;
    if d.len() < 0x40 || &d[0..2] != b"MZ" {
        return None;
    }
    let pe = u32::from_le_bytes(d[0x3C..0x40].try_into().ok()?) as usize;
    if pe + 24 + 70 > d.len() {
        return None;
    }
    let sub = u16::from_le_bytes(d[pe + 24 + 68..pe + 24 + 70].try_into().ok()?);
    Some(sub == 2)
}

fn make_cmd(interpreter: Option<&(PathBuf, Vec<String>)>, target: &Path, extra: &[String]) -> Command {
    let mut c = match interpreter {
        Some((i, pre)) => {
            let mut c = Command::new(i);
            c.args(pre);
            c.arg(target);
            c
        }
        None => Command::new(target),
    };
    c.args(extra);
    c
}

/// Absolute path without the \\?\ verbatim prefix (fs::canonicalize adds it
/// on Windows; node and many interpreters choke on verbatim paths).
fn abs_path(p: &Path) -> PathBuf {
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let s = c.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if let Some(unc) = rest.strip_prefix("UNC\\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        return PathBuf::from(rest);
    }
    c
}

/// Run the self-test. Returns Err on a detected behavior difference.
pub fn run(inputs: &[PathBuf], output: &Path, test_args: &str, timeout_secs: u64) -> anyhow::Result<()> {
    if inputs.len() != 1 {
        println!("  [i] --self-test: skipped (multi-input / folder mode)");
        return Ok(());
    }
    if output.is_dir() {
        println!("  [i] --self-test: skipped (output is a folder)");
        return Ok(());
    }
    let input = &inputs[0];
    let ext = output.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    let interpreter: Option<(PathBuf, Vec<String>)> = match ext.as_str() {
        "exe" => None,
        "js" | "mjs" | "cjs" | "ts" => match which("node") {
            Some(n) => Some((n, Vec::new())),
            None => {
                println!("  [i] --self-test: node not on PATH - skipped");
                return Ok(());
            }
        },
        "py" => match which("python").or_else(|| which("py")) {
            Some(p) => Some((p, Vec::new())),
            None => {
                println!("  [i] --self-test: python not on PATH - skipped");
                return Ok(());
            }
        },
        "bat" | "cmd" => match which("cmd") {
            Some(c) => Some((c, vec!["/c".to_string()])),
            None => {
                println!("  [i] --self-test: cmd not on PATH - skipped");
                return Ok(());
            }
        },
        "ps1" => match which("powershell") {
            Some(p) => Some((p, vec!["-NoProfile".to_string(),
                "-ExecutionPolicy".to_string(), "Bypass".to_string(), "-File".to_string()])),
            None => {
                println!("  [i] --self-test: powershell not on PATH - skipped");
                return Ok(());
            }
        },
        other => {
            println!("  [i] --self-test: no runner for .{other} outputs - skipped");
            return Ok(());
        }
    };
    let extra: Vec<String> = test_args
        .split_whitespace()
        .map(|s| s.to_string())
        .collect();
    // CreateProcess does not search the current directory for bare names
    // ("program not found" for `foo.exe` sitting right here) - absolutize
    let input = &abs_path(input);
    let output_abs = abs_path(output);
    let output = &output_abs;
    // a missing target must be a loud error, never a "both failed the same
    // way" pass (a nonexistent file exits 1 under every interpreter)
    anyhow::ensure!(input.is_file(), "--self-test: input {} not found", input.display());
    anyhow::ensure!(output.is_file(),
        "--self-test: output {} not found (pipeline wrote a different name?)",
        output.display());
    let timeout = Duration::from_secs(timeout_secs.max(1));
    let gui = interpreter.is_none() && pe_is_gui(output).unwrap_or(false);
    println!("  [*] --self-test: running original and obfuscated output{}...",
        if gui { " (GUI liveness probe)" } else { "" });

    let grace = if gui { timeout.min(Duration::from_secs(5)) } else { timeout };
    let orig = run_captured(make_cmd(interpreter.as_ref(), input, &extra), grace, gui);
    let obf = run_captured(make_cmd(interpreter.as_ref(), output, &extra), grace, gui);

    let describe = |o: &Outcome| -> String {
        match o {
            Outcome::Done { code, stdout } => format!("exit={} stdout={}B", code, stdout.len()),
            Outcome::Alive => "alive (killed after grace period)".to_string(),
            Outcome::Timeout => "timeout".to_string(),
            Outcome::SpawnErr(e) => format!("spawn error: {e}"),
        }
    };
    let pass = match (&orig, &obf) {
        (Outcome::Done { code: c1, stdout: s1 }, Outcome::Done { code: c2, stdout: s2 }) => {
            c1 == c2 && s1 == s2
        }
        (Outcome::Alive, Outcome::Alive) => true,
        (Outcome::Timeout, Outcome::Timeout) => true, // same (non-)behavior
        _ => false,
    };
    if pass {
        println!("  [✓] self-test PASS (original: {}; obfuscated: {})",
            describe(&orig), describe(&obf));
        Ok(())
    } else {
        println!("  [✗] SELF-TEST FAILED");
        println!("      original:   {}", describe(&orig));
        println!("      obfuscated: {}", describe(&obf));
        if let (Outcome::Done { stdout: s1, .. }, Outcome::Done { stdout: s2, .. }) = (&orig, &obf) {
            if s1 != s2 {
                let n = s1.len().min(s2.len());
                let at = (0..n).find(|&i| s1[i] != s2[i]).unwrap_or(n);
                println!("      first stdout difference at byte {at}");
            }
        }
        anyhow::bail!("self-test failed: obfuscated output behaves differently (see above)")
    }
}
