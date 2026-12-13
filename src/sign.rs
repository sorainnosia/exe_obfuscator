//! --sign-pfx: Authenticode re-signing of the protected output.
//!
//! Protection passes strip the original certificate (modifications invalidate
//! it), so the output ships unsigned unless re-signed - and a valid signature
//! is the single biggest lever against SmartScreen / AV false positives.
//!
//! Two backends:
//!   1. signtool.exe when found on PATH (Windows SDK)
//!   2. PowerShell Set-AuthenticodeSignature with an X509Certificate2 loaded
//!      from the PFX - available on every Windows machine, no SDK needed
//!
//! Folder outputs sign every .exe/.dll directly inside the folder.

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};
use std::process::Command;

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(format!("{name}.exe"));
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn targets(output: &Path) -> Vec<PathBuf> {
    if output.is_file() {
        // only PE files are Authenticode-signable; anything else (scripts)
        // yields an empty list so the caller reports "nothing to sign"
        let ext = output.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
        return if matches!(ext.as_str(), "exe" | "dll") {
            vec![output.to_path_buf()]
        } else {
            Vec::new()
        };
    }
    let mut v = Vec::new();
    if let Ok(rd) = std::fs::read_dir(output) {
        for e in rd.flatten() {
            let p = e.path();
            let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
            if p.is_file() && (ext == "exe" || ext == "dll") {
                v.push(p);
            }
        }
    }
    v.sort();
    v
}

/// Sign every target. Returns the number signed. Hard error when nothing
/// could be signed or a backend reports failure.
pub fn sign_output(output: &Path, pfx: &Path, password: &str, ts_url: &str) -> Result<usize> {
    anyhow::ensure!(pfx.is_file(), "--sign-pfx: certificate file not found: {}", pfx.display());
    let files = targets(output);
    anyhow::ensure!(!files.is_empty(), "--sign-pfx: no .exe/.dll targets at {}", output.display());

    if let Some(signtool) = which("signtool") {
        let mut cmd = Command::new(&signtool);
        cmd.arg("sign").arg("/fd").arg("sha256");
        if !ts_url.is_empty() {
            cmd.arg("/tr").arg(ts_url).arg("/td").arg("sha256");
        }
        cmd.arg("/f").arg(pfx);
        if !password.is_empty() {
            cmd.arg("/p").arg(password);
        }
        for f in &files {
            cmd.arg(f);
        }
        let out = cmd.output().context("run signtool")?;
        if !out.status.success() {
            anyhow::bail!("signtool failed ({}): {}", out.status,
                String::from_utf8_lossy(&out.stdout).trim());
        }
        return Ok(files.len());
    }

    // PowerShell fallback - no SDK required
    let list = files.iter().map(|f| f.to_string_lossy().replace('\'', "''"))
        .collect::<Vec<_>>().join("';'");
    let script = format!(
        "$ErrorActionPreference='Stop'\n\
         $pw = ConvertTo-SecureString -String '{}' -Force -AsPlainText\n\
         $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2('{}', $pw, 'PersistKeySet')\n\
         $files = @('{}')\n\
         $bad = 0\n\
         foreach ($f in $files) {{\n\
         \x20\x20$r = Set-AuthenticodeSignature -FilePath $f -Certificate $cert -HashAlgorithm SHA256{}\n\
         \x20\x20if ($r.Status -eq 'Valid' -or $r.Status -eq 'UnknownError') {{ Write-Output ('signed: ' + $f) }}\n\
         \x20\x20else {{ Write-Output ('FAILED: ' + $f + ' ' + $r.Status); $bad = 1 }}\n\
         }}\n\
         exit $bad\n",
        password.replace('\'', "''"),
        pfx.to_string_lossy().replace('\'', "''"),
        list,
        if ts_url.is_empty() { String::new() } else { format!(" -TimestampServer '{ts_url}'") },
    );
    let tmp = std::env::temp_dir().join(format!("obf_sign_{}.ps1", std::process::id()));
    std::fs::write(&tmp, &script).context("write signing script")?;
    let ps = which("powershell").unwrap_or_else(|| PathBuf::from("powershell"));
    let out = Command::new(&ps)
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(&tmp)
        .output();
    // the script embeds the PFX password - never leave it on disk, even when
    // the signing process failed to start
    let _ = std::fs::remove_file(&tmp);
    let out = out.context("run powershell signing")?;
    let so = String::from_utf8_lossy(&out.stdout);
    for line in so.lines().filter(|l| l.starts_with("signed:") || l.starts_with("FAILED:")) {
        println!("      {line}");
    }
    if !out.status.success() {
        let se = String::from_utf8_lossy(&out.stderr);
        anyhow::bail!("PowerShell signing failed: {} {}", so.trim(), se.trim());
    }
    Ok(files.len())
}
