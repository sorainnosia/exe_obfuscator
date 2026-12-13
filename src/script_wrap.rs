//! Layered self-decoding script wrappers (the script-in-a-script feature
//! basic obfuscators ship): the obfuscated script is base64-rolled N times
//! behind an outer launcher. Any edit breaks a layer's decoding.
//!
//! Batch: the payload is chunked into `echo` lines, decoded by certutil
//! (present since Windows 7), run from a temp file with the original
//! arguments, and the temp files plus exit code are propagated/cleaned. The
//! base64 alphabet is echo-safe, so the payload reaches certutil verbatim.
//!
//! PowerShell: the payload is UTF-16LE + base64 (the -EncodedCommand wire
//! format) and revived through [Convert]::FromBase64String + iex.

/// One launcher layer around a batch payload.
pub fn wrap_batch_layer(payload: &str) -> String {
    let b64 = crate::zlib_b64::b64_encode(payload.as_bytes());
    let mut lines: Vec<String> = Vec::with_capacity(b64.len() / 900 + 8);
    lines.push("@echo off".into());
    lines.push("setlocal".into());
    lines.push("set \"t=%TEMP%\\~w%RANDOM%%RANDOM%.bat\"".into());
    for chunk in b64.as_bytes().chunks(900) {
        let s = std::str::from_utf8(chunk).unwrap();
        lines.push(format!("echo {s}>>\"%t%.b64\""));
    }
    lines.push("certutil -decode \"%t%.b64\" \"%t%\" >nul 2>nul || exit /b 1".into());
    lines.push("call \"%t%\" %*".into());
    lines.push("set \"rc=%ERRORLEVEL%\"".into());
    lines.push("del /q \"%t%.b64\" \"%t%\" >nul 2>nul".into());
    lines.push("exit /b %rc%".into());
    lines.join("\r\n")
}

/// One launcher layer around a PowerShell payload.
pub fn wrap_ps_layer(payload: &str) -> String {
    let wide: Vec<u8> = payload
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let b64 = crate::zlib_b64::b64_encode(&wide);
    // chunk-concatenated single-quoted literals: safe for any payload content
    let mut expr = String::with_capacity(b64.len() + 64);
    expr.push('\'');
    for chunk in b64.as_bytes().chunks(900) {
        if expr.len() > 1 {
            expr.push_str("'+'");
        }
        expr.push_str(std::str::from_utf8(chunk).unwrap());
    }
    expr.push('\'');
    // & <scriptblock> @args: invoking with arguments binds the payload's
    // param() block (iex would leave it unbound)
    format!(
        "$x={};&([ScriptBlock]::Create([Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($x))))@args\r\n",
        expr
    )
}
