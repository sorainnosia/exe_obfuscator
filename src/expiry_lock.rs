//! Distribution expiry lock (native): the protected app deliberately crashes
//! at startup once the current date passes the baked expiry day.
//!
//! The stub reads the kernel-maintained SystemTime FILETIME out of
//! KUSER_SHARED_DATA (0x7FFE0014 - LowPart followed by High1Part form one
//! contiguous u64), so it needs NO imports and works identically for EXEs and
//! DLLs (no image-base or PEB dependency, idempotent across DLL attach
//! events). The comparison day is UTC: the threshold is 00:00 of the day
//! AFTER the given date, so the app stays valid through the whole expiry day
//! (the managed --expire-date uses local time; the difference is documented
//! in the flag help).
//!
//! On expiry the stub executes UD2 (STATUS_ILLEGAL_INSTRUCTION) - the same
//! deliberate-crash style the anti-tamper layer uses. Opt-in via
//! `--expire-date`.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

/// Days from civil date (Howard Hinnant's algorithm), relative to 1970-01-01.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;                                     // [0, 399]
    let mp = ((m + 9) % 12) as i64;                              // [0, 11] (Mar=0)
    let doy = (153 * mp + 2) / 5 + (d as i64 - 1);               // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;             // [0, 146096]
    era * 146097 + doe - 719468
}

/// FILETIME (100ns ticks since 1601-01-01 UTC) of 00:00 on the day AFTER
/// `yyyy-mm-dd` - i.e. the instant the lock engages.
pub fn expiry_filetime(yyyy_mm_dd: &str) -> Result<u64> {
    let mut it = yyyy_mm_dd.trim().split('-');
    let y: i64 = it.next().and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("bad date '{yyyy_mm_dd}' (want YYYY-MM-DD)"))?;
    let mo: u32 = it.next().and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("bad date '{yyyy_mm_dd}' (want YYYY-MM-DD)"))?;
    let dy: u32 = it.next().and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow::anyhow!("bad date '{yyyy_mm_dd}' (want YYYY-MM-DD)"))?;
    if it.next().is_some() || !(1..=12).contains(&mo) || !(1..=31).contains(&dy) || y < 1601 {
        anyhow::bail!("date flags: bad date '{yyyy_mm_dd}' (want YYYY-MM-DD, year >= 1601)");
    }
    let days = days_from_civil(y, mo, dy) + 1; // valid THROUGH the given day
    let secs1601 = (days + 134_774) * 86_400;  // 1601-01-01 -> 1970-01-01 = 134774 days
    Ok((secs1601 as u64) * 10_000_000)
}

pub struct ExpiryLock;

impl ExpiryLock {
    pub fn apply(pe_file: &mut PEFile, expiry_ft: u64, notbefore_ft: u64) -> Result<()> {
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        let predicted = predict_next_section_rva(pe_file)
            .ok_or_else(|| anyhow::anyhow!("cannot predict expiry stub section RVA"))?;
        let stub = Self::build_stub(original_entry, predicted, expiry_ft, notbefore_ft);
        let stub_rva = injector.add_section(".xlock", stub, 0x6000_0020)?;
        anyhow::ensure!(stub_rva == predicted,
            "expiry stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
        injector.set_entry_point(stub_rva)?;
        pe_file.set_data(injector.write());
        if notbefore_ft != 0 {
            println!("  [✓] Expiry lock added at RVA 0x{stub_rva:08X} (native; UTC day boundary, deliberate crash outside the validity window)");
        } else {
            println!("  [✓] Expiry lock added at RVA 0x{stub_rva:08X} (native; UTC day boundary, deliberate crash after expiry)");
        }
        Ok(())
    }

    fn build_stub(original_entry_rva: u32, stub_rva: u32, expiry_ft: u64, notbefore_ft: u64) -> Vec<u8> {
        let mut c: Vec<u8> = Vec::with_capacity(64);
        c.extend_from_slice(&[0x50, 0x51]);                     // push rax, rcx
        // rax = current system time (KUSER_SHARED_DATA.SystemTime: LowPart at
        // +0x14 immediately followed by High1Part - one contiguous u64)
        c.extend_from_slice(&[0x48, 0xA1]);                     // movabs rax, [imm64]
        c.extend_from_slice(&0x7FFE_0014u64.to_le_bytes());
        c.extend_from_slice(&[0x48, 0xB9]);                     // movabs rcx, expiry
        c.extend_from_slice(&expiry_ft.to_le_bytes());
        c.extend_from_slice(&[0x48, 0x39, 0xC8]);               // cmp rax, rcx
        c.push(0x72); let jb_ok = c.len(); c.push(0);           // jb ok (still valid)
        c.extend_from_slice(&[0x0F, 0x0B]);                     // ud2 (expired)
        let ok = c.len();
        c[jb_ok] = (ok as i64 - (jb_ok as i64 + 1)) as u8;
        // --not-before embargo: crash when now < the baked date. 0 = disabled
        // (cmp rax,0 / jb never fires - rax is an unsigned FILETIME)
        c.extend_from_slice(&[0x48, 0xB9]);                     // movabs rcx, notbefore
        c.extend_from_slice(&notbefore_ft.to_le_bytes());
        c.extend_from_slice(&[0x48, 0x39, 0xC8]);               // cmp rax, rcx
        c.push(0x73); let jae_ok = c.len(); c.push(0);          // jae ok (past embargo)
        c.extend_from_slice(&[0x0F, 0x0B]);                     // ud2 (too early)
        let ok2 = c.len();
        c[jae_ok] = (ok2 as i64 - (jae_ok as i64 + 1)) as u8;
        c.extend_from_slice(&[0x59, 0x58]);                     // pop rcx, rax
        // tail jump to the previous entry (rip-relative self address + RVA)
        let tail_call = c.len();
        c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]);   // call +0
        c.push(0x58);                                           // pop rax
        c.extend_from_slice(&[0x48, 0x2D]);                     // sub rax, imm32
        c.extend_from_slice(&(stub_rva + tail_call as u32 + 5).to_le_bytes());
        c.extend_from_slice(&[0x48, 0x05]);                     // add rax, original_entry
        c.extend_from_slice(&original_entry_rva.to_le_bytes());
        c.extend_from_slice(&[0xFF, 0xE0]);                     // jmp rax
        c
    }
}

/// Predict the RVA PEInjector::add_section() will assign next (align_up of the
/// last section's va + virtual_size to SectionAlignment), read straight from
/// the image bytes.
fn predict_next_section_rva(pe_file: &PEFile) -> Option<u32> {
    predict_next_section_rva_pub(pe_file)
}

/// Shared with the native lock stubs (same add_section prediction contract).
pub fn predict_next_section_rva_pub(pe_file: &PEFile) -> Option<u32> {
    let data = &pe_file.data;
    let pe = pe_file.pe_header_offset;
    if pe + 24 > data.len() { return None }
    let optsz = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    let opt = pe + 24;
    if opt + 40 > data.len() { return None }
    let sa = u32::from_le_bytes(data[opt + 32..opt + 36].try_into().ok()?) as usize;
    if sa == 0 { return None }
    let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
    let soff = opt + optsz;
    if nsec == 0 || soff + nsec * 40 > data.len() { return None }
    let last = soff + (nsec - 1) * 40;
    let vs = u32::from_le_bytes(data[last + 8..last + 12].try_into().ok()?) as usize;
    let va = u32::from_le_bytes(data[last + 12..last + 16].try_into().ok()?) as usize;
    Some(((va + vs + sa - 1) / sa * sa) as u32)
}
