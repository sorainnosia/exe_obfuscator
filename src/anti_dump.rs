//! Anti-dump protection (native): erase fingerprint data from the in-memory
//! header.
//!
//! The stub VirtualProtects the first header page PAGE_READWRITE and zeroes
//! the DOS stub text and Rich header region [0x40, e_lfanew). That data is
//! dead at runtime (the loader never reads it again; Rich-header readers are
//! static analysis tools), so the process is unaffected, while a memory dump
//! loses the compiler fingerprint and DOS-stub signatures.
//!
//! The MZ magic, e_lfanew, COFF header, optional header and SECTION TABLE are
//! deliberately left intact: RtlImageNtHeader validates the MZ signature and
//! its callers (CRT/SEH/stack-walk paths) run throughout the process lifetime
//! - wiping any of them crashes the process (verified empirically). Opt-in
//! via `--anti-dump`.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

pub struct AntiDumpProtection;

impl AntiDumpProtection {
    pub fn apply(pe_file: &mut PEFile) -> Result<()> {
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let vp_slot = match injector.ensure_import("kernel32.dll", "VirtualProtect") {
            Ok(slot) => slot,
            Err(e) => {
                println!("  [!] anti-dump: VirtualProtect import unavailable ({e}) - skipped");
                return Ok(());
            }
        };
        pe_file.set_data(injector.write());
        injector = PEInjector::new(pe_file.data.clone())?;

        let original_entry = injector.get_entry_point()?;
        let predicted = predict_next_section_rva(pe_file)
            .ok_or_else(|| anyhow::anyhow!("cannot predict anti-dump stub section RVA"))?;
        let stub = Self::build_stub(original_entry, predicted, vp_slot);
        let stub_rva = injector.add_section(".admp", stub, 0x6000_0020)?;
        anyhow::ensure!(stub_rva == predicted,
            "anti-dump stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
        injector.set_entry_point(stub_rva)?;
        pe_file.set_data(injector.write());
        println!("  [✓] Anti-dump header wipe added at RVA 0x{stub_rva:08X} (Rich header + DOS stub erased in memory; the on-disk file is unchanged)");
        Ok(())
    }

    fn build_stub(original_entry_rva: u32, stub_rva: u32, vp_iat: u32) -> Vec<u8> {
        let mut c: Vec<u8> = Vec::with_capacity(160);
        // save everything we touch (8 pushes keep 16-byte call alignment with
        // the 0x28 frame: 8 + 64 + 40 = 112 ≡ 0 mod 16). [rsp+0x20] is the
        // VirtualProtect old-protection out dword.
        c.extend_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x56, 0x57, 0x41, 0x50, 0x41, 0x51]);
        c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        // rbx = image base (RIP-relative self address; never PEB.ImageBase,
        // which is the host process base for a DLL)
        let base_call = c.len();
        c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // call +0
        c.push(0x5B);                                            // pop rbx
        c.extend_from_slice(&[0x48, 0x81, 0xEB]);               // sub rbx, imm32
        c.extend_from_slice(&(stub_rva + base_call as u32 + 5).to_le_bytes());

        // length of the dead region = e_lfanew - 0x40 (DOS stub text + Rich
        // header); both are pure slack at runtime.
        c.extend_from_slice(&[0x8B, 0x43, 0x3C]);               // mov eax, dword [rbx+0x3C]  (e_lfanew)
        c.extend_from_slice(&[0x83, 0xE8, 0x40]);               // sub eax, 0x40
        // VirtualProtect(base, 0x1000, PAGE_READWRITE, &old@[rsp+0x20])
        // (the wipe pointer is (re)loaded AFTER the call: edx, the VP size
        // argument, shares rdx with it)
        c.extend_from_slice(&[0x89, 0x44, 0x24, 0x24]);         // mov [rsp+0x24], eax        (spill length; VP returns in eax)
        c.extend_from_slice(&[0x48, 0x8D, 0x0B]);               // lea rcx, [rbx]
        c.extend_from_slice(&[0xBA, 0x00, 0x10, 0x00, 0x00]);   // mov edx, 0x1000
        c.extend_from_slice(&[0x41, 0xB8, 0x04, 0x00, 0x00, 0x00]); // mov r8d, 4 (PAGE_READWRITE)
        c.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x20]);   // lea r9, [rsp+0x20]
        c.extend_from_slice(&[0x48, 0x8D, 0x83]);               // lea rax, [rbx + vp_iat]
        c.extend_from_slice(&vp_iat.to_le_bytes());
        c.extend_from_slice(&[0xFF, 0x10]);                     // call [rax]
        c.extend_from_slice(&[0x85, 0xC0]);                     // test eax, eax
        c.push(0x74); let jz_skip = c.len(); c.push(0);         // jz skip (fail-open)
        c.extend_from_slice(&[0x8B, 0x44, 0x24, 0x24]);         // mov eax, [rsp+0x24]        (restore length)
        c.extend_from_slice(&[0x48, 0x8D, 0x53, 0x40]);         // lea rdx, [rbx+0x40] (REX.W)
        // zero [base+0x40, base+e_lfanew) with dword stores (e_lfanew is 8-aligned)
        c.extend_from_slice(&[0x31, 0xC9]);                     // xor ecx, ecx
        let zloop = c.len();
        c.extend_from_slice(&[0x89, 0x0A]);                     // mov [rdx], ecx
        c.extend_from_slice(&[0x48, 0x83, 0xC2, 0x04]);         // add rdx, 4
        c.extend_from_slice(&[0x83, 0xE8, 0x04]);               // sub eax, 4
        c.push(0x75); c.push((zloop as i64 - (c.len() as i64 + 1)) as u8); // jnz zloop (disp measured from its own byte)
        let skip = c.len();
        c[jz_skip] = (skip as i64 - (jz_skip as i64 + 1)) as u8;
        // restore + tail jump to the original entry (same pattern as the
        // anti-debug stub: RIP-relative self-addressing, then add entry RVA)
        c.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28]);         // add rsp, 0x28
        c.extend_from_slice(&[0x41, 0x59, 0x41, 0x58, 0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58]);
        let tail_call = c.len();
        c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // call +0
        c.push(0x58);                                            // pop rax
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
    let data = &pe_file.data;
    let pe = pe_file.pe_header_offset;
    if pe + 24 > data.len() { return None }
    let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
    let optsz = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    let soff = pe + 24 + optsz;
    if nsec == 0 || soff + nsec * 40 > data.len() { return None }
    let last = soff + (nsec - 1) * 40;
    let vs = u32::from_le_bytes([data[last + 8], data[last + 9], data[last + 10], data[last + 11]]);
    let va = u32::from_le_bytes([data[last + 12], data[last + 13], data[last + 14], data[last + 15]]);
    let opt = pe + 24;
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    if magic != 0x20B { return None } // anti-dump stub is x64 assembly only
    let sa_off = opt + 32;
    let sa = u32::from_le_bytes([data[sa_off], data[sa_off + 1], data[sa_off + 2], data[sa_off + 3]]) as usize;
    if sa == 0 { return None }
    let end = va as usize + vs as usize;
    Some(((end + sa - 1) / sa * sa) as u32)
}
