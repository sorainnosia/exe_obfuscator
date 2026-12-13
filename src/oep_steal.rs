//! OEP stealing (native): encrypt the original entry-point prologue.
//!
//! The first 16 bytes at the original entry point are encrypted with a
//! per-build LCG keystream and restored by a pre-entry stub (VirtualProtect +
//! in-place decrypt + jump). A static inspection or a naive dump therefore
//! shows ciphertext at the OEP instead of the real prologue; only the live
//! decryptor restores it. If the OEP range is already covered by whole-
//! function encryption (--encrypt-functions) the layer is skipped (the bytes
//! are already ciphertext). Opt-in via `--steal-oep`.
//!
//! The LCG constants match the native_shield keystream (1664525 / 1013904223)
//! so future whole-image tooling can share the decoder.

use anyhow::Result;
use rand::Rng;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

const LCG_MUL: u32 = 1664525;
const LCG_ADD: u32 = 1013904223;

/// Fixed steal size; clamped to the containing section at apply time.
pub const STEAL_LEN: u32 = 16;

pub struct OepSteal;

impl OepSteal {
    /// Apply with an explicit list of already-encrypted ranges (the
    /// `--encrypt-functions` plan) so the steal never double-encrypts.
    pub fn apply(pe_file: &mut PEFile, existing_ranges: &[(u32, u32)]) -> Result<()> {
        let entry = entry_rva(pe_file).ok_or_else(|| anyhow::anyhow!("no entry point"))?;
        let (sec_rva, sec_size) = containing_section(pe_file, entry)
            .ok_or_else(|| anyhow::anyhow!("entry RVA {entry:#x} not inside any section"))?;
        let room = sec_size - (entry - sec_rva);
        let len = STEAL_LEN.min(room);
        anyhow::ensure!(len >= 8, "less than 8 bytes of room at the OEP - cannot steal");

        if existing_ranges.iter().any(|&(r, l)| entry >= r && entry < r + l) {
            println!("  [~] OEP bytes already encrypted by --encrypt-functions - steal skipped");
            return Ok(());
        }

        let key: u32 = crate::obf_rng::rng().gen();

        // PE32: same steal, decrypted by the shared x86 VirtualProtect/LCG
        // stub (pstr32) with a single-range table - identical semantics.
        {
            let opt0 = pe_file.pe_header_offset + 24;
            let is_pe32 = pe_file.data.get(opt0..opt0 + 2)
                .map(|m| u16::from_le_bytes([m[0], m[1]]) == 0x10B).unwrap_or(false);
            if is_pe32 {
                xor_range(pe_file, entry, len, key);
                let stub_rva = crate::native_locks_x86::NativeLocksX86::inject_pstr32(
                    pe_file, &[(entry, len)], key, LCG_MUL, LCG_ADD)?;
                println!("  [✓] OEP steal (x86): {len} bytes at RVA 0x{entry:08X} encrypted (restored by the pre-entry stub at 0x{stub_rva:08X})");
                return Ok(());
            }
        }

        // Encrypt the OEP bytes in place BEFORE building the stub image.
        xor_range(pe_file, entry, len, key);

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let vp_slot = match injector.ensure_import("kernel32.dll", "VirtualProtect") {
            Ok(s) => s,
            Err(e) => {
                println!("  [!] steal-oep: VirtualProtect import unavailable ({e}) - skipped");
                xor_range(pe_file, entry, len, key); // undo: keep the exe runnable
                return Ok(());
            }
        };
        pe_file.set_data(injector.write());
        injector = PEInjector::new(pe_file.data.clone())?;

        let original_entry = injector.get_entry_point()?;
        let predicted = predict_next_section_rva(pe_file)
            .ok_or_else(|| anyhow::anyhow!("cannot predict steal-oep stub section RVA"))?;
        let stub = Self::build_stub(original_entry, predicted, vp_slot, key, len);
        let stub_rva = injector.add_section(".oepx", stub, 0x6000_0020)?;
        anyhow::ensure!(stub_rva == predicted,
            "steal-oep stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");
        injector.set_entry_point(stub_rva)?;
        pe_file.set_data(injector.write());
        println!("  [✓] OEP steal: {len} bytes at RVA 0x{original_entry:08X} encrypted (restored by the pre-entry stub)");
        Ok(())
    }

    /// Entry stub: VirtualProtect(entry, len, RW), decrypt the stolen bytes
    /// in place with the LCG keystream, jump to the (now plaintext) OEP.
    fn build_stub(original_entry_rva: u32, stub_rva: u32, vp_iat: u32, key: u32, len: u32) -> Vec<u8> {
        let mut c: Vec<u8> = Vec::with_capacity(150);
        // 10 pushes (incl. r12/r13, which the stub uses and must preserve);
        // frame 0x28 keeps alignment: 8 + 80 + 40 = 128 ≡ 0 mod 16.
        c.extend_from_slice(&[
            0x50, 0x51, 0x52, 0x53, 0x56, 0x57,
            0x41, 0x50, 0x41, 0x51,             // push r8, r9
            0x41, 0x54, 0x41, 0x55,             // push r12, r13
        ]);
        c.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        // rbx = image base (RIP-relative self address; never PEB.ImageBase)
        let base_call = c.len();
        c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]); // call +0
        c.push(0x5B);                                            // pop rbx
        c.extend_from_slice(&[0x48, 0x81, 0xEB]);               // sub rbx, imm32
        c.extend_from_slice(&(stub_rva + base_call as u32 + 5).to_le_bytes());
        // r12 = entry VA = rbx + original_entry (r12 survives the VP call)
        c.extend_from_slice(&[0xB8]);                           // mov eax, imm32
        c.extend_from_slice(&original_entry_rva.to_le_bytes());
        c.extend_from_slice(&[0x48, 0x01, 0xD8]);               // add rax, rbx
        c.extend_from_slice(&[0x49, 0x89, 0xC4]);               // mov r12, rax
        // VirtualProtect(r12, len, PAGE_READWRITE, &old@[rsp+0x20])
        c.extend_from_slice(&[0x4C, 0x89, 0xE1]);               // mov rcx, r12
        c.extend_from_slice(&[0xBA]);                           // mov edx, imm32
        c.extend_from_slice(&len.to_le_bytes());
        c.extend_from_slice(&[0x41, 0xB8, 0x40, 0x00, 0x00, 0x00]); // mov r8d, 0x40 (PAGE_EXECUTE_READWRITE - the page must STAY executable)
        c.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x20]);   // lea r9, [rsp+0x20]
        c.extend_from_slice(&[0x48, 0x8D, 0x83]);               // lea rax, [rbx + vp_iat]
        c.extend_from_slice(&vp_iat.to_le_bytes());
        c.extend_from_slice(&[0xFF, 0x10]);                     // call [rax]
        c.extend_from_slice(&[0x85, 0xC0]);                     // test eax, eax
        c.push(0x74); let jz_skip = c.len(); c.push(0);         // jz skip (VP failure: entry stays ciphertext and faults - abnormal)
        // decrypt in place: LCG keystream, seed = key ^ original_entry
        c.extend_from_slice(&[0x41, 0xBD]);                     // mov r13d, imm32 (seed) (B8+rd, rd=101+REX.B)
        c.extend_from_slice(&(key ^ original_entry_rva).to_le_bytes());
        c.extend_from_slice(&[0xB9]);                           // mov ecx, imm32 (len)
        c.extend_from_slice(&len.to_le_bytes());
        c.extend_from_slice(&[0x4C, 0x89, 0xE7]);               // mov rdi, r12
        let dloop = c.len();
        c.extend_from_slice(&[0x44, 0x89, 0xE8]);               // mov eax, r13d
        c.extend_from_slice(&[0x69, 0xC0]);                     // imul eax, eax, LCG_MUL
        c.extend_from_slice(&LCG_MUL.to_le_bytes());
        c.extend_from_slice(&[0x05]);                           // add eax, LCG_ADD
        c.extend_from_slice(&LCG_ADD.to_le_bytes());
        c.extend_from_slice(&[0x41, 0x89, 0xC5]);               // mov r13d, eax
        c.extend_from_slice(&[0xC1, 0xE8, 0x10]);               // shr eax, 16
        c.extend_from_slice(&[0x30, 0x07]);                     // xor [rdi], al
        c.extend_from_slice(&[0x48, 0xFF, 0xC7]);               // inc rdi
        c.extend_from_slice(&[0xFF, 0xC9]);                     // dec ecx
        c.push(0x75); c.push((dloop as i64 - (c.len() as i64 + 1)) as u8); // jnz dloop
        let skip = c.len();
        c[jz_skip] = (skip as i64 - (jz_skip as i64 + 1)) as u8;
        // restore registers and tail-jump to the (decrypted) original entry
        c.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28]);         // add rsp, 0x28
        c.extend_from_slice(&[
            0x41, 0x5D, 0x41, 0x5C,             // pop r13, r12
            0x41, 0x59, 0x41, 0x58,             // pop r9, r8
            0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58, // pop rdi, rsi, rbx, rdx, rcx, rax
        ]);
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

fn entry_rva(pe: &PEFile) -> Option<u32> {
    let opt = pe.pe_header_offset + 24;
    let d = &pe.data;
    if opt + 20 > d.len() { return None }
    Some(u32::from_le_bytes(d[opt + 16..opt + 20].try_into().ok()?))
}

fn containing_section(pe: &PEFile, rva: u32) -> Option<(u32, u32)> {
    for s in &pe.sections {
        let vsize = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + vsize {
            return Some((s.virtual_address, vsize));
        }
    }
    None
}

fn xor_range(pe: &mut PEFile, rva: u32, len: u32, key: u32) {
    let off = rva_to_file_offset(pe, rva).expect("entry range mappable");
    let mut state = key ^ rva;
    for i in 0..len as usize {
        let v = state.wrapping_mul(LCG_MUL).wrapping_add(LCG_ADD);
        state = v;
        pe.data[off + i] ^= (v >> 16) as u8;
    }
}

fn rva_to_file_offset(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let vsize = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + vsize {
            return Some(s.raw_address as usize + (rva - s.virtual_address) as usize);
        }
    }
    None
}

/// Predict the RVA PEInjector::add_section() will assign next.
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
    if magic != 0x20B { return None } // steal stub is x64 assembly only
    let sa_off = opt + 32;
    let sa = u32::from_le_bytes([data[sa_off], data[sa_off + 1], data[sa_off + 2], data[sa_off + 3]]) as usize;
    if sa == 0 { return None }
    let end = va as usize + vs as usize;
    Some(((end + sa - 1) / sa * sa) as u32)
}
