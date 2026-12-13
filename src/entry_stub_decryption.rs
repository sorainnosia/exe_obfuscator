/// Entry Point Stub String Decryption - WORKING IMPLEMENTATION
///
/// This module implements working string encryption by adding a decryption stub
/// at the entry point that decrypts all strings before jumping to the original entry.
///
/// Architecture:
/// 1. Scan for safe strings (unreferenced by direct code)
/// 2. Encrypt them with XOR
/// 3. Generate decryption stub assembly
/// 4. Add .stub section
/// 5. Redirect entry point to stub
/// 6. Stub decrypts → jumps to original entry
///
/// This WORKS because decryption happens before any code execution.

use anyhow::Result;
use rand::Rng;
use crate::pe_injector::PEInjector;
use crate::reference_patcher::{find_string_references, scan_for_string_rvas};
use crate::advanced_obfuscator::{PEFile, SectionInfo};
use std::collections::HashSet;

#[derive(Debug, Clone)]
pub struct EncryptedString {
    pub rva: u32,           // String RVA in image
    pub length: usize,      // String length
    pub xor_key: u8,        // XOR encryption key
}

pub struct EntryStubDecryption {
    pub encrypted_strings: Vec<EncryptedString>,
    pub original_entry_point: u32,
    pub stub_rva: u32,
}

impl EntryStubDecryption {
    /// Parse import table to find actual range of all import-related RVAs
    fn parse_import_table_range(data: &[u8], import_rva: u32, _import_size: u32) -> (u32, u32) {
        // Convert import RVA to file offset
        let import_offset = Self::rva_to_offset(data, import_rva);
        if import_offset == 0 {
            return (import_rva, import_rva + 1000); // Fallback
        }

        let mut min_rva = import_rva;
        let mut max_rva = import_rva;

        // Parse import directory table (array of IMAGE_IMPORT_DESCRIPTOR, 20 bytes each)
        let mut desc_offset = import_offset;
        loop {
            if desc_offset + 20 > data.len() {
                break;
            }

            // Read IMAGE_IMPORT_DESCRIPTOR fields
            let original_first_thunk = u32::from_le_bytes([
                data[desc_offset],
                data[desc_offset + 1],
                data[desc_offset + 2],
                data[desc_offset + 3],
            ]);
            let name_rva = u32::from_le_bytes([
                data[desc_offset + 12],
                data[desc_offset + 13],
                data[desc_offset + 14],
                data[desc_offset + 15],
            ]);
            let first_thunk = u32::from_le_bytes([
                data[desc_offset + 16],
                data[desc_offset + 17],
                data[desc_offset + 18],
                data[desc_offset + 19],
            ]);

            // NULL descriptor marks end
            if name_rva == 0 {
                break;
            }

            // Update min/max to include this descriptor
            min_rva = min_rva.min(import_rva);
            max_rva = max_rva.max(desc_offset as u32 - import_offset as u32 + import_rva + 20);

            // Include DLL name RVA
            if name_rva > 0 {
                min_rva = min_rva.min(name_rva);
                // Assume DLL name is max 260 characters
                max_rva = max_rva.max(name_rva + 260);
            }

            // Parse Import Name Table (INT) or Import Address Table (IAT)
            let thunk_rva = if original_first_thunk > 0 {
                original_first_thunk
            } else {
                first_thunk
            };

            if thunk_rva > 0 {
                let thunk_offset = Self::rva_to_offset(data, thunk_rva);
                if thunk_offset > 0 && thunk_offset < data.len() {
                    let mut thunk_idx = 0;
                    loop {
                        let entry_offset = thunk_offset + (thunk_idx * 8);
                        if entry_offset + 8 > data.len() {
                            break;
                        }

                        let entry = u64::from_le_bytes([
                            data[entry_offset],
                            data[entry_offset + 1],
                            data[entry_offset + 2],
                            data[entry_offset + 3],
                            data[entry_offset + 4],
                            data[entry_offset + 5],
                            data[entry_offset + 6],
                            data[entry_offset + 7],
                        ]);

                        if entry == 0 {
                            break; // NULL entry marks end
                        }

                        // Check if it's ordinal import (high bit set)
                        if (entry & 0x8000000000000000) == 0 {
                            // It's a name import - RVA to IMAGE_IMPORT_BY_NAME
                            let name_table_rva = (entry & 0x7FFFFFFF) as u32;
                            if name_table_rva > 0 {
                                min_rva = min_rva.min(name_table_rva);
                                // Assume function name is max 256 characters + 2 bytes hint
                                max_rva = max_rva.max(name_table_rva + 258);
                            }
                        }

                        thunk_idx += 1;
                        if thunk_idx > 1000 {
                            break; // Safety limit
                        }
                    }
                }
            }

            desc_offset += 20; // Next descriptor
            if (desc_offset - import_offset) > 10000 {
                break; // Safety limit
            }
        }

        // Add some padding for safety
        min_rva = min_rva.saturating_sub(16);
        max_rva = max_rva.saturating_add(256);

        (min_rva, max_rva)
    }

    /// Convert RVA to file offset using section table
    fn rva_to_offset(data: &[u8], rva: u32) -> usize {
        if data.len() < 0x100 {
            return 0;
        }

        // Get PE offset
        let pe_offset = u32::from_le_bytes([
            data[0x3C],
            data[0x3D],
            data[0x3E],
            data[0x3F],
        ]) as usize;

        if pe_offset + 0x100 > data.len() {
            return 0;
        }

        // Get number of sections
        let num_sections = u16::from_le_bytes([
            data[pe_offset + 6],
            data[pe_offset + 7],
        ]);

        // Section table starts after optional header
        let optional_header_size = u16::from_le_bytes([
            data[pe_offset + 20],
            data[pe_offset + 21],
        ]) as usize;

        let section_table_offset = pe_offset + 24 + optional_header_size;

        // Search for section containing this RVA
        for i in 0..num_sections {
            let section_offset = section_table_offset + (i as usize * 40);
            if section_offset + 40 > data.len() {
                break;
            }

            let virtual_address = u32::from_le_bytes([
                data[section_offset + 12],
                data[section_offset + 13],
                data[section_offset + 14],
                data[section_offset + 15],
            ]);

            let virtual_size = u32::from_le_bytes([
                data[section_offset + 8],
                data[section_offset + 9],
                data[section_offset + 10],
                data[section_offset + 11],
            ]);

            let raw_address = u32::from_le_bytes([
                data[section_offset + 20],
                data[section_offset + 21],
                data[section_offset + 22],
                data[section_offset + 23],
            ]);

            if rva >= virtual_address && rva < virtual_address + virtual_size {
                let offset_in_section = rva - virtual_address;
                return (raw_address + offset_in_section) as usize;
            }
        }

        0
    }

    /// Encrypt safe strings and prepare for stub generation
    pub fn encrypt_strings(pe_file: &mut PEFile) -> Result<Vec<EncryptedString>> {
        println!("  [*] Phase 1: Scanning for safe strings to encrypt...");
        let (is64, img_base) = crate::reference_patcher::pe_bitness_and_base(&pe_file.data, pe_file.pe_header_offset);

        // Get import table range to exclude
        let mut import_table_range: Option<(u32, u32)> = None;
        if pe_file.data.len() >= 0x90 {
            // PE header at 0x3C
            let pe_offset = u32::from_le_bytes([
                pe_file.data[0x3C],
                pe_file.data[0x3D],
                pe_file.data[0x3E],
                pe_file.data[0x3F],
            ]) as usize;

            // Import table directory (data directory index 1)
            let import_dir_offset = pe_offset + 0x18 + 0x70 + (1 * 8);
            if import_dir_offset + 8 <= pe_file.data.len() {
                let import_rva = u32::from_le_bytes([
                    pe_file.data[import_dir_offset],
                    pe_file.data[import_dir_offset + 1],
                    pe_file.data[import_dir_offset + 2],
                    pe_file.data[import_dir_offset + 3],
                ]);
                let import_size = u32::from_le_bytes([
                    pe_file.data[import_dir_offset + 4],
                    pe_file.data[import_dir_offset + 5],
                    pe_file.data[import_dir_offset + 6],
                    pe_file.data[import_dir_offset + 7],
                ]);

                if import_rva > 0 && import_size > 0 {
                    // Parse import table to find actual min/max RVAs
                    let (min_rva, max_rva) = Self::parse_import_table_range(&pe_file.data, import_rva, import_size);

                    if min_rva < max_rva {
                        import_table_range = Some((min_rva, max_rva));
                        println!("  [*] Import table: RVA 0x{:08X}, size {} bytes", import_rva, import_size);
                        println!("  [*] Import table actual range: 0x{:08X} - 0x{:08X} ({} bytes protected)",
                                 min_rva, max_rva, max_rva - min_rva);
                    }
                }
            }
        }

        // Find all strings
        let mut string_info = Vec::new();
        for section in &pe_file.sections {
            if section.characteristics & 0x20000000 == 0 { // Not executable
                let strings = scan_for_string_rvas(
                    &pe_file.data,
                    section.virtual_address,
                    section.raw_address as usize,
                    section.raw_size as usize,
                );
                string_info.extend(strings);
            }
        }

        println!("  [*] Found {} total strings", string_info.len());

        // Find referenced strings using disassembly
        let string_rvas: Vec<u32> = string_info.iter().map(|(rva, _)| *rva).collect();
        let mut referenced_rvas = HashSet::new();

        for section in &pe_file.sections {
            if section.characteristics & 0x20000000 != 0 { // Executable
                let code_start = section.raw_address as usize;
                let code_end = code_start + section.raw_size as usize;

                if code_end <= pe_file.data.len() {
                    let code_data = &pe_file.data[code_start..code_end];
                    let refs = find_string_references(
                        code_data,
                        section.virtual_address,
                        &string_rvas,
                        is64,
                        img_base,
                    )?;

                    for refer in refs {
                        referenced_rvas.insert(refer.string_rva);
                    }
                }
            }
        }

        println!("  [*] Found {} referenced strings (will skip)", referenced_rvas.len());

        // Critical patterns to skip (very conservative)
        let critical_patterns: &[&[u8]] = &[
            b"dll", b"DLL", b"exe", b"EXE", b"sys", b"SYS",
            b"kernel", b"KERNEL", b"ntdll", b"NTDLL",
            b"msvc", b"MSVC", b"wasi", b"WASI",
            b"http", b"HTTP",
            b"wasm", b"WASM",  // WASM module strings
            b"WebView", b"webview",  // WebView2/Tauri strings
            b"tauri", b"Tauri",  // Tauri framework strings
            b"__wbindgen", b"wbg_",  // wasm-bindgen generated symbols
        ];

        // Encrypt only ultra-safe strings
        let mut rng = crate::obf_rng::rng();
        let mut encrypted_strings = Vec::new();

        for &(string_rva, string_len) in &string_info {
            // Skip if in import table range (CRITICAL - protects DLL/function names)
            if let Some((import_start, import_end)) = import_table_range {
                if string_rva >= import_start && string_rva < import_end {
                    continue;
                }
            }

            // Skip if referenced
            if referenced_rvas.contains(&string_rva) {
                continue;
            }

            // Find file offset
            let mut file_offset = None;
            for section in &pe_file.sections {
                if string_rva >= section.virtual_address &&
                   string_rva < section.virtual_address + section.virtual_size {
                    let offset_in_section = string_rva - section.virtual_address;
                    file_offset = Some(section.raw_address as usize + offset_in_section as usize);
                    break;
                }
            }

            if let Some(offset) = file_offset {
                // Check string content
                if offset + string_len > pe_file.data.len() {
                    continue;
                }

                let string_data = &pe_file.data[offset..offset + string_len];

                // Skip very short strings (increased from 15 to 30 for better compatibility)
                if string_len < 30 {
                    continue;
                }

                // Skip strings with paths or extensions
                if string_data.contains(&b'/') || string_data.contains(&b'\\') || string_data.contains(&b'.') {
                    continue;
                }

                // Skip critical patterns
                let mut is_critical = false;
                for &pattern in critical_patterns {
                    if string_data.windows(pattern.len()).any(|window| window == pattern) {
                        is_critical = true;
                        break;
                    }
                }

                if is_critical {
                    continue;
                }

                // Skip mostly uppercase (likely APIs)
                let uppercase_count = string_data.iter().filter(|&&b| b >= b'A' && b <= b'Z').count();
                if uppercase_count > string_len / 2 {
                    continue;
                }

                // This string is safe to encrypt!
                let xor_key: u8 = rng.gen_range(1..=255);

                // Encrypt in-place
                for i in 0..string_len {
                    pe_file.data[offset + i] ^= xor_key;
                }

                encrypted_strings.push(EncryptedString {
                    rva: string_rva,
                    length: string_len,
                    xor_key,
                });
            }
        }

        println!("  [✓] Encrypted {} ultra-safe strings", encrypted_strings.len());

        Ok(encrypted_strings)
    }

    /// Generate x64 assembly stub that decrypts strings and jumps to original entry
    /// Uses PEB to get runtime image base (ASLR-compatible)
    pub fn generate_stub(
        encrypted_strings: &[EncryptedString],
        original_entry_rva: u32,
        _image_base: u64,  // Not used - we get runtime base from PEB
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        // Prologue: Save 12 registers (96 bytes = 16-byte aligned for Windows x64 ABI)
        stub.extend_from_slice(&[
            0x50,                       // push rax
            0x51,                       // push rcx
            0x52,                       // push rdx
            0x53,                       // push rbx
            0x55,                       // push rbp
            0x56,                       // push rsi
            0x57,                       // push rdi
            0x41, 0x50,                 // push r8
            0x41, 0x51,                 // push r9
            0x41, 0x52,                 // push r10
            0x41, 0x53,                 // push r11
            0x41, 0x54,                 // push r12  ← Stack alignment fix!
        ]);

        // Get runtime image base from PEB (ASLR-compatible!)
        // GS:[0x60] = TEB (Thread Environment Block)
        // TEB.ProcessEnvironmentBlock = PEB
        // PEB.ImageBaseAddress (offset 0x10) = actual runtime base
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
        ]);
        // Now RAX contains actual runtime image base!

        // Save image base in RBP for reuse
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC5,           // mov rbp, rax
        ]);

        // For each encrypted string, generate decryption loop
        for string_info in encrypted_strings {
            // Calculate string address: runtime_base (RBP) + RVA
            stub.extend_from_slice(&[0x48, 0x89, 0xEB]);  // mov rbx, rbp (copy base)
            stub.extend_from_slice(&[0x48, 0x81, 0xC3]);  // add rbx, imm32
            stub.extend_from_slice(&string_info.rva.to_le_bytes());
            // RBX now points to string at runtime address

            // MOV ECX, length
            stub.extend_from_slice(&[0xB9]);
            stub.extend_from_slice(&(string_info.length as u32).to_le_bytes());

            // MOV DL, xor_key
            stub.extend_from_slice(&[0xB2, string_info.xor_key]);

            // Decryption loop:
            // .loop:
            stub.extend_from_slice(&[
                0x30, 0x13,                 // xor byte [rbx], dl
                0x48, 0xFF, 0xC3,           // inc rbx
                0xFF, 0xC9,                 // dec ecx
                0x75, 0xF7,                 // jnz .loop
            ]);
        }

        // Epilogue: Restore all registers (in reverse order)
        stub.extend_from_slice(&[
            0x41, 0x5C,                 // pop r12   ← Stack alignment fix!
            0x41, 0x5B,                 // pop r11
            0x41, 0x5A,                 // pop r10
            0x41, 0x59,                 // pop r9
            0x41, 0x58,                 // pop r8
            0x5F,                       // pop rdi
            0x5E,                       // pop rsi
            0x5D,                       // pop rbp
            0x5B,                       // pop rbx
            0x5A,                       // pop rdx
            0x59,                       // pop rcx
            0x58,                       // pop rax
        ]);

        // Jump to original entry point (using runtime base)
        // Get image base from PEB again (registers were restored)
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
        ]);

        // Add original entry RVA to runtime base
        stub.extend_from_slice(&[0x48, 0x05]);  // add rax, imm32
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());

        // Jump to original entry
        stub.extend_from_slice(&[
            0xFF, 0xE0,                 // jmp rax
        ]);

        stub
    }

    /// Full implementation: encrypt strings and add stub
    pub fn implement(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] Implementing entry point stub string decryption...");

        // Step 1: Encrypt strings
        let encrypted_strings = Self::encrypt_strings(pe_file)?;

        if encrypted_strings.is_empty() {
            println!("  [!] No safe strings found to encrypt with entry stub");
            return Ok(());
        }

        // Step 2: Create PE injector
        let mut injector = PEInjector::new(pe_file.data.clone())?;

        // Step 3: Get original entry point and image base
        let original_entry = injector.get_entry_point()?;
        let image_base = injector.get_image_base()?;

        println!("  [*] Original entry point: RVA 0x{:08X}", original_entry);
        println!("  [*] Image base: 0x{:016X}", image_base);

        // Step 4: Generate decryption stub
        let stub_code = Self::generate_stub(&encrypted_strings, original_entry, image_base);
        println!("  [*] Generated decryption stub ({} bytes)", stub_code.len());

        // Step 5: Add .stub section
        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020; // EXECUTE | READ | CODE
        let stub_rva = injector.add_section(".stub", stub_code, stub_characteristics)?;

        println!("  [✓] Added .stub section at RVA 0x{:08X}", stub_rva);

        // Step 6: Redirect entry point to stub
        injector.set_entry_point(stub_rva)?;

        println!("  [✓] Redirected entry point to stub");
        println!("  [*] Execution flow: Stub (0x{:08X}) → Decrypt → Original (0x{:08X})",
                 stub_rva, original_entry);

        // Step 7: Write back modified PE
        pe_file.set_data(injector.write());

        println!("  [✓] Entry stub decryption implemented successfully!");
        println!("      Encrypted strings: {}", encrypted_strings.len());
        println!("      Stub size: {} bytes", stub_rva);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stub_generation() {
        let strings = vec![
            EncryptedString {
                rva: 0x1000,
                length: 10,
                xor_key: 0x42,
            },
        ];

        let stub = EntryStubDecryption::generate_stub(&strings, 0x2000, 0x140000000);

        // Verify stub starts with register saves
        assert!(stub.len() > 50);
        assert_eq!(stub[0], 0x50); // push rax
    }
}
