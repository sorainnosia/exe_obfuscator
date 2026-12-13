/// TLS Callback String Decryption - PROFESSIONAL IMPLEMENTATION
///
/// This implements the most professional approach to string encryption using
/// Thread Local Storage (TLS) callbacks that execute BEFORE the entry point.
///
/// This is the same technique used by:
/// - VMProtect
/// - Themida
/// - Enigma Protector
///
/// Architecture:
/// 1. Add .tls section with TLS directory
/// 2. Create callback array pointing to decryption function
/// 3. Windows loader calls TLS callback BEFORE main entry
/// 4. Callback decrypts all strings
/// 5. Entry point executes normally with decrypted strings
///
/// This is THE MOST ROBUST solution because decryption is guaranteed to
/// happen before ANY code execution.

use anyhow::Result;
use crate::pe_injector::PEInjector;
use crate::entry_stub_decryption::{EntryStubDecryption, EncryptedString};
use crate::advanced_obfuscator::PEFile;

/// TLS Directory structure (64-bit)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct TLSDirectory64 {
    start_address_of_raw_data: u64,
    end_address_of_raw_data: u64,
    address_of_index: u64,
    address_of_callbacks: u64,
    size_of_zero_fill: u32,
    characteristics: u32,
}

pub struct TLSCallbackDecryption;

impl TLSCallbackDecryption {
    /// Generate TLS callback assembly that decrypts strings
    ///
    /// Callback signature: void NTAPI TlsCallback(PVOID DllHandle, DWORD Reason, PVOID Reserved)
    /// - RCX = DllHandle (module base / image base)
    /// - RDX = Reason (DLL_PROCESS_ATTACH = 1, DLL_THREAD_ATTACH = 2, etc.)
    /// - R8  = Reserved
    pub fn generate_tls_callback(
        encrypted_strings: &[EncryptedString],
    ) -> Vec<u8> {
        let mut callback = Vec::new();

        // Check if this is DLL_PROCESS_ATTACH (only decrypt once on process start)
        callback.extend_from_slice(&[
            0x83, 0xFA, 0x01,           // cmp edx, 1 (DLL_PROCESS_ATTACH)
            0x75, 0x00,                 // jne skip (offset patched later)
        ]);

        let jne_patch_offset = callback.len() - 1;

        // Save non-volatile registers (Windows x64 calling convention)
        callback.extend_from_slice(&[
            0x53,                       // push rbx
            0x55,                       // push rbp
            0x56,                       // push rsi
            0x57,                       // push rdi
            0x41, 0x54,                 // push r12
            0x41, 0x55,                 // push r13
            0x41, 0x56,                 // push r14
            0x41, 0x57,                 // push r15
        ]);

        // RCX contains runtime image base (DllHandle parameter) - this is ASLR-safe!
        // Save it for reuse across all string decryptions
        callback.extend_from_slice(&[
            0x48, 0x89, 0xCD,           // mov rbp, rcx (save image base)
        ]);

        // For each encrypted string, generate decryption loop
        for string_info in encrypted_strings {
            // Calculate string address: image_base (RBP) + RVA
            // Use MOV+ADD instead of LEA to avoid sign-extension issues with large RVAs
            callback.extend_from_slice(&[0x48, 0x89, 0xEB]);  // mov rbx, rbp (copy image base)
            callback.extend_from_slice(&[0x48, 0x81, 0xC3]);  // add rbx, imm32 (RVA)
            callback.extend_from_slice(&string_info.rva.to_le_bytes());
            // RBX now points to string at runtime address

            // MOV ESI, length
            callback.extend_from_slice(&[0xBE]); // mov esi, imm32
            callback.extend_from_slice(&(string_info.length as u32).to_le_bytes());

            // MOV DL, xor_key
            callback.extend_from_slice(&[0xB2, string_info.xor_key]);

            // Decryption loop:
            // .loop:
            callback.extend_from_slice(&[
                0x30, 0x13,                 // xor byte [rbx], dl
                0x48, 0xFF, 0xC3,           // inc rbx
                0xFF, 0xCE,                 // dec esi
                0x75, 0xF7,                 // jnz .loop
            ]);
        }

        // Restore non-volatile registers
        callback.extend_from_slice(&[
            0x41, 0x5F,                 // pop r15
            0x41, 0x5E,                 // pop r14
            0x41, 0x5D,                 // pop r13
            0x41, 0x5C,                 // pop r12
            0x5F,                       // pop rdi
            0x5E,                       // pop rsi
            0x5D,                       // pop rbp
            0x5B,                       // pop rbx
        ]);

        // skip:
        let skip_target = callback.len();
        callback.extend_from_slice(&[
            0xC3,                       // ret
        ]);

        // Patch the JNE offset
        let jne_offset = (skip_target - jne_patch_offset - 1) as u8;
        callback[jne_patch_offset] = jne_offset;

        callback
    }

    /// Create TLS directory structure
    fn create_tls_directory(
        callback_rva: u32,
        image_base: u64,
    ) -> Vec<u8> {
        let mut tls_data = Vec::new();

        // We need to create:
        // 1. TLS directory (48 bytes for 64-bit)
        // 2. Callback array (null-terminated array of function pointers)
        // 3. TLS index variable

        // For now, this is a simplified version
        // Full implementation would require:
        // - Allocating space for TLS variables
        // - Creating callback array in .tls section
        // - Updating OptionalHeader data directory

        tls_data
    }

    /// Full TLS callback implementation with directory setup
    pub fn implement(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] Implementing TLS callback string decryption...");

        // Step 1: Encrypt strings (reuse from entry stub)
        let encrypted_strings = EntryStubDecryption::encrypt_strings(pe_file)?;

        if encrypted_strings.is_empty() {
            println!("  [!] No safe strings found to encrypt with TLS callback");
            return Ok(());
        }

        println!("  [*] Encrypted {} strings", encrypted_strings.len());

        // Step 2: Generate TLS callback code
        let callback_code = Self::generate_tls_callback(&encrypted_strings);
        println!("  [*] Generated TLS callback ({} bytes)", callback_code.len());

        // Step 3: Create TLS section data with complete structure
        let mut tls_section_data = Vec::new();

        // Layout of .tls section:
        // 0x00: TLS Directory (40 bytes for 64-bit)
        // 0x28: Callback Array (16 bytes = 2 x u64)
        // 0x38: TLS Index (4 bytes, aligned to 8)
        // 0x40: Callback Code (variable size)

        let tls_dir_offset = 0;
        let callback_array_offset = 40;
        let tls_index_offset = 56;
        let callback_code_offset = 64;

        // Reserve space for TLS directory (will patch later)
        tls_section_data.extend_from_slice(&[0u8; 40]);

        // Reserve space for callback array
        tls_section_data.extend_from_slice(&[0u8; 16]);

        // Add TLS index variable (initialized to 0)
        tls_section_data.extend_from_slice(&[0u8; 8]);

        // Add callback code
        tls_section_data.extend_from_slice(&callback_code);

        // Step 4: Add .tls section
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let image_base = injector.get_image_base()?;

        let tls_characteristics = 0x40000000 | 0x00000040; // READ | INITIALIZED_DATA
        let tls_section_rva = injector.add_section(".tls", tls_section_data, tls_characteristics)?;

        println!("  [✓] Added .tls section at RVA 0x{:08X}", tls_section_rva);

        // Step 5: Calculate virtual addresses for TLS structures
        let tls_dir_va = image_base + tls_section_rva as u64;
        let callback_array_va = tls_dir_va + callback_array_offset as u64;
        let tls_index_va = tls_dir_va + tls_index_offset as u64;
        let callback_code_va = tls_dir_va + callback_code_offset as u64;

        println!("  [*] TLS Directory VA: 0x{:016X}", tls_dir_va);
        println!("  [*] Callback Array VA: 0x{:016X}", callback_array_va);
        println!("  [*] Callback Code VA: 0x{:016X}", callback_code_va);

        // Step 6: Build TLS Directory structure
        let tls_directory = TLSDirectory64 {
            start_address_of_raw_data: tls_dir_va,  // Dummy (no TLS data)
            end_address_of_raw_data: tls_dir_va,    // Dummy
            address_of_index: tls_index_va,
            address_of_callbacks: callback_array_va,
            size_of_zero_fill: 0,
            characteristics: 0,
        };

        // Step 7: Find the .tls section in the PE data and patch it
        let mut section_found = false;
        for i in 0..injector.num_sections {
            let section_header_offset = injector.sections_offset + (i as usize * 40);
            let section_name = &injector.data[section_header_offset..section_header_offset + 8];

            if section_name.starts_with(b".tls\0") {
                // Get the file offset of this section
                let ptr_to_raw_data = u32::from_le_bytes([
                    injector.data[section_header_offset + 20],
                    injector.data[section_header_offset + 21],
                    injector.data[section_header_offset + 22],
                    injector.data[section_header_offset + 23],
                ]) as usize;

                // Patch TLS directory at section start
                let dir_offset = ptr_to_raw_data + tls_dir_offset;
                injector.data[dir_offset..dir_offset + 8]
                    .copy_from_slice(&tls_directory.start_address_of_raw_data.to_le_bytes());
                injector.data[dir_offset + 8..dir_offset + 16]
                    .copy_from_slice(&tls_directory.end_address_of_raw_data.to_le_bytes());
                injector.data[dir_offset + 16..dir_offset + 24]
                    .copy_from_slice(&tls_directory.address_of_index.to_le_bytes());
                injector.data[dir_offset + 24..dir_offset + 32]
                    .copy_from_slice(&tls_directory.address_of_callbacks.to_le_bytes());
                injector.data[dir_offset + 32..dir_offset + 36]
                    .copy_from_slice(&tls_directory.size_of_zero_fill.to_le_bytes());
                injector.data[dir_offset + 36..dir_offset + 40]
                    .copy_from_slice(&tls_directory.characteristics.to_le_bytes());

                // Patch callback array
                let array_offset = ptr_to_raw_data + callback_array_offset;
                injector.data[array_offset..array_offset + 8]
                    .copy_from_slice(&callback_code_va.to_le_bytes());
                injector.data[array_offset + 8..array_offset + 16]
                    .copy_from_slice(&0u64.to_le_bytes()); // NULL terminator

                section_found = true;
                break;
            }
        }

        if !section_found {
            anyhow::bail!("Failed to find .tls section after creation");
        }

        println!("  [✓] Patched TLS directory and callback array");

        // Step 8: Update Optional Header to point to TLS directory
        injector.set_tls_directory(tls_section_rva, 40)?;

        println!("  [✓] Updated data directory[9] to point to TLS directory");

        // Save modified PE
        pe_file.set_data(injector.write());

        println!("  [✓] TLS callback decryption fully activated!");
        println!("      Callback will execute BEFORE entry point");
        println!("      Encrypted strings: {}", encrypted_strings.len());

        Ok(())
    }

    /// Add TLS directory to optional header data directories
    fn add_tls_directory_entry(
        pe_data: &mut [u8],
        pe_offset: usize,
        tls_directory_rva: u32,
        tls_directory_size: u32,
    ) -> Result<()> {
        // Optional header starts at PE_offset + 4 (COFF) + 20 (COFF header size)
        let optional_header_offset = pe_offset + 4 + 20;

        // Check PE32+ (64-bit)
        let magic = u16::from_le_bytes([
            pe_data[optional_header_offset],
            pe_data[optional_header_offset + 1],
        ]);

        if magic != 0x20B {
            anyhow::bail!("TLS directory only implemented for 64-bit PE (PE32+)");
        }

        // Data directories start at offset 112 in PE32+ optional header
        // TLS directory is index 9
        let data_dir_offset = optional_header_offset + 112;
        let tls_dir_entry = data_dir_offset + (9 * 8); // Each entry is 8 bytes (RVA + Size)

        if tls_dir_entry + 8 > pe_data.len() {
            anyhow::bail!("Invalid optional header size");
        }

        // Write TLS directory RVA and size
        pe_data[tls_dir_entry..tls_dir_entry + 4]
            .copy_from_slice(&tls_directory_rva.to_le_bytes());
        pe_data[tls_dir_entry + 4..tls_dir_entry + 8]
            .copy_from_slice(&tls_directory_size.to_le_bytes());

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_callback_generation() {
        let strings = vec![
            EncryptedString {
                rva: 0x1000,
                length: 10,
                xor_key: 0x42,
            },
        ];

        let callback = TLSCallbackDecryption::generate_tls_callback(&strings);

        // Verify callback structure
        assert!(callback.len() > 20);

        // Should start with CMP EDX, 1 (check for DLL_PROCESS_ATTACH)
        assert_eq!(&callback[0..3], &[0x83, 0xFA, 0x01]);

        // Should end with RET
        assert_eq!(callback[callback.len() - 1], 0xC3);
    }
}
