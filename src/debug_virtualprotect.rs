/// Debug VirtualProtect Implementation
///
/// This creates diagnostic stubs to isolate and troubleshoot VirtualProtect issues.
/// Includes multiple test modes to identify exactly where failures occur.

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;
use crate::import_resolver::ImportResolver;

pub struct DebugVirtualProtect;

impl DebugVirtualProtect {
    /// Generate stub that ONLY calls VirtualProtect without any decryption
    /// This tests if the API call mechanism works at all
    pub fn generate_vp_only_stub(
        virtualprotect_iat_rva: u32,
        original_entry_rva: u32,
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        println!("  [*] Generating VirtualProtect-only test stub...");
        println!("      This will ONLY call VirtualProtect, no decryption");

        // Prologue - proper stack frame
        stub.extend_from_slice(&[
            0x55,                           // push rbp
            0x48, 0x89, 0xE5,               // mov rbp, rsp
            0x48, 0x83, 0xEC, 0x50,         // sub rsp, 0x50 (80 bytes for shadow + locals)
        ]);

        // Get runtime image base from PEB
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
        ]);
        // RAX = image base

        // Save image base in R15
        stub.extend_from_slice(&[
            0x49, 0x89, 0xC7,               // mov r15, rax
        ]);

        // Prepare VirtualProtect call for first .rdata page
        // RCX = lpAddress (image_base + 0x479000)
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC1,               // mov rcx, rax
            0x48, 0x05, 0x00, 0x90, 0x47, 0x00,  // add rax, 0x00479000
            0x48, 0x89, 0xC1,               // mov rcx, rax (RCX = address)
        ]);

        // RDX = dwSize (one page = 4096 bytes = 0x1000)
        stub.extend_from_slice(&[
            0x48, 0xC7, 0xC2, 0x00, 0x10, 0x00, 0x00,  // mov rdx, 0x1000
        ]);

        // R8 = flNewProtect (PAGE_READWRITE = 0x04)
        stub.extend_from_slice(&[
            0x49, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,  // mov r8, 0x04
        ]);

        // R9 = lpflOldProtect (pointer on stack at rbp - 8)
        stub.extend_from_slice(&[
            0x4C, 0x8D, 0x4D, 0xF8,         // lea r9, [rbp - 8]
        ]);

        // Get VirtualProtect address from IAT
        stub.extend_from_slice(&[
            0x49, 0x89, 0xFE,               // mov r14, r15 (copy image base)
            0x49, 0x81, 0xC6,               // add r14, imm32
        ]);
        stub.extend_from_slice(&virtualprotect_iat_rva.to_le_bytes());
        // R14 now points to IAT entry

        // Load function pointer from IAT
        stub.extend_from_slice(&[
            0x49, 0x8B, 0x06,               // mov rax, [r14] (load VirtualProtect address)
        ]);

        // Call VirtualProtect
        stub.extend_from_slice(&[
            0xFF, 0xD0,                     // call rax
        ]);

        // EAX now contains return value (non-zero = success, zero = failure)
        // We'll just continue regardless - if this crashes, VirtualProtect isn't the issue

        // Epilogue - restore stack and jump to original entry
        stub.extend_from_slice(&[
            0x48, 0x89, 0xEC,               // mov rsp, rbp
            0x5D,                           // pop rbp
        ]);

        // Jump to original entry
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
            0x48, 0x05,                                             // add rax, imm32
        ]);
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0xE0,                     // jmp rax
        ]);

        println!("  [*] VirtualProtect-only stub: {} bytes", stub.len());
        println!("      If this works → VirtualProtect call succeeds");
        println!("      If this crashes → VirtualProtect call mechanism broken");

        stub
    }

    /// Generate stub that calls VirtualProtect AND decrypts ONE string
    /// This tests if decryption after VirtualProtect works
    pub fn generate_vp_one_string_stub(
        virtualprotect_iat_rva: u32,
        original_entry_rva: u32,
        test_string_rva: u32,
        test_string_len: usize,
        xor_key: u8,
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        println!("  [*] Generating VirtualProtect + one string test stub...");
        println!("      Will decrypt ONE string at RVA 0x{:08X}", test_string_rva);

        // Prologue
        stub.extend_from_slice(&[
            0x55,                           // push rbp
            0x48, 0x89, 0xE5,               // mov rbp, rsp
            0x48, 0x83, 0xEC, 0x50,         // sub rsp, 0x50
        ]);

        // Get runtime image base
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0x40, 0x10,
            0x49, 0x89, 0xC7,               // mov r15, rax (save image base)
        ]);

        // Calculate address containing the string
        let page_start = (test_string_rva & !0xFFF) as u32;  // Align to 4KB page
        let page_size = 0x1000u32;  // One page

        println!("      Page to protect: 0x{:08X} (size: {} bytes)", page_start, page_size);

        // Call VirtualProtect
        stub.extend_from_slice(&[
            0x4C, 0x89, 0xF8,               // mov rax, r15
            0x48, 0x05,                     // add rax, imm32
        ]);
        stub.extend_from_slice(&page_start.to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC1,               // mov rcx, rax
            0x48, 0xC7, 0xC2,               // mov rdx, imm32 (size)
        ]);
        stub.extend_from_slice(&page_size.to_le_bytes());
        stub.extend_from_slice(&[
            0x49, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,  // mov r8, 0x04
            0x4C, 0x8D, 0x4D, 0xF8,         // lea r9, [rbp - 8]
        ]);

        // Get VirtualProtect and call it
        stub.extend_from_slice(&[
            0x49, 0x89, 0xFE,               // mov r14, r15
            0x49, 0x81, 0xC6,               // add r14, imm32
        ]);
        stub.extend_from_slice(&virtualprotect_iat_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0x49, 0x8B, 0x06,               // mov rax, [r14]
            0xFF, 0xD0,                     // call rax
        ]);

        // NOW decrypt the one test string
        stub.extend_from_slice(&[
            0x4D, 0x89, 0xFB,               // mov r11, r15 (copy image base)
            0x49, 0x81, 0xC3,               // add r11, imm32
        ]);
        stub.extend_from_slice(&test_string_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xB9,                           // mov ecx, imm32 (length)
        ]);
        stub.extend_from_slice(&(test_string_len as u32).to_le_bytes());
        stub.extend_from_slice(&[
            0xB2, xor_key,                  // mov dl, xor_key
        ]);

        // Decryption loop
        stub.extend_from_slice(&[
            0x41, 0x30, 0x13,               // xor byte [r11], dl
            0x49, 0xFF, 0xC3,               // inc r11
            0xFF, 0xC9,                     // dec ecx
            0x75, 0xF6,                     // jnz loop
        ]);

        // Epilogue and jump to original
        stub.extend_from_slice(&[
            0x48, 0x89, 0xEC,               // mov rsp, rbp
            0x5D,                           // pop rbp
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,
            0x48, 0x8B, 0x40, 0x10,
            0x48, 0x05,
        ]);
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0xE0,                     // jmp rax
        ]);

        println!("  [*] One-string test stub: {} bytes", stub.len());
        println!("      If this works → Decryption after VirtualProtect succeeds");
        println!("      If this crashes → Decryption itself causes the crash");

        stub
    }

    /// Test VirtualProtect call ONLY (no decryption)
    pub fn test_vp_only(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] DEBUG Mode: VirtualProtect-only test");
        println!("  [*] This will call VirtualProtect WITHOUT any decryption");

        let resolver = ImportResolver::new(pe_file.data.clone())?;
        let virtualprotect_iat_rva = resolver.find_virtualprotect()?;

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;

        println!("  [*] Original entry: 0x{:08X}", original_entry);
        println!("  [*] VirtualProtect IAT: 0x{:08X}", virtualprotect_iat_rva);

        let stub_code = Self::generate_vp_only_stub(virtualprotect_iat_rva, original_entry);

        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020;
        let stub_rva = injector.add_section(".dbgvp", stub_code, stub_characteristics)?;

        println!("  [✓] Added .dbgvp section at RVA 0x{:08X}", stub_rva);

        injector.set_entry_point(stub_rva)?;
        pe_file.set_data(injector.write());

        println!("  [✓] VirtualProtect-only test ready");
        println!("\n  TEST INTERPRETATION:");
        println!("    ✓ Works = VirtualProtect call succeeds");
        println!("    ✗ Crashes = VirtualProtect call fails (API mechanism broken)");

        Ok(())
    }

    /// Test VirtualProtect + decrypt ONE string
    pub fn test_vp_one_string(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] DEBUG Mode: VirtualProtect + one string decryption");

        use crate::entry_stub_decryption::EntryStubDecryption;

        // Get one encrypted string for testing
        let encrypted_strings = EntryStubDecryption::encrypt_strings(pe_file)?;

        if encrypted_strings.is_empty() {
            anyhow::bail!("No encrypted strings available for testing");
        }

        let test_string = &encrypted_strings[0];
        println!("  [*] Test string: RVA 0x{:08X}, length {} bytes, key 0x{:02X}",
                 test_string.rva, test_string.length, test_string.xor_key);

        let resolver = ImportResolver::new(pe_file.data.clone())?;
        let virtualprotect_iat_rva = resolver.find_virtualprotect()?;

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;

        let stub_code = Self::generate_vp_one_string_stub(
            virtualprotect_iat_rva,
            original_entry,
            test_string.rva,
            test_string.length,
            test_string.xor_key,
        );

        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020;
        let stub_rva = injector.add_section(".dbg1s", stub_code, stub_characteristics)?;

        println!("  [✓] Added .dbg1s section at RVA 0x{:08X}", stub_rva);

        injector.set_entry_point(stub_rva)?;
        pe_file.set_data(injector.write());

        println!("  [✓] One-string decryption test ready");
        println!("\n  TEST INTERPRETATION:");
        println!("    ✓ Works = VirtualProtect succeeds AND decryption works");
        println!("    ✗ Crashes = Either VirtualProtect fails OR decryption causes crash");
        println!("    → If vp-only test works but this fails, decryption is the problem");

        Ok(())
    }
}
