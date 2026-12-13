/// Minimal stub test for debugging
/// This creates the simplest possible stub to verify PEB access and redirection work

use anyhow::Result;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

pub struct MinimalStubTest;

impl MinimalStubTest {
    /// Generate minimal stub that just redirects to original entry
    /// No string decryption, just tests PEB access and jump
    pub fn generate_minimal_stub(original_entry_rva: u32) -> Vec<u8> {
        let mut stub = Vec::new();

        // Version 1: Direct PEB access and jump (no register preservation)

        // Get runtime image base from PEB
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
        ]);

        // Add original entry RVA
        stub.extend_from_slice(&[0x48, 0x05]);  // add rax, imm32
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());

        // Jump to original entry
        stub.extend_from_slice(&[
            0xFF, 0xE0,                 // jmp rax
        ]);

        stub
    }

    /// Generate stub that uses absolute jump (no PEB access)
    /// This tests if the problem is with PEB access itself
    pub fn generate_absolute_stub(original_entry_rva: u32, image_base: u64) -> Vec<u8> {
        let mut stub = Vec::new();

        let absolute_addr = image_base + original_entry_rva as u64;

        // MOV RAX, absolute address
        stub.extend_from_slice(&[0x48, 0xB8]);  // movabs rax, imm64
        stub.extend_from_slice(&absolute_addr.to_le_bytes());

        // Jump
        stub.extend_from_slice(&[
            0xFF, 0xE0,                 // jmp rax
        ]);

        stub
    }

    /// Test entry point redirection with minimal stub
    pub fn test_minimal_redirect(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] Testing minimal stub (PEB-based redirect only)...");

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        let image_base = injector.get_image_base()?;

        println!("  [*] Original entry point: RVA 0x{:08X}", original_entry);
        println!("  [*] Image base: 0x{:016X}", image_base);

        // Generate minimal stub
        let stub_code = Self::generate_minimal_stub(original_entry);
        println!("  [*] Generated minimal stub ({} bytes)", stub_code.len());

        // Add stub section
        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020; // EXECUTE | READ | CODE
        let stub_rva = injector.add_section(".test", stub_code, stub_characteristics)?;

        println!("  [✓] Added .test section at RVA 0x{:08X}", stub_rva);

        // Redirect entry point
        injector.set_entry_point(stub_rva)?;

        println!("  [✓] Redirected entry point to test stub");
        println!("  [*] Execution flow: Stub (0x{:08X}) → PEB access → Original (0x{:08X})", stub_rva, original_entry);

        pe_file.set_data(injector.write());

        Ok(())
    }

    /// Test with absolute jump (no PEB, to isolate PEB access as problem)
    pub fn test_absolute_redirect(pe_file: &mut PEFile) -> Result<()> {
        println!("  [*] Testing absolute stub (no PEB access)...");

        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let original_entry = injector.get_entry_point()?;
        let image_base = injector.get_image_base()?;

        println!("  [*] Original entry point: RVA 0x{:08X}", original_entry);
        println!("  [*] Image base: 0x{:016X}", image_base);

        // Generate absolute stub (hardcoded address - will break with ASLR!)
        let stub_code = Self::generate_absolute_stub(original_entry, image_base);
        println!("  [*] Generated absolute stub ({} bytes)", stub_code.len());
        println!("  [!] WARNING: This will only work if ASLR is disabled!");

        // Add stub section
        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020; // EXECUTE | READ | CODE
        let stub_rva = injector.add_section(".test", stub_code, stub_characteristics)?;

        println!("  [✓] Added .test section at RVA 0x{:08X}", stub_rva);

        // Redirect entry point
        injector.set_entry_point(stub_rva)?;

        println!("  [✓] Redirected entry point to test stub");
        println!("  [*] Execution flow: Stub (0x{:08X}) → Absolute jump → Original (0x{:08X})", stub_rva, original_entry);

        pe_file.set_data(injector.write());

        Ok(())
    }
}
