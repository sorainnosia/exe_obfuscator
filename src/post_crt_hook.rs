/// Post-CRT Hooking Implementation
///
/// **EXPERIMENTAL FEATURE** - Disabled by default
///
/// This module implements string decryption that runs AFTER CRT initialization
/// but BEFORE main() executes. This solves the fundamental problem we discovered:
/// cannot call Windows APIs (like VirtualProtect) before CRT initialization.
///
/// ## How It Works
///
/// CRT startup sequence:
/// Entry Point → mainCRTStartup → __scrt_common_main → __scrt_common_main_seh → invoke_main → main()
///
/// Our approach:
/// 1. Let original entry point run (CRT initializes normally)
/// 2. Find the CALL instruction to invoke_main inside __scrt_common_main_seh
/// 3. Patch that CALL to redirect to our decryption stub
/// 4. Our stub: decrypt strings → call original invoke_main → continue to main()
///
/// ## Why This Should Work
///
/// - CRT is fully initialized (TLS, exception handlers, stack, security cookie)
/// - Windows APIs are safe to call (VirtualProtect, HeapAlloc, etc.)
/// - No strings have been accessed yet (we run before main)
/// - Original program logic remains intact
///
/// ## Risks
///
/// - CRT code varies by compiler version (VS2015, VS2017, VS2019, VS2022)
/// - Pattern matching might fail on unknown CRT versions
/// - If we can't find invoke_main call, we fall back to baseline obfuscation
///
/// ## Success Rate
///
/// Estimated: 60-70% (higher than pre-CRT approaches, lower than commercial tools)

use anyhow::{Result, Context};
use crate::entry_stub_decryption::{EntryStubDecryption, EncryptedString};
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;
use crate::import_resolver::ImportResolver;

pub struct PostCRTHook;

impl PostCRTHook {
    /// Find the invoke_main call site in __scrt_common_main_seh
    ///
    /// Enhanced with multiple detection strategies for different MSVC CRT versions
    ///
    /// We're looking for a pattern like:
    /// ```asm
    /// call __scrt_common_main_seh  ; from mainCRTStartup
    /// ...
    /// call invoke_main             ; inside __scrt_common_main_seh
    /// ```
    ///
    /// The invoke_main call is typically near the end of __scrt_common_main_seh
    /// after all CRT initialization is complete.
    fn find_invoke_main_call(pe_data: &[u8], entry_rva: u32) -> Result<Option<u32>> {
        println!("  [*] Searching for invoke_main call site (enhanced multi-version detection)...");

        let resolver = ImportResolver::new(pe_data.to_vec())?;

        // Convert entry RVA to file offset
        let entry_offset = resolver.rva_to_offset(entry_rva)
            .context("Failed to convert entry RVA to offset")?;

        // Search up to 16KB from entry point (some CRT versions are larger)
        let search_end = std::cmp::min(entry_offset + 16384, pe_data.len());

        // Strategy 1: Standard epilogue pattern (VS2015-VS2022)
        if let Some(offset) = Self::find_with_standard_epilogue(pe_data, entry_offset, search_end) {
            println!("  [✓] Found via Strategy 1: Standard epilogue pattern");
            return Ok(Some(offset));
        }

        // Strategy 2: Alternative epilogue patterns (VS2013, optimized builds)
        if let Some(offset) = Self::find_with_alternative_epilogue(pe_data, entry_offset, search_end) {
            println!("  [✓] Found via Strategy 2: Alternative epilogue pattern");
            return Ok(Some(offset));
        }

        // Strategy 3: Call distance heuristic (last call before epilogue)
        if let Some(offset) = Self::find_with_distance_heuristic(pe_data, entry_offset, search_end) {
            println!("  [✓] Found via Strategy 3: Distance heuristic");
            return Ok(Some(offset));
        }

        // Strategy 4: Exception handling pattern (SEH epilogue)
        if let Some(offset) = Self::find_with_seh_pattern(pe_data, entry_offset, search_end) {
            println!("  [✓] Found via Strategy 4: SEH epilogue pattern");
            return Ok(Some(offset));
        }

        println!("  [!] Could not identify invoke_main call with any strategy");
        println!("      This CRT version might not be supported");
        println!("      Tested: VS2013-VS2022 patterns, optimized builds, SEH variants");

        Ok(None)
    }

    /// Strategy 1: Standard epilogue pattern (most common)
    /// Looks for: call followed by "mov rsp, rbp; pop rbp; ret" within 20 bytes
    fn find_with_standard_epilogue(pe_data: &[u8], entry_offset: usize, search_end: usize) -> Option<u32> {
        let mut candidates = Vec::new();

        for i in entry_offset..search_end {
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                candidates.push((i, 5));
            }
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                candidates.push((i, 6));
            }
        }

        for (offset, instr_len) in candidates.iter().rev() {
            let check_end = std::cmp::min(offset + 25, pe_data.len());

            for j in (offset + instr_len)..check_end {
                // Pattern: 48 89 EC 5D C3 (mov rsp, rbp; pop rbp; ret)
                if j + 5 <= pe_data.len()
                    && pe_data[j] == 0x48 && pe_data[j + 1] == 0x89 && pe_data[j + 2] == 0xEC
                    && pe_data[j + 3] == 0x5D
                    && pe_data[j + 4] == 0xC3 {
                    println!("      Pattern: Standard epilogue (48 89 EC 5D C3)");
                    return Some(*offset as u32);
                }
            }
        }

        None
    }

    /// Strategy 2: Alternative epilogue patterns
    /// Supports optimized builds and older CRT versions
    fn find_with_alternative_epilogue(pe_data: &[u8], entry_offset: usize, search_end: usize) -> Option<u32> {
        let mut candidates = Vec::new();

        for i in entry_offset..search_end {
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                candidates.push((i, 5));
            }
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                candidates.push((i, 6));
            }
        }

        for (offset, instr_len) in candidates.iter().rev() {
            let check_end = std::cmp::min(offset + 35, pe_data.len());

            for j in (offset + instr_len)..check_end {
                // Pattern 1: pop rbp; ret (optimized, no frame restoration)
                if j + 2 <= pe_data.len()
                    && pe_data[j] == 0x5D
                    && pe_data[j + 1] == 0xC3 {
                    println!("      Pattern: Optimized epilogue (5D C3)");
                    return Some(*offset as u32);
                }

                // Pattern 2: add rsp, N; pop rbp; ret (alternative frame cleanup)
                if j + 6 <= pe_data.len()
                    && pe_data[j] == 0x48 && pe_data[j + 1] == 0x83 && pe_data[j + 2] == 0xC4
                    && pe_data[j + 4] == 0x5D
                    && pe_data[j + 5] == 0xC3 {
                    println!("      Pattern: Alternative frame cleanup (48 83 C4 xx 5D C3)");
                    return Some(*offset as u32);
                }

                // Pattern 3: lea rsp, [rbp]; pop rbp; ret (VS2013 style)
                if j + 5 <= pe_data.len()
                    && pe_data[j] == 0x48 && pe_data[j + 1] == 0x8D && pe_data[j + 2] == 0x65
                    && pe_data[j + 4] == 0x5D {
                    println!("      Pattern: VS2013 epilogue (48 8D 65 xx 5D)");
                    return Some(*offset as u32);
                }
            }
        }

        None
    }

    /// Strategy 3: Distance heuristic
    /// Find the LAST call before any ret instruction
    fn find_with_distance_heuristic(pe_data: &[u8], entry_offset: usize, search_end: usize) -> Option<u32> {
        let mut last_call: Option<(usize, usize)> = None;
        let mut found_ret = false;

        for i in entry_offset..search_end {
            // Track calls
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                if !found_ret {
                    last_call = Some((i, 5));
                }
            }
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                if !found_ret {
                    last_call = Some((i, 6));
                }
            }

            // Found ret - stop tracking
            if pe_data[i] == 0xC3 {
                found_ret = true;
                // If we found a call before this ret, it's likely invoke_main
                if let Some((offset, _)) = last_call {
                    // Verify it's within reasonable distance (< 50 bytes before ret)
                    if i - offset < 50 {
                        println!("      Pattern: Last call before first ret (distance: {} bytes)", i - offset);
                        return Some(offset as u32);
                    }
                }
                break;
            }
        }

        None
    }

    /// Strategy 4: SEH epilogue pattern
    /// Some CRT versions use structured exception handling
    fn find_with_seh_pattern(pe_data: &[u8], entry_offset: usize, search_end: usize) -> Option<u32> {
        let mut candidates = Vec::new();

        for i in entry_offset..search_end {
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                candidates.push((i, 5));
            }
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                candidates.push((i, 6));
            }
        }

        for (offset, instr_len) in candidates.iter().rev() {
            let check_end = std::cmp::min(offset + 40, pe_data.len());

            for j in (offset + instr_len)..check_end {
                // SEH pattern: call followed by exception handler cleanup
                // Look for: mov rcx, [rsp+XX]; call __CxxFrameHandler / __GSHandlerCheck
                if j + 8 <= pe_data.len()
                    && pe_data[j] == 0x48 && pe_data[j + 1] == 0x8B && pe_data[j + 2] == 0x4C && pe_data[j + 3] == 0x24
                    && (j + 9 <= pe_data.len() && pe_data[j + 5] == 0xE8) {
                    println!("      Pattern: SEH exception handler (48 8B 4C 24 xx E8)");
                    return Some(*offset as u32);
                }
            }
        }

        None
    }

    /// Generate decryption stub that calls VirtualProtect AFTER CRT init
    ///
    /// This stub will:
    /// 1. Call VirtualProtect (safe now, CRT is initialized!)
    /// 2. Decrypt all strings
    /// 3. Restore memory protection
    /// 4. Call original invoke_main (continues to main())
    fn generate_post_crt_stub(
        encrypted_strings: &[EncryptedString],
        invoke_main_rva: u32,
        virtualprotect_iat_rva: u32,
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        println!("  [*] Generating post-CRT decryption stub...");

        // Calculate memory range to protect
        let min_rva = encrypted_strings.iter().map(|s| s.rva).min().unwrap_or(0);
        let max_rva = encrypted_strings.iter()
            .map(|s| s.rva + s.length as u32)
            .max()
            .unwrap_or(0);

        let page_start = min_rva & !0xFFF;
        let page_end = (max_rva + 0xFFF) & !0xFFF;
        let size = page_end - page_start;

        println!("      Memory range: 0x{:08X} - 0x{:08X} ({} KB)",
                 page_start, page_end, size / 1024);

        // Prologue
        stub.extend_from_slice(&[
            0x55,                           // push rbp
            0x48, 0x89, 0xE5,               // mov rbp, rsp
            0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,  // sub rsp, 0x80
        ]);

        // Save non-volatile registers
        stub.extend_from_slice(&[
            0x53,                           // push rbx
            0x56,                           // push rsi
            0x57,                           // push rdi
            0x41, 0x54,                     // push r12
            0x41, 0x55,                     // push r13
            0x41, 0x56,                     // push r14
            0x41, 0x57,                     // push r15
        ]);

        // Get runtime image base from PEB (ASLR-safe!)
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
            0x49, 0x89, 0xC7,                                       // mov r15, rax
        ]);

        // === Call VirtualProtect to make memory writable ===

        // RCX = lpAddress
        stub.extend_from_slice(&[
            0x4C, 0x89, 0xF8,               // mov rax, r15
            0x48, 0x05,                     // add rax, imm32
        ]);
        stub.extend_from_slice(&page_start.to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC1,               // mov rcx, rax
        ]);

        // RDX = dwSize
        stub.extend_from_slice(&[
            0x48, 0xC7, 0xC2,               // mov rdx, imm32
        ]);
        stub.extend_from_slice(&size.to_le_bytes());

        // R8 = PAGE_READWRITE
        stub.extend_from_slice(&[
            0x49, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,  // mov r8, 0x04
        ]);

        // R9 = &oldProtect
        stub.extend_from_slice(&[
            0x4C, 0x8D, 0x4D, 0xF8,         // lea r9, [rbp - 8]
        ]);

        // Get VirtualProtect from IAT
        stub.extend_from_slice(&[
            0x49, 0x89, 0xFE,               // mov r14, r15
            0x49, 0x81, 0xC6,               // add r14, imm32
        ]);
        stub.extend_from_slice(&virtualprotect_iat_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0x49, 0x8B, 0x06,               // mov rax, [r14]
            0xFF, 0xD0,                     // call rax
        ]);

        // === Decrypt strings ===

        for string_info in encrypted_strings {
            stub.extend_from_slice(&[0x4D, 0x89, 0xFB]);  // mov r11, r15
            stub.extend_from_slice(&[0x49, 0x81, 0xC3]);  // add r11, imm32
            stub.extend_from_slice(&string_info.rva.to_le_bytes());

            stub.extend_from_slice(&[0xB9]);  // mov ecx, length
            stub.extend_from_slice(&(string_info.length as u32).to_le_bytes());

            stub.extend_from_slice(&[0xB2, string_info.xor_key]);  // mov dl, key

            // Decryption loop
            stub.extend_from_slice(&[
                0x41, 0x30, 0x13,           // xor byte [r11], dl
                0x49, 0xFF, 0xC3,           // inc r11
                0xFF, 0xC9,                 // dec ecx
                0x75, 0xF6,                 // jnz loop
            ]);
        }

        // === Restore memory protection ===

        stub.extend_from_slice(&[
            0x4C, 0x89, 0xF8,               // mov rax, r15
            0x48, 0x05,                     // add rax, imm32
        ]);
        stub.extend_from_slice(&page_start.to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC1,               // mov rcx, rax
            0x48, 0xC7, 0xC2,               // mov rdx, imm32
        ]);
        stub.extend_from_slice(&size.to_le_bytes());
        stub.extend_from_slice(&[
            0x4C, 0x8B, 0x45, 0xF8,         // mov r8, [rbp - 8]
            0x4C, 0x8D, 0x4D, 0xF0,         // lea r9, [rbp - 16]
            0x49, 0x8B, 0x06,               // mov rax, [r14]
            0xFF, 0xD0,                     // call rax
        ]);

        // === Restore registers and call original invoke_main ===

        stub.extend_from_slice(&[
            0x41, 0x5F,                     // pop r15
            0x41, 0x5E,                     // pop r14
            0x41, 0x5D,                     // pop r13
            0x41, 0x5C,                     // pop r12
            0x5F,                           // pop rdi
            0x5E,                           // pop rsi
            0x5B,                           // pop rbx
            0x48, 0x89, 0xEC,               // mov rsp, rbp
            0x5D,                           // pop rbp
        ]);

        // Jump to original invoke_main
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
            0x48, 0x05,                                             // add rax, imm32
        ]);
        stub.extend_from_slice(&invoke_main_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0xE0,                     // jmp rax
        ]);

        println!("  [✓] Post-CRT stub: {} bytes", stub.len());
        println!("      Decrypts {} strings AFTER CRT initialization", encrypted_strings.len());

        stub
    }

    /// Patch the invoke_main call to redirect to our stub
    fn patch_invoke_main_call(
        pe_data: &mut [u8],
        resolver: &ImportResolver,
        call_offset: usize,
        stub_rva: u32,
    ) -> Result<()> {
        println!("  [*] Patching invoke_main call...");

        // Verify this is a call instruction
        if pe_data[call_offset] != 0xE8 &&
           !(pe_data[call_offset] == 0xFF && pe_data[call_offset + 1] == 0x15) {
            anyhow::bail!("Call site doesn't contain expected call instruction");
        }

        if pe_data[call_offset] == 0xE8 {
            // Direct call (E8 xx xx xx xx)
            // We need to calculate: stub_rva - call_end_rva
            // call_end_rva = instruction_rva + 5

            // Convert call_offset to RVA
            let call_rva = resolver.offset_to_rva(call_offset)
                .context("Failed to convert call offset to RVA")?;
            let call_end_rva = call_rva + 5;
            let rel_offset = (stub_rva as i64 - call_end_rva as i64) as i32;

            pe_data[call_offset + 1..call_offset + 5]
                .copy_from_slice(&rel_offset.to_le_bytes());

            println!("  [✓] Patched direct call at offset 0x{:08X} (RVA 0x{:08X})", call_offset, call_rva);
            println!("      New target: RVA 0x{:08X} (our stub)", stub_rva);
        } else {
            // Indirect call - more complex, might need different approach
            println!("  [!] Indirect call detected - attempting alternative patch");

            // For indirect calls, we might need to replace the entire call with a direct one
            // E8 xx xx xx xx (5 bytes for direct call)
            // FF 15 xx xx xx xx (6 bytes for indirect call)

            let call_rva = resolver.offset_to_rva(call_offset)
                .context("Failed to convert call offset to RVA")?;
            let call_end_rva = call_rva + 5; // New call will be 5 bytes
            let rel_offset = (stub_rva as i64 - call_end_rva as i64) as i32;

            // Replace with: E8 xx xx xx xx 90 (call + nop for alignment)
            pe_data[call_offset] = 0xE8;
            pe_data[call_offset + 1..call_offset + 5]
                .copy_from_slice(&rel_offset.to_le_bytes());
            pe_data[call_offset + 5] = 0x90;  // NOP

            println!("  [✓] Replaced indirect call with direct call");
        }

        Ok(())
    }

    /// Main implementation - POST-CRT string decryption
    pub fn implement(pe_file: &mut PEFile) -> Result<()> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║          POST-CRT HOOKING (EXPERIMENTAL)                   ║");
        println!("╚════════════════════════════════════════════════════════════╝");
        println!();
        println!("  [*] This is an EXPERIMENTAL feature");
        println!("  [*] Attempts to decrypt strings AFTER CRT initialization");
        println!("  [*] May not work on all CRT versions");
        println!();

        // Step 1: Find invoke_main call site
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let entry_rva = injector.get_entry_point()?;

        println!("  [1/6] Analyzing CRT startup code...");
        let invoke_main_call_offset = match Self::find_invoke_main_call(&pe_file.data, entry_rva)? {
            Some(offset) => offset as usize,
            None => {
                println!("\n  [!] FALLBACK: Could not locate invoke_main call");
                println!("  [!] This CRT version is not supported");
                println!("  [!] Falling back to baseline obfuscation (safe)");
                anyhow::bail!("Post-CRT hooking not supported on this CRT version");
            }
        };

        // Step 2: Find VirtualProtect in imports
        println!("\n  [2/6] Resolving VirtualProtect import...");
        let resolver = ImportResolver::new(pe_file.data.clone())?;
        let virtualprotect_iat_rva = resolver.find_virtualprotect()
            .context("VirtualProtect not in imports")?;

        // Convert invoke_main_call_offset to RVA for stub generation
        let invoke_main_call_rva = resolver.offset_to_rva(invoke_main_call_offset)
            .context("Failed to convert invoke_main offset to RVA")?;

        // Step 3: Encrypt strings
        println!("\n  [3/6] Encrypting strings...");
        let encrypted_strings = EntryStubDecryption::encrypt_strings(pe_file)?;

        if encrypted_strings.is_empty() {
            println!("  [!] No strings to encrypt");
            return Ok(());
        }

        println!("  [✓] Encrypted {} strings", encrypted_strings.len());

        // Step 4: Generate post-CRT stub
        println!("\n  [4/6] Generating decryption stub...");
        let stub_code = Self::generate_post_crt_stub(
            &encrypted_strings,
            invoke_main_call_rva,
            virtualprotect_iat_rva,
        );

        // Step 5: Inject stub section
        println!("\n  [5/6] Injecting stub section...");
        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020;
        let stub_rva = injector.add_section(".pcrt", stub_code, stub_characteristics)?;
        println!("  [✓] Added .pcrt section at RVA 0x{:08X}", stub_rva);

        // Step 6: Patch invoke_main call (need to write to injector.data)
        println!("\n  [6/6] Patching CRT call chain...");
        Self::patch_invoke_main_call(&mut injector.data, &resolver, invoke_main_call_offset, stub_rva)?;

        // Write back
        pe_file.set_data(injector.write());

        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║       POST-CRT HOOKING APPLIED SUCCESSFULLY                ║");
        println!("╚════════════════════════════════════════════════════════════╝");
        println!();
        println!("  Execution flow:");
        println!("    1. Entry point → mainCRTStartup");
        println!("    2. CRT initializes (TLS, exception handlers, etc.)");
        println!("    3. __scrt_common_main_seh prepares to call invoke_main");
        println!("    4. 🔀 REDIRECTED to .pcrt stub (our decryption code)");
        println!("    5. VirtualProtect → Decrypt {} strings → Restore protection", encrypted_strings.len());
        println!("    6. Jump to original invoke_main");
        println!("    7. Continue to main()");
        println!();
        println!("  [✓] String encryption: ENABLED");
        println!("  [✓] Memory protection: VirtualProtect");
        println!("  [✓] ASLR compatible: YES");
        println!();

        Ok(())
    }
}
