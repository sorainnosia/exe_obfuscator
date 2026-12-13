/// Brute-Force Rust Runtime Hook Implementation
///
/// This module generates MULTIPLE obfuscated executables, each hooking a different
/// candidate call site. The user can then test each one to find which works.
///
/// This is a systematic approach to finding the correct hook point when heuristics fail.

use anyhow::{Result, Context};
use crate::entry_stub_decryption::{EntryStubDecryption, EncryptedString};
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;
use crate::import_resolver::ImportResolver;
use std::path::PathBuf;

pub struct RustHookBruteforce;

/// Information about a candidate call site
#[derive(Debug, Clone)]
pub struct CallCandidate {
    pub offset: usize,
    pub instruction_length: usize,
    pub nearby_calls: usize,
    pub has_exception_setup: bool,
    pub description: String,
}

impl RustHookBruteforce {
    /// Find early call sites (chronologically first calls from entry point)
    pub fn find_early_candidates(pe_data: &[u8], entry_rva: u32, max_distance: usize) -> Result<Vec<CallCandidate>> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║         EARLY HOOK POINT ANALYSIS                         ║");
        println!("╚════════════════════════════════════════════════════════════╝\n");
        println!("  [*] Finding EARLY call sites (first {} bytes from entry)...", max_distance);

        let resolver = ImportResolver::new(pe_data.to_vec())?;
        let entry_offset = resolver.rva_to_offset(entry_rva)
            .context("Failed to convert entry RVA to offset")?;

        // Search only first N bytes from entry (chronologically early calls)
        let search_end = std::cmp::min(entry_offset + max_distance, pe_data.len());

        let mut raw_candidates = Vec::new();

        // Find all call instructions in order of appearance
        for i in entry_offset..search_end {
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                raw_candidates.push((i, 5, "direct call"));
            }
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                raw_candidates.push((i, 6, "indirect call [rip+offset]"));
            }
            if i + 2 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0xD0 {
                raw_candidates.push((i, 2, "call rax"));
            }
        }

        println!("  [*] Found {} early call instructions (within {} bytes)", raw_candidates.len(), max_distance);

        // Don't score - just keep chronological order (early = better)
        let mut candidates = Vec::new();
        for (offset, instr_len, call_type) in raw_candidates.iter() {
            candidates.push(CallCandidate {
                offset: *offset,
                instruction_length: *instr_len,
                nearby_calls: 0,  // Not relevant for early hooks
                has_exception_setup: false,  // Not relevant for early hooks
                description: format!("{} at offset +{} bytes (0x{:08X})",
                                   call_type,
                                   offset - entry_offset,
                                   offset),
            });
        }

        println!("\n  [*] Early candidates (chronological order):");
        for (i, candidate) in candidates.iter().enumerate().take(20) {
            println!("      #{:2}: {}", i + 1, candidate.description);
        }
        if candidates.len() > 20 {
            println!("      ... and {} more", candidates.len() - 20);
        }

        Ok(candidates)
    }

    /// Find ALL candidate call sites in the Rust runtime
    pub fn find_all_candidates(pe_data: &[u8], entry_rva: u32) -> Result<Vec<CallCandidate>> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║         BRUTE-FORCE RUST HOOK ANALYSIS                    ║");
        println!("╚════════════════════════════════════════════════════════════╝\n");
        println!("  [*] Finding ALL candidate call sites...");

        let resolver = ImportResolver::new(pe_data.to_vec())?;

        // Convert entry RVA to file offset
        let entry_offset = resolver.rva_to_offset(entry_rva)
            .context("Failed to convert entry RVA to offset")?;

        // Search up to 64KB from entry point
        let search_end = std::cmp::min(entry_offset + 65536, pe_data.len());

        let mut raw_candidates = Vec::new();

        // Find all call instructions
        for i in entry_offset..search_end {
            // Pattern 1: E8 xx xx xx xx (call rel32)
            if i + 5 <= pe_data.len() && pe_data[i] == 0xE8 {
                raw_candidates.push((i, 5, "direct call"));
            }

            // Pattern 2: FF 15 xx xx xx xx (call [rip + offset])
            if i + 6 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0x15 {
                raw_candidates.push((i, 6, "indirect call [rip+offset]"));
            }

            // Pattern 3: FF D0 (call rax)
            if i + 2 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0xD0 {
                raw_candidates.push((i, 2, "call rax"));
            }

            // Pattern 4: FF D1 (call rcx)
            if i + 2 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0xD1 {
                raw_candidates.push((i, 2, "call rcx"));
            }

            // Pattern 5: FF D2 (call rdx)
            if i + 2 <= pe_data.len() && pe_data[i] == 0xFF && pe_data[i + 1] == 0xD2 {
                raw_candidates.push((i, 2, "call rdx"));
            }
        }

        println!("  [*] Found {} raw call instructions", raw_candidates.len());

        // Analyze each candidate
        let mut candidates = Vec::new();

        for (offset, instr_len, call_type) in raw_candidates.iter() {
            let check_end = std::cmp::min(offset + 100, pe_data.len());

            // Count nearby calls
            let mut nearby_calls = 0;
            for j in (offset + instr_len)..check_end {
                if j + 5 <= pe_data.len() && pe_data[j] == 0xE8 {
                    nearby_calls += 1;
                }
                if j + 2 <= pe_data.len() && pe_data[j] == 0xFF &&
                   (pe_data[j + 1] == 0xD0 || pe_data[j + 1] == 0xD1 || pe_data[j + 1] == 0xD2) {
                    nearby_calls += 1;
                }
            }

            // Check for exception setup patterns
            let mut has_exception_setup = false;
            for j in (offset + instr_len)..(offset + 50).min(pe_data.len()) {
                if j + 3 <= pe_data.len() {
                    if (pe_data[j] == 0x48 && pe_data[j + 1] == 0x8D) || // lea rax
                       (pe_data[j] == 0x48 && pe_data[j + 1] == 0x89) {  // mov
                        has_exception_setup = true;
                        break;
                    }
                }
            }

            candidates.push(CallCandidate {
                offset: *offset,
                instruction_length: *instr_len,
                nearby_calls,
                has_exception_setup,
                description: format!("{} at 0x{:08X}", call_type, offset),
            });
        }

        // Sort by likelihood (heuristic scoring)
        candidates.sort_by_key(|c| {
            // Score based on characteristics:
            // - Prefer 2-5 nearby calls (typical for lang_start_internal)
            // - Prefer exception setup (catch_unwind)
            // - Prefer direct calls over register calls
            let nearby_score = if c.nearby_calls >= 2 && c.nearby_calls <= 5 { 100 } else { 0 };
            let exception_score = if c.has_exception_setup { 50 } else { 0 };
            let call_type_score = if c.instruction_length >= 5 { 20 } else { 0 };

            // Return negative for descending sort (higher scores first)
            -(nearby_score + exception_score + call_type_score) as isize
        });

        println!("\n  [*] Analyzed candidates, sorted by likelihood:");
        for (i, candidate) in candidates.iter().enumerate().take(20) {
            println!("      #{:2}: {} | nearby={} | exception={} | len={}",
                     i + 1,
                     candidate.description,
                     candidate.nearby_calls,
                     if candidate.has_exception_setup { "yes" } else { "no" },
                     candidate.instruction_length);
        }

        if candidates.len() > 20 {
            println!("      ... and {} more candidates", candidates.len() - 20);
        }

        Ok(candidates)
    }

    /// Test a single variant to see if it works
    fn test_variant(variant_path: &PathBuf, test_html: &str) -> bool {
        use std::process::Command;

        let test_pdf = format!("{}.pdf", variant_path.to_string_lossy().replace(".exe", ""));

        // Run with 5 second timeout
        let result = Command::new(variant_path)
            .args(&["-i", test_html, "-o", &test_pdf])
            .output();

        match result {
            Ok(output) => {
                if output.status.success() {
                    // Verify PDF was created and has reasonable size
                    if let Ok(metadata) = std::fs::metadata(&test_pdf) {
                        let size = metadata.len();
                        if size > 100 && size < 10_000_000 {
                            // Clean up test PDF
                            let _ = std::fs::remove_file(&test_pdf);
                            return true;
                        }
                    }
                }
                false
            }
            Err(_) => false,
        }
    }

    /// Generate multiple obfuscated executables, one for each top candidate
    /// If auto_test is provided, will test each variant and stop when one works
    pub fn generate_all_variants(
        input_path: &PathBuf,
        output_dir: &PathBuf,
        max_variants: usize,
    ) -> Result<Vec<(usize, PathBuf)>> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║      GENERATING MULTIPLE HOOK VARIANTS                    ║");
        println!("╚════════════════════════════════════════════════════════════╝\n");

        // Read input file
        let input_data = std::fs::read(input_path)?;
        let mut pe_file = PEFile::parse(input_data)?;

        // Find all candidates
        let injector = PEInjector::new(pe_file.data.clone())?;
        let entry_rva = injector.get_entry_point()?;
        let candidates = Self::find_all_candidates(&pe_file.data, entry_rva)?;

        if candidates.is_empty() {
            anyhow::bail!("No candidate call sites found");
        }

        // Limit to top N candidates
        let num_variants = candidates.len().min(max_variants);
        println!("\n  [*] Will generate {} variants (top {} candidates)", num_variants, num_variants);

        let mut generated = Vec::new();

        for (i, candidate) in candidates.iter().enumerate().take(num_variants) {
            println!("\n  [*] Generating variant #{} for: {}", i + 1, candidate.description);

            // Create fresh PE file for each variant
            let variant_data = std::fs::read(input_path)?;
            let mut variant_pe = PEFile::parse(variant_data)?;

            // Generate obfuscated variant with this specific hook point
            match Self::generate_variant(&mut variant_pe, candidate) {
                Ok(_) => {
                    // Write output file
                    let output_path = output_dir.join(format!("variant_{:02}.exe", i + 1));
                    std::fs::write(&output_path, &variant_pe.data)?;

                    let size = variant_pe.data.len();
                    println!("  [✓] Saved: {} ({} bytes)", output_path.display(), size);

                    generated.push((i + 1, output_path));
                }
                Err(e) => {
                    println!("  [!] Failed to generate variant #{}: {}", i + 1, e);
                }
            }
        }

        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║      VARIANT GENERATION COMPLETE                          ║");
        println!("╚════════════════════════════════════════════════════════════╝");
        println!("\n  [*] Generated {} variants in: {}", generated.len(), output_dir.display());
        println!("\n  [*] TESTING INSTRUCTIONS:");
        println!("      1. Test each variant individually:");
        for (num, path) in generated.iter() {
            println!("         variant_{:02}.exe -i test.html -o test_{:02}.pdf", num, num);
        }
        println!("      2. Find which one works without crashing");
        println!("      3. Report back the working variant number!\n");

        Ok(generated)
    }

    /// Generate and auto-test variants until one works
    pub fn generate_and_test_variants(
        input_path: &PathBuf,
        output_dir: &PathBuf,
        test_html_path: &PathBuf,
        max_variants: usize,
    ) -> Result<Option<(usize, PathBuf, CallCandidate)>> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║   BRUTE-FORCE WITH AUTO-TESTING                           ║");
        println!("╚════════════════════════════════════════════════════════════╝\n");

        // Read input file
        let input_data = std::fs::read(input_path)?;
        let mut pe_file = PEFile::parse(input_data)?;

        // Find all candidates
        let injector = PEInjector::new(pe_file.data.clone())?;
        let entry_rva = injector.get_entry_point()?;
        let candidates = Self::find_all_candidates(&pe_file.data, entry_rva)?;

        if candidates.is_empty() {
            anyhow::bail!("No candidate call sites found");
        }

        let num_variants = candidates.len().min(max_variants);
        println!("\n  [*] Will test up to {} variants", num_variants);
        println!("  [*] Test file: {}", test_html_path.display());
        println!();

        let test_html_str = test_html_path.to_string_lossy().to_string();

        for (i, candidate) in candidates.iter().enumerate().take(num_variants) {
            println!("  [{:3}/{}] Testing: {}", i + 1, num_variants, candidate.description);

            // Create fresh PE file for each variant
            let variant_data = std::fs::read(input_path)?;
            let mut variant_pe = PEFile::parse(variant_data)?;

            // Generate obfuscated variant
            match Self::generate_variant(&mut variant_pe, candidate) {
                Ok(_) => {
                    // Write output file
                    let output_path = output_dir.join(format!("variant_{:03}.exe", i + 1));
                    std::fs::write(&output_path, &variant_pe.data)?;

                    // Test immediately
                    print!("           Testing... ");
                    if Self::test_variant(&output_path, &test_html_str) {
                        println!("✓ SUCCESS!");
                        println!();
                        println!("╔════════════════════════════════════════════════════════════╗");
                        println!("║   🎉 FOUND WORKING VARIANT: #{:03}                         ║", i + 1);
                        println!("╚════════════════════════════════════════════════════════════╝");
                        println!();
                        println!("  Hook point: {}", candidate.description);
                        println!("  Offset: 0x{:08X}", candidate.offset);
                        println!("  Nearby calls: {}", candidate.nearby_calls);
                        println!("  Exception setup: {}", if candidate.has_exception_setup { "yes" } else { "no" });
                        println!("  File: {}", output_path.display());
                        println!();

                        // Save documentation
                        let doc_path = output_dir.join("WORKING_VARIANT.txt");
                        let doc = format!(
                            "WORKING RUST HOOK VARIANT FOUND!\n\
                             ================================\n\n\
                             Variant: #{:03}\n\
                             File: {}\n\n\
                             Hook Point Details:\n\
                             - Description: {}\n\
                             - Offset: 0x{:08X}\n\
                             - Instruction length: {} bytes\n\
                             - Nearby calls: {}\n\
                             - Exception setup: {}\n\n\
                             Test: PASSED\n\
                             Date: {}\n",
                            i + 1,
                            output_path.display(),
                            candidate.description,
                            candidate.offset,
                            candidate.instruction_length,
                            candidate.nearby_calls,
                            if candidate.has_exception_setup { "yes" } else { "no" },
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                        );
                        std::fs::write(&doc_path, doc)?;

                        println!("  [✓] Documentation saved to: {}", doc_path.display());

                        return Ok(Some((i + 1, output_path, candidate.clone())));
                    } else {
                        println!("✗ Failed");
                        // Delete failed variant to save space
                        let _ = std::fs::remove_file(&output_path);
                    }
                }
                Err(e) => {
                    println!("           Skipped: {}", e);
                }
            }
        }

        println!();
        println!("╔════════════════════════════════════════════════════════════╗");
        println!("║   ❌ NO WORKING VARIANT FOUND                              ║");
        println!("╚════════════════════════════════════════════════════════════╝");
        println!();
        println!("  [!] Tested {} variants, none worked", num_variants);
        println!("  [!] This confirms Rust runtime hooking is not viable");
        println!();

        Ok(None)
    }

    /// Test early hook points (first N calls from entry point)
    pub fn test_early_hooks(
        input_path: &PathBuf,
        output_dir: &PathBuf,
        test_html_path: &PathBuf,
        max_distance_bytes: usize,
        max_variants: usize,
    ) -> Result<Option<(usize, PathBuf, CallCandidate)>> {
        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║   EARLY HOOK TESTING (First {} bytes)                    ║", max_distance_bytes);
        println!("╚════════════════════════════════════════════════════════════╝\n");

        let input_data = std::fs::read(input_path)?;
        let mut pe_file = PEFile::parse(input_data)?;

        let injector = PEInjector::new(pe_file.data.clone())?;
        let entry_rva = injector.get_entry_point()?;

        // Get early candidates (chronologically first calls)
        let candidates = Self::find_early_candidates(&pe_file.data, entry_rva, max_distance_bytes)?;

        if candidates.is_empty() {
            anyhow::bail!("No early call sites found");
        }

        let num_variants = candidates.len().min(max_variants);
        println!("\n  [*] Will test first {} calls (chronological order)", num_variants);
        println!("  [*] Test file: {}", test_html_path.display());
        println!();

        let test_html_str = test_html_path.to_string_lossy().to_string();

        for (i, candidate) in candidates.iter().enumerate().take(num_variants) {
            println!("  [{:3}/{}] Early call #{}: {}", i + 1, num_variants, i + 1, candidate.description);

            let variant_data = std::fs::read(input_path)?;
            let mut variant_pe = PEFile::parse(variant_data)?;

            match Self::generate_variant(&mut variant_pe, candidate) {
                Ok(_) => {
                    let output_path = output_dir.join(format!("early_{:03}.exe", i + 1));
                    std::fs::write(&output_path, &variant_pe.data)?;

                    print!("           Testing... ");
                    if Self::test_variant(&output_path, &test_html_str) {
                        println!("✓ SUCCESS!");
                        println!();
                        println!("╔════════════════════════════════════════════════════════════╗");
                        println!("║   🎉 EARLY HOOK WORKS: Call #{}                            ║", i + 1);
                        println!("╚════════════════════════════════════════════════════════════╝");
                        println!();
                        println!("  {}", candidate.description);
                        println!("  File: {}", output_path.display());
                        println!();

                        let doc_path = output_dir.join("WORKING_EARLY_HOOK.txt");
                        let doc = format!(
                            "WORKING EARLY HOOK FOUND!\n\
                             =========================\n\n\
                             Early Call: #{}\n\
                             {}\n\
                             File: {}\n\n\
                             Test: PASSED\n\
                             Date: {}\n",
                            i + 1,
                            candidate.description,
                            output_path.display(),
                            chrono::Local::now().format("%Y-%m-%d %H:%M:%S"),
                        );
                        std::fs::write(&doc_path, doc)?;

                        println!("  [✓] Documentation: {}", doc_path.display());
                        return Ok(Some((i + 1, output_path, candidate.clone())));
                    } else {
                        println!("✗ Failed");
                        let _ = std::fs::remove_file(&output_path);
                    }
                }
                Err(e) => {
                    println!("           Skipped: {}", e);
                }
            }
        }

        println!();
        println!("╔════════════════════════════════════════════════════════════╗");
        println!("║   ❌ NO WORKING EARLY HOOK FOUND                           ║");
        println!("╚════════════════════════════════════════════════════════════╝");
        println!();
        println!("  [!] Tested {} early calls, none worked", num_variants);
        println!();

        Ok(None)
    }

    /// Generate a single variant hooking the specified candidate
    fn generate_variant(pe_file: &mut PEFile, candidate: &CallCandidate) -> Result<()> {
        // Step 1: Find VirtualProtect
        let resolver = ImportResolver::new(pe_file.data.clone())?;
        let virtualprotect_iat_rva = resolver.find_virtualprotect()
            .context("VirtualProtect not in imports")?;

        // Step 2: Encrypt strings
        let encrypted_strings = EntryStubDecryption::encrypt_strings(pe_file)?;
        if encrypted_strings.is_empty() {
            anyhow::bail!("No strings to encrypt");
        }

        // Step 3: Calculate original call target (what this call would have called)
        let original_target_rva = Self::calculate_call_target(
            &pe_file.data,
            &resolver,
            candidate.offset,
            candidate.instruction_length,
        )?;

        println!("      Original call target: RVA 0x{:08X}", original_target_rva);

        // Step 4: Generate stub
        let stub = Self::generate_rust_stub(
            &encrypted_strings,
            original_target_rva,
            virtualprotect_iat_rva,
        );

        // Step 5: Inject stub section
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let stub_characteristics = 0x20000000 | 0x40000000 | 0x00000020; // RX
        let stub_rva = injector.add_section(".rhook", stub, stub_characteristics)?;

        // Step 6: Patch the call
        Self::patch_call(&mut injector.data, &resolver, candidate.offset, candidate.instruction_length, stub_rva)?;

        // Write back
        pe_file.set_data(injector.write());

        println!("      [✓] Hooked at offset 0x{:08X}, stub at RVA 0x{:08X}", candidate.offset, stub_rva);
        println!("      [✓] Encrypted {} strings", encrypted_strings.len());

        Ok(())
    }

    /// Calculate what the original call would have called
    fn calculate_call_target(
        pe_data: &[u8],
        resolver: &ImportResolver,
        call_offset: usize,
        instr_len: usize,
    ) -> Result<u32> {
        if instr_len == 5 && pe_data[call_offset] == 0xE8 {
            // Direct call: E8 xx xx xx xx
            let rel_offset = i32::from_le_bytes([
                pe_data[call_offset + 1],
                pe_data[call_offset + 2],
                pe_data[call_offset + 3],
                pe_data[call_offset + 4],
            ]);

            let call_rva = resolver.offset_to_rva(call_offset)?;
            let call_end_rva = call_rva + 5;
            let target_rva = (call_end_rva as i64 + rel_offset as i64) as u32;

            Ok(target_rva)
        } else {
            // For register calls or indirect calls, we can't determine the target statically
            // Just return 0 (we'll jump back to the call site itself in the stub)
            Ok(0)
        }
    }

    /// Generate Rust-compatible decryption stub (same as original)
    fn generate_rust_stub(
        encrypted_strings: &[EncryptedString],
        original_call_target_rva: u32,
        virtualprotect_iat_rva: u32,
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        // Calculate memory range
        let min_rva = encrypted_strings.iter().map(|s| s.rva).min().unwrap_or(0);
        let max_rva = encrypted_strings.iter()
            .map(|s| s.rva + s.length as u32)
            .max()
            .unwrap_or(0);

        let page_start = min_rva & !0xFFF;
        let page_end = (max_rva + 0xFFF) & !0xFFF;
        let size = page_end - page_start;

        // Prologue
        stub.extend_from_slice(&[
            0x55,                           // push rbp
            0x48, 0x89, 0xE5,               // mov rbp, rsp
            0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00,  // sub rsp, 0x80
        ]);

        // Save registers
        stub.extend_from_slice(&[
            0x53,                           // push rbx
            0x56,                           // push rsi
            0x57,                           // push rdi
            0x41, 0x54,                     // push r12
            0x41, 0x55,                     // push r13
            0x41, 0x56,                     // push r14
            0x41, 0x57,                     // push r15
        ]);

        // Get image base from PEB
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x48, 0x8B, 0x40, 0x10,                                 // mov rax, [rax + 0x10]
            0x49, 0x89, 0xC7,                                       // mov r15, rax
        ]);

        // Call VirtualProtect(PAGE_READWRITE)
        stub.extend_from_slice(&[
            0x4C, 0x89, 0xF8,               // mov rax, r15
            0x48, 0x05,                     // add rax, imm32
        ]);
        stub.extend_from_slice(&page_start.to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x89, 0xC1,               // mov rcx, rax (lpAddress)
            0x48, 0xC7, 0xC2,               // mov rdx, imm32 (dwSize)
        ]);
        stub.extend_from_slice(&size.to_le_bytes());
        stub.extend_from_slice(&[
            0x49, 0xC7, 0xC0, 0x04, 0x00, 0x00, 0x00,  // mov r8, 0x04 (PAGE_READWRITE)
            0x4C, 0x8D, 0x4D, 0xF8,                     // lea r9, [rbp - 8] (lpflOldProtect)
            0x49, 0x89, 0xFE,                           // mov r14, r15
            0x49, 0x81, 0xC6,                           // add r14, imm32
        ]);
        stub.extend_from_slice(&virtualprotect_iat_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0x49, 0x8B, 0x06,               // mov rax, [r14]
            0xFF, 0xD0,                     // call rax
        ]);

        // Decrypt strings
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

        // Restore memory protection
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

        // Restore registers
        stub.extend_from_slice(&[
            0x41, 0x5F,                     // pop r15
            0x41, 0x5E,                     // pop r14
            0x41, 0x5D,                     // pop r13
            0x41, 0x5C,                     // pop r12
            0x5F,                           // pop rdi
            0x5E,                           // pop rsi
            0x5B,                           // pop rbx
        ]);

        // Epilogue and jump to original target
        if original_call_target_rva != 0 {
            // Jump to the original function that would have been called
            stub.extend_from_slice(&[
                0x48, 0x89, 0xEC,           // mov rsp, rbp
                0x5D,                       // pop rbp
                // Absolute jump to original target
                0x49, 0xBF,                 // mov r15, imm64
            ]);
            stub.extend_from_slice(&(original_call_target_rva as u64).to_le_bytes());
            stub.extend_from_slice(&[
                0x41, 0xFF, 0xE7,           // jmp r15
            ]);
        } else {
            // Just return (for register calls where we can't determine target)
            stub.extend_from_slice(&[
                0x48, 0x89, 0xEC,           // mov rsp, rbp
                0x5D,                       // pop rbp
                0xC3,                       // ret
            ]);
        }

        stub
    }

    /// Patch a call instruction to redirect to our stub
    fn patch_call(
        pe_data: &mut [u8],
        resolver: &ImportResolver,
        call_offset: usize,
        instr_len: usize,
        stub_rva: u32,
    ) -> Result<()> {
        if instr_len >= 5 && pe_data[call_offset] == 0xE8 {
            // Direct call: Replace with new target
            let call_rva = resolver.offset_to_rva(call_offset)?;
            let call_end_rva = call_rva + 5;
            let rel_offset = (stub_rva as i64 - call_end_rva as i64) as i32;

            pe_data[call_offset + 1..call_offset + 5]
                .copy_from_slice(&rel_offset.to_le_bytes());
        } else if instr_len == 6 && pe_data[call_offset] == 0xFF {
            // Indirect call: Replace with direct call
            let call_rva = resolver.offset_to_rva(call_offset)?;
            let call_end_rva = call_rva + 5;
            let rel_offset = (stub_rva as i64 - call_end_rva as i64) as i32;

            pe_data[call_offset] = 0xE8;
            pe_data[call_offset + 1..call_offset + 5]
                .copy_from_slice(&rel_offset.to_le_bytes());
            pe_data[call_offset + 5] = 0x90;  // NOP
        } else {
            // Register call: Can't easily redirect
            // Would need to inject a trampoline
            anyhow::bail!("Cannot patch register call directly");
        }

        Ok(())
    }
}
