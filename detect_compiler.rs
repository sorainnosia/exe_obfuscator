use pelite::pe64::{Pe, PeFile};
use pelite::FileMap;
use std::env;
use std::collections::HashSet;

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        eprintln!("Usage: {} <executable>", args[0]);
        eprintln!("Example: {} pdfmaker.exe", args[0]);
        std::process::exit(1);
    }

    let path = &args[1];
    let file_map = FileMap::open(path).expect("Failed to open file");
    let pe = PeFile::from_bytes(&file_map).expect("Failed to parse PE file");

    println!("=== Compiler Detection Analysis ===");
    println!("File: {}", path);
    println!();

    let mut rust_indicators = 0;
    let mut gcc_indicators = 0;
    let mut mingw_indicators = 0;
    let mut all_libs = HashSet::new();

    // 1. Check linked libraries (MOST RELIABLE)
    println!("--- Linked Libraries (Primary Indicator) ---");
    if let Ok(imports) = pe.imports() {
        for dll in imports {
            if let Ok(dll_name) = dll.dll_name() {
                let lib = dll_name.to_str().unwrap_or("").to_string();
                all_libs.insert(lib.clone());
                println!("  Library: {}", lib);

                let lib_lower = lib.to_lowercase();

                // Rust MSVC uses UCRT (Universal CRT)
                if lib_lower.contains("vcruntime") {
                    println!("    -> [RUST/MSVC] vcruntime (MSVC runtime)");
                    rust_indicators += 3;
                }
                if lib_lower.contains("ucrtbase") || lib_lower.starts_with("api-ms-win-crt") {
                    println!("    -> [RUST/MSVC] UCRT (Universal C Runtime)");
                    rust_indicators += 3;
                }

                // MinGW uses MSVCRT (old runtime)
                if lib_lower.contains("msvcrt.dll") && !lib_lower.contains("ucrt") {
                    println!("    -> [MINGW] msvcrt.dll (MinGW default runtime)");
                    mingw_indicators += 3;
                }

                // GCC-specific libraries
                if lib_lower.contains("libgcc") || lib_lower.contains("libstdc++") {
                    println!("    -> [GCC] GCC runtime libraries");
                    gcc_indicators += 3;
                }
                if lib_lower.contains("mingw") {
                    println!("    -> [MINGW] MinGW libraries");
                    mingw_indicators += 2;
                }
            }
        }
    }

    // 2. Check section names
    println!();
    println!("--- Section Analysis ---");
    let section_headers = pe.section_headers();
    let mut has_pdata = false;
    let mut has_xdata = false;
    let mut has_mingw_sections = false;
    let mut has_gcc_sections = false;

    for section in section_headers {
        if let Ok(name) = section.name() {
            let name_str = name.to_string();
            println!("  Section: {}", name_str);

            // MSVC/Rust uses .pdata and .xdata for SEH (Structured Exception Handling)
            if name_str == ".pdata" {
                println!("    -> [RUST/MSVC] .pdata (SEH exception tables)");
                rust_indicators += 2;
                has_pdata = true;
            }
            if name_str == ".xdata" {
                println!("    -> [RUST/MSVC] .xdata (SEH unwind information)");
                rust_indicators += 2;
                has_xdata = true;
            }

            // MinGW may use $mn suffixes
            if name_str.contains("$mn") {
                println!("    -> [MINGW] $mn suffix (MinGW section naming)");
                mingw_indicators += 1;
                has_mingw_sections = true;
            }

            // GCC uses .ctors and .dtors
            if name_str == ".ctors" || name_str == ".dtors" {
                println!("    -> [GCC] {}", name_str);
                gcc_indicators += 2;
                has_gcc_sections = true;
            }
        }
    }

    // 3. Check for compiler-specific strings
    println!();
    println!("--- String Analysis (in .rdata section) ---");
    let mut found_rust_strings = false;
    let mut found_gcc_strings = false;

    for section in section_headers {
        if let Ok(name) = section.name() {
            let name_str = name.to_string();
            // Only check .rdata (read-only data) or .data sections
            if name_str == ".rdata" || name_str == ".data" {
                if let Ok(data) = pe.get_section_bytes(section) {
                    let data_str = String::from_utf8_lossy(data);

                    // Rust panic strings
                    if data_str.contains("rust_panic") || data_str.contains("rust_begin_unwind") {
                        println!("  [RUST] Found rust panic handler");
                        rust_indicators += 2;
                        found_rust_strings = true;
                    }
                    if data_str.contains("panicked at") {
                        println!("  [RUST] Found 'panicked at' string");
                        rust_indicators += 1;
                        found_rust_strings = true;
                    }

                    // GCC version strings
                    if data_str.contains("GCC:") || data_str.contains("GNU C") {
                        println!("  [GCC] Found GCC version string");
                        gcc_indicators += 2;
                        found_gcc_strings = true;
                    }
                }
            }
        }
    }

    // 4. Check TLS (Thread Local Storage)
    println!();
    println!("--- TLS Analysis ---");
    if let Ok(_tls) = pe.tls() {
        println!("  TLS directory found");
        println!("    -> [RUST/MSVC] TLS (common in MSVC toolchain)");
        rust_indicators += 1;
    } else {
        println!("  No TLS directory");
    }

    // Summary
    println!();
    println!("==============================================");
    println!("=== DETECTION SUMMARY ===");
    println!("==============================================");
    println!("Rust/MSVC indicators: {}", rust_indicators);
    println!("GCC indicators: {}", gcc_indicators);
    println!("MinGW indicators: {}", mingw_indicators);
    println!();

    let total = rust_indicators + gcc_indicators + mingw_indicators;
    if total == 0 {
        println!("❓ UNKNOWN: No clear indicators found");
        println!("The executable may be heavily stripped or use a different toolchain");
    } else if rust_indicators > gcc_indicators + mingw_indicators {
        println!("🦀 DETECTED: Rust (MSVC toolchain)");
        println!("Confidence: {}%", (rust_indicators * 100) / total);

        println!();
        println!("Key Evidence:");
        if all_libs.iter().any(|l| l.to_lowercase().contains("vcruntime")) {
            println!("  ✓ Uses vcruntime140.dll (MSVC runtime)");
        }
        if all_libs.iter().any(|l| l.to_lowercase().contains("ucrtbase") || l.starts_with("api-ms-win-crt")) {
            println!("  ✓ Uses UCRT (Universal C Runtime)");
        }
        if has_pdata && has_xdata {
            println!("  ✓ Has .pdata and .xdata (SEH exception handling)");
        }
        if found_rust_strings {
            println!("  ✓ Contains Rust-specific strings");
        }
    } else {
        println!("🔧 DETECTED: C/C++ (GCC/MinGW toolchain)");
        println!("Confidence: {}%", ((gcc_indicators + mingw_indicators) * 100) / total);

        println!();
        println!("Key Evidence:");
        if all_libs.iter().any(|l| l.to_lowercase().contains("msvcrt.dll")) {
            println!("  ✓ Uses msvcrt.dll (MinGW default runtime)");
        }
        if has_mingw_sections {
            println!("  ✓ Has MinGW-style section naming ($mn suffix)");
        }
        if has_gcc_sections {
            println!("  ✓ Has GCC-specific sections (.ctors/.dtors)");
        }
        if found_gcc_strings {
            println!("  ✓ Contains GCC version strings");
        }
    }

    println!();
    println!("==============================================");
    println!("=== ANSWER TO YOUR QUESTION ===");
    println!("==============================================");

    if total > 0 {
        println!("YES, it IS possible to differentiate between Rust and GNU/MinGW executables!");
        println!();
        println!("The key differentiators are:");
        println!();
        println!("1. RUNTIME LIBRARIES (Most Reliable):");
        println!("   Rust (MSVC):  vcruntime140.dll + UCRT (api-ms-win-crt-*.dll)");
        println!("   MinGW:        msvcrt.dll (old runtime)");
        println!();
        println!("2. PE SECTIONS:");
        println!("   Rust (MSVC):  .pdata + .xdata (for SEH exception handling)");
        println!("   MinGW:        May have $mn suffixes, .ctors, .dtors");
        println!();
        println!("3. STRINGS:");
        println!("   Rust:         'rust_panic', 'panicked at'");
        println!("   GCC:          'GCC:', 'GNU C'");
        println!();

        if rust_indicators > gcc_indicators + mingw_indicators {
            println!("This specific executable ({}) is RUST (MSVC)", path);
        } else {
            println!("This specific executable ({}) is GCC/MinGW", path);
        }
    } else {
        println!("UNCLEAR for this specific executable.");
        println!("No strong compiler indicators found.");
    }

    println!();
    println!("==============================================");
    println!("=== PRACTICAL IMPLICATIONS ===");
    println!("==============================================");
    println!();
    println!("Before obfuscation detection is MORE reliable because:");
    println!("  • Runtime DLL imports are intact");
    println!("  • Section names are original");
    println!("  • Compiler strings are present");
    println!();
    println!("After obfuscation BOTH may look similar because:");
    println!("  • Import table might be modified");
    println!("  • Sections might be renamed");
    println!("  • Strings might be encrypted");
    println!("  • But runtime dependencies (DLLs) usually remain!");
    println!();
    println!("So YES, you can detect BEFORE obfuscation, but AFTER obfuscation");
    println!("detection becomes harder (though DLL dependencies are a giveaway).");
}
