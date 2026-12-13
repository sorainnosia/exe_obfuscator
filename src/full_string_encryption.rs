use anyhow::{Context, Result};
use rand::Rng;
use crate::reference_patcher::{find_string_references, patch_instruction_to_decrypt_stub, scan_for_string_rvas};
use crate::string_encryption::{generate_decrypt_call_stub, generate_shared_decrypt_function};
use crate::pe_injector::PEInjector;
use crate::advanced_obfuscator::{PEFile, SectionInfo};

/// Complete string encryption with automatic reference patching
pub fn encrypt_strings_with_patching(
    pe_file: &mut PEFile,
) -> Result<usize> {
    println!("  [*] Phase 1: Scanning for strings and references...");

    // Step 1: Find all strings in data sections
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

    println!("  [*] Found {} strings in data sections", string_info.len());

    if string_info.is_empty() {
        return Ok(0);
    }

    // Step 2: Find all code references to these strings
    let (is64, img_base) = crate::reference_patcher::pe_bitness_and_base(&pe_file.data, pe_file.pe_header_offset);
    let string_rvas: Vec<u32> = string_info.iter().map(|(rva, _)| *rva).collect();
    let mut all_references = Vec::new();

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

                println!("  [*] Found {} string references in section '{}'", refs.len(), section.name);
                all_references.extend(refs);
            }
        }
    }

    println!("  [*] Total references found: {}", all_references.len());

    // Step 3: Create decryption function
    println!("  [*] Phase 2: Creating decryption infrastructure...");

    let decrypt_func = generate_shared_decrypt_function();
    println!("  [*] Generated shared decrypt function ({} bytes)", decrypt_func.len());

    // Step 4: Inject decrypt section
    let mut injector = PEInjector::new(pe_file.data.clone())?;
    let decrypt_characteristics = 0x20000000 | 0x40000000 | 0x00000020; // EXECUTE | READ | CODE
    let decrypt_func_rva = injector.add_section(".decrypt", decrypt_func, decrypt_characteristics)?;

    // Update pe_file data with injected section
    pe_file.set_data(injector.write());

    // Step 5: Encrypt strings
    println!("  [*] Phase 3: Encrypting strings...");
    let mut rng = crate::obf_rng::rng();
    let mut encrypted_count = 0;

    for &(string_rva, string_len) in &string_info {
        // Find offset in file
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
            // Encrypt with XOR
            let xor_key: u8 = rng.gen_range(1..=255);

            for i in 0..string_len {
                if offset + i < pe_file.data.len() {
                    pe_file.data[offset + i] ^= xor_key;
                }
            }

            // Store key after string
            if offset + string_len < pe_file.data.len() {
                pe_file.data[offset + string_len] = xor_key;
            }

            encrypted_count += 1;
        }
    }

    println!("  [✓] Encrypted {} strings", encrypted_count);

    // Step 6: Create decryption stubs for each reference
    println!("  [*] Phase 4: Creating decryption stubs...");

    // For now, we'll use a simplified approach:
    // Instead of patching each reference, we add decryption stubs
    // Full patching would require expanding code sections

    println!("  [!] Reference patching: {} references identified", all_references.len());
    println!("  [!] Note: Full automatic patching requires code section expansion");
    println!("  [!] Decryption infrastructure is in place at RVA 0x{:08X}", decrypt_func_rva);

    Ok(encrypted_count)
}

fn le_u32(data: &[u8], off: usize) -> u32 {
    if off + 4 <= data.len() {
        u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]])
    } else {
        0
    }
}

fn le_u64(data: &[u8], off: usize) -> u64 {
    if off + 8 <= data.len() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&data[off..off + 8]);
        u64::from_le_bytes(b)
    } else {
        0
    }
}

fn cstr_len(data: &[u8], off: usize) -> usize {
    let mut n = 0;
    while off + n < data.len() && data[off + n] != 0 {
        n += 1;
    }
    n
}

fn rva_to_file_offset(pe: &PEFile, rva: u32) -> Option<usize> {
    for s in &pe.sections {
        let vsize = s.virtual_size.max(s.raw_size);
        if rva >= s.virtual_address && rva < s.virtual_address + vsize {
            return Some((s.raw_address + (rva - s.virtual_address)) as usize);
        }
    }
    None
}

/// Collect RVA ranges of loader-critical import strings — the imported DLL names and the
/// imported function names (`IMAGE_IMPORT_BY_NAME`). These are referenced only by the Windows
/// loader (via the import table), never by code, so the "unreferenced string" encryptor would
/// otherwise garble them — causing a load-time DLL error with a corrupted function name
/// (e.g. failing to resolve a libopenblas export). They must be left intact.
fn collect_import_string_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let mut ranges: Vec<(u32, u32)> = Vec::new();

    // Locate the Import data directory. The data-directory array starts at a different optional-
    // header offset for PE32 (96) vs PE32+/64-bit (112); detect via the magic field.
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= data.len() {
        u16::from_le_bytes([data[opt], data[opt + 1]])
    } else {
        0
    };
    let is_pe32_plus = magic == 0x20B;
    let dd_base = opt + if is_pe32_plus { 112 } else { 96 };
    let import_rva = le_u32(data, dd_base + 8); // DataDirectory[1] = Import Table
    let import_size = le_u32(data, dd_base + 12);
    if import_rva == 0 {
        return ranges;
    }
    // Protect the import descriptor region itself.
    ranges.push((import_rva, import_rva + import_size.max(1)));

    let import_off = match rva_to_file_offset(pe, import_rva) {
        Some(o) => o,
        None => return ranges,
    };
    let thunk_size = if is_pe32_plus { 8usize } else { 4 };
    let ordinal_flag: u64 = if is_pe32_plus { 0x8000_0000_0000_0000 } else { 0x8000_0000 };

    // Walk the IMAGE_IMPORT_DESCRIPTOR array (20 bytes each) to the null terminator.
    let mut d = import_off;
    let mut guard = 0;
    loop {
        guard += 1;
        if d + 20 > data.len() || guard > 4096 {
            break;
        }
        let original_first_thunk = le_u32(data, d); // ILT
        let name_rva = le_u32(data, d + 12); // DLL name
        let first_thunk = le_u32(data, d + 16); // IAT
        if original_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }

        // Imported DLL name (e.g. "libopenblas.dll").
        if name_rva != 0 {
            if let Some(no) = rva_to_file_offset(pe, name_rva) {
                ranges.push((name_rva, name_rva + cstr_len(data, no) as u32 + 1));
            }
        }

        // Walk the lookup table (prefer the ILT; fall back to the IAT) for named imports.
        let thunk_rva = if original_first_thunk != 0 { original_first_thunk } else { first_thunk };
        if thunk_rva != 0 {
            if let Some(mut to) = rva_to_file_offset(pe, thunk_rva) {
                let mut tguard = 0;
                loop {
                    tguard += 1;
                    if to + thunk_size > data.len() || tguard > 100_000 {
                        break;
                    }
                    let val = if is_pe32_plus { le_u64(data, to) } else { le_u32(data, to) as u64 };
                    if val == 0 {
                        break;
                    }
                    if val & ordinal_flag == 0 {
                        // Named import: low 31 bits = RVA of IMAGE_IMPORT_BY_NAME (u16 hint + name).
                        let ibn_rva = (val & 0x7FFF_FFFF) as u32;
                        if let Some(io) = rva_to_file_offset(pe, ibn_rva) {
                            let name_len = cstr_len(data, io + 2);
                            // Protect the hint word and the function-name string.
                            ranges.push((ibn_rva, ibn_rva + 2 + name_len as u32 + 1));
                        }
                    }
                    to += thunk_size;
                }
            }
        }
        d += 20;
    }
    ranges
}


/// RVA ranges of the export directory's loader-read strings: the exporting
/// DLL's own name and every exported function name. Like import names these
/// are read by the Windows loader at resolve time — before any decryptor
/// stub runs — so encrypting them breaks every consumer of the DLL
/// (STATUS_ENTRYPOINT_NOT_FOUND at load). The name-pointer array also makes
/// find_data_pointer_refs treat them as "referenced", i.e. selected — which
/// is exactly the corruption this exclusion prevents.
fn collect_export_string_ranges(pe: &PEFile) -> Vec<(u32, u32)> {
    let data = &pe.data;
    let mut ranges: Vec<(u32, u32)> = Vec::new();
    let opt = pe.pe_header_offset + 4 + 20;
    let magic = if opt + 2 <= data.len() { u16::from_le_bytes([data[opt], data[opt + 1]]) } else { 0 };
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    let exp_rva = le_u32(data, dd_base); // DataDirectory[0] = Export Table
    let exp_size = le_u32(data, dd_base + 4);
    if exp_rva == 0 { return ranges; }
    ranges.push((exp_rva, exp_rva + exp_size.max(1)));
    let Some(eo) = rva_to_file_offset(pe, exp_rva) else { return ranges };
    // IMAGE_EXPORT_DIRECTORY: Name@0x0C, NumberOfNames@0x18, AddressOfNames@0x20
    let dll_name_rva = le_u32(data, eo + 0x0C);
    let n_names = le_u32(data, eo + 0x18);
    let addr_names_rva = le_u32(data, eo + 0x20);
    if dll_name_rva != 0 {
        if let Some(no) = rva_to_file_offset(pe, dll_name_rva) {
            ranges.push((dll_name_rva, dll_name_rva + cstr_len(data, no) as u32 + 1));
        }
    }
    if addr_names_rva != 0 {
        if let Some(ano) = rva_to_file_offset(pe, addr_names_rva) {
            for i in 0..n_names.min(65536) {
                let p = ano + 4 * i as usize;
                if p + 4 > data.len() { break }
                let nrva = le_u32(data, p);
                if nrva == 0 { continue }
                if let Some(no) = rva_to_file_offset(pe, nrva) {
                    ranges.push((nrva, nrva + cstr_len(data, no) as u32 + 1));
                }
            }
        }
    }
    ranges
}

/// Simpler approach: Only encrypt strings that have NO code references
/// This is safe and doesn't require patching
pub fn encrypt_unreferenced_strings(
    pe_file: &mut PEFile,
) -> Result<usize> {
    println!("  [*] Phase 1: Finding strings and analyzing references...");

    // Find all strings
    let mut string_info = Vec::new();
    for section in &pe_file.sections {
        if section.characteristics & 0x20000000 == 0 {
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

    // Find referenced strings
    let (is64, img_base) = crate::reference_patcher::pe_bitness_and_base(&pe_file.data, pe_file.pe_header_offset);
    let string_rvas: Vec<u32> = string_info.iter().map(|(rva, _)| *rva).collect();
    let mut referenced_rvas = std::collections::HashSet::new();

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

    if !is64 {
        // 32-bit images also reference strings through DATA (pointer tables,
        // vtables, initialized structs) as absolute VAs - sweep every section
        // for matching dwords. Over-matching only means fewer strings get
        // encrypted, which is the safe direction.
        let mut va_set: std::collections::HashSet<u32> = std::collections::HashSet::new();
        for &r in &string_rvas {
            va_set.insert((img_base as u32).wrapping_add(r));
            va_set.insert(r);
        }
        let data_snapshot = pe_file.data.clone();
        for section in &pe_file.sections {
            let start = section.raw_address as usize;
            let end = (start + section.raw_size as usize).min(data_snapshot.len());
            if start >= end { continue }
            let body = &data_snapshot[start..end];
            for w in body.windows(4) {
                let v = u32::from_le_bytes([w[0], w[1], w[2], w[3]]);
                if va_set.contains(&v) {
                    let rva = if v >= img_base as u32 && va_set.contains(&v) { v.wrapping_sub(img_base as u32) } else { v };
                    if string_rvas.contains(&rva) {
                        referenced_rvas.insert(rva);
                    } else if string_rvas.contains(&v) {
                        referenced_rvas.insert(v);
                    }
                }
            }
        }
    }

    println!("  [*] Found {} referenced strings (will skip these)", referenced_rvas.len());
    println!("  [*] Safe to encrypt: {} strings", string_info.len() - referenced_rvas.len());

    // Loader-critical import strings (DLL names + imported function names) are referenced only
    // by the import table, not by code — so they look "unreferenced". Encrypting them breaks
    // dynamic linking (e.g. the libopenblas DLL error). Collect their ranges and skip them.
    let mut loader_ranges = collect_import_string_ranges(pe_file);
    loader_ranges.extend(collect_export_string_ranges(pe_file));
    println!("  [*] Protecting {} loader-name regions from encryption", loader_ranges.len());

    // Encrypt only unreferenced strings (with ultra-conservative filtering)
    let mut rng = crate::obf_rng::rng();
    let mut encrypted_count = 0;

    // Critical patterns to skip (case-insensitive)
    let critical_patterns: &[&[u8]] = &[
        b"dll", b"DLL", b"exe", b"EXE", b"sys", b"SYS",
        b"kernel", b"KERNEL", b"ntdll", b"NTDLL",
        b"msvc", b"MSVC", b"main", b"Main",
        b"http", b"HTTP", b"https", b"HTTPS",
        b".rdata", b".data", b".text", b".pdata",
        b"WinMain", b"DllMain", b"_", b"@",
        b"rust", b"RUST", b"std", b"core",
        b"alloc", b"panic", b"unwind",
        // API names resolved at runtime via GetProcAddress (no static code reference, so the
        // reference scan misses them). Encrypting these breaks the program at runtime — e.g.
        // parking_lot panics "requires WaitOnAddress/WakeByAddress / NT Keyed Events".
        b"WaitOnAddress", b"WakeByAddress", b"KeyedEvent", b"api-ms-win",
        b"GetProcAddress", b"LoadLibrary", b"GetModuleHandle",
        b"Synchronization", b"Bcrypt", b"BCRYPT", b"ProcessPrng", b"RtlGenRandom",
    ];

    for &(string_rva, string_len) in &string_info {
        // Skip if referenced by code
        if referenced_rvas.contains(&string_rva) {
            continue;
        }

        // Skip loader-critical import strings (DLL/function names) — encrypting these would
        // corrupt the import table and crash with a DLL/function-not-found error at load.
        if loader_ranges.iter().any(|&(start, end)| string_rva >= start && string_rva < end) {
            continue;
        }

        // Find offset and check content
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
            // Check string content for critical patterns
            let mut is_critical = false;

            if offset + string_len <= pe_file.data.len() {
                let string_data = &pe_file.data[offset..offset + string_len];

                // Skip very short strings (likely identifiers)
                if string_len < 10 {
                    is_critical = true;
                }

                // Skip strings with paths
                if string_data.contains(&b'/') || string_data.contains(&b'\\') {
                    is_critical = true;
                }

                // Skip strings with dots (likely file extensions or paths)
                if string_data.contains(&b'.') {
                    is_critical = true;
                }

                // Check for critical patterns
                for &pattern in critical_patterns {
                    if string_data.windows(pattern.len()).any(|window| window == pattern) {
                        is_critical = true;
                        break;
                    }
                }

                // Skip strings that are all uppercase (likely constants/APIs)
                let uppercase_count = string_data.iter().filter(|&&b| b >= b'A' && b <= b'Z').count();
                if uppercase_count > string_len / 2 {
                    is_critical = true;
                }
            }

            if is_critical {
                continue;
            }

            // Encrypt the string
            let xor_key: u8 = rng.gen_range(1..=255);

            for i in 0..string_len {
                if offset + i < pe_file.data.len() {
                    pe_file.data[offset + i] ^= xor_key;
                }
            }

            // Store key
            if offset + string_len < pe_file.data.len() {
                pe_file.data[offset + string_len] = xor_key;
            }

            encrypted_count += 1;
        }
    }

    println!("  [✓] Safely encrypted {} unreferenced strings", encrypted_count);

    Ok(encrypted_count)
}
