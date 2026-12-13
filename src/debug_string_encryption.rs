use anyhow::Result;
use std::fs;
use std::path::PathBuf;
use std::collections::HashSet;

#[path = "obf_rng.rs"]
mod obf_rng;
mod advanced_obfuscator;
mod reference_patcher;
use advanced_obfuscator::PEFile;
use reference_patcher::{find_string_references, scan_for_string_rvas};

fn main() -> Result<()> {
    let input = PathBuf::from("[Release]/pdfmaker_exec_enhanced.exe");
    let exe_data = fs::read(&input)?;

    let pe_file = PEFile::parse(exe_data)?;
    let (is64, img_base) = crate::reference_patcher::pe_bitness_and_base(&pe_file.data, pe_file.pe_header_offset);

    println!("Finding all strings...");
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

    println!("Total strings found: {}", string_info.len());

    // Find referenced strings
    let string_rvas: Vec<u32> = string_info.iter().map(|(rva, _)| *rva).collect();
    let mut referenced_rvas = HashSet::new();

    for section in &pe_file.sections {
        if section.characteristics & 0x20000000 != 0 {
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

    println!("Referenced strings: {}", referenced_rvas.len());
    println!("Unreferenced strings: {}", string_info.len() - referenced_rvas.len());

    // Show first 50 unreferenced strings
    println!("\nFirst 50 unreferenced strings:");
    let mut count = 0;
    for &(string_rva, string_len) in &string_info {
        if referenced_rvas.contains(&string_rva) {
            continue;
        }

        // Find and print the string
        for section in &pe_file.sections {
            if string_rva >= section.virtual_address &&
               string_rva < section.virtual_address + section.virtual_size {
                let offset_in_section = string_rva - section.virtual_address;
                let file_offset = section.raw_address as usize + offset_in_section as usize;

                if file_offset + string_len <= pe_file.data.len() {
                    let string_bytes = &pe_file.data[file_offset..file_offset + string_len];
                    if let Ok(s) = std::str::from_utf8(string_bytes) {
                        println!("  [{}] RVA 0x{:08X}: {:?}", count + 1, string_rva, s);
                        count += 1;
                        if count >= 50 {
                            return Ok(());
                        }
                    }
                }
                break;
            }
        }
    }

    Ok(())
}
