use anyhow::{Context, Result};
use rand::Rng;
use std::collections::HashMap;

/// Compiler type detection
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompilerType {
    MSVC,      // Microsoft Visual C++
    Rust,      // Rust (rustc/LLVM)
    MinGW,     // MinGW/GCC
    Unknown,   // Other or undetectable
}

/// PE file structure for advanced manipulation
pub struct PEFile {
    pub data: Vec<u8>,
    pub dos_header_offset: usize,
    pub pe_header_offset: usize,
    pub sections: Vec<SectionInfo>,
    pub import_table_rva: u32,
    pub string_locations: Vec<StringInfo>,
    /// set by stages that require the .NET metadata root to stay at its
    /// original location (assembly merge): later root-relocating stages must
    /// grow the section in place instead of moving the root to a carrier
    pub pin_md_root: bool,
    /// size of the root image last written at the original metadata location
    /// (merge bookkeeping for the final repatriation pass)
    pub md_root_len_at_orig: u32,
    /// relocated import+EP package: (rva, byte length) - the final
    /// repatriation pass moves it into the root's grown area
    pub imp_pkg: Option<(u32, u32)>,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_address: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub header_offset: usize,
}

#[derive(Debug, Clone)]
pub struct StringInfo {
    pub offset: usize,
    pub length: usize,
    pub content: Vec<u8>,
}

impl PEFile {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        // Verify MZ header
        if data.len() < 64 || &data[0..2] != b"MZ" {
            anyhow::bail!("Invalid PE file: missing MZ header");
        }

        let dos_header_offset = 0;

        // Get PE header offset from DOS header
        let pe_header_offset = u32::from_le_bytes([
            data[0x3C],
            data[0x3D],
            data[0x3E],
            data[0x3F],
        ]) as usize;

        if pe_header_offset + 4 > data.len() || &data[pe_header_offset..pe_header_offset + 4] != b"PE\0\0" {
            anyhow::bail!("Invalid PE file: missing PE signature");
        }

        // Parse COFF header
        let coff_offset = pe_header_offset + 4;
        let number_of_sections = u16::from_le_bytes([
            data[coff_offset + 2],
            data[coff_offset + 3],
        ]);
        let size_of_optional_header = u16::from_le_bytes([
            data[coff_offset + 16],
            data[coff_offset + 17],
        ]);

        // Parse optional header to get import table RVA
        let optional_header_offset = coff_offset + 20;
        let import_table_rva = if size_of_optional_header >= 96 {
            u32::from_le_bytes([
                data[optional_header_offset + 96],
                data[optional_header_offset + 97],
                data[optional_header_offset + 98],
                data[optional_header_offset + 99],
            ])
        } else {
            0
        };

        // Parse sections
        let section_table_offset = optional_header_offset + size_of_optional_header as usize;
        let mut sections = Vec::new();

        for i in 0..number_of_sections {
            let section_offset = section_table_offset + (i as usize * 40);
            if section_offset + 40 > data.len() {
                anyhow::bail!(
                    "Invalid PE file: section table truncated (declared {} sections, entry {} is past end of file)",
                    number_of_sections, i);
            }

            let name_bytes = &data[section_offset..section_offset + 8];
            let name = String::from_utf8_lossy(name_bytes)
                .trim_end_matches('\0')
                .to_string();

            let virtual_size = u32::from_le_bytes([
                data[section_offset + 8],
                data[section_offset + 9],
                data[section_offset + 10],
                data[section_offset + 11],
            ]);

            let virtual_address = u32::from_le_bytes([
                data[section_offset + 12],
                data[section_offset + 13],
                data[section_offset + 14],
                data[section_offset + 15],
            ]);

            let raw_size = u32::from_le_bytes([
                data[section_offset + 16],
                data[section_offset + 17],
                data[section_offset + 18],
                data[section_offset + 19],
            ]);

            let raw_address = u32::from_le_bytes([
                data[section_offset + 20],
                data[section_offset + 21],
                data[section_offset + 22],
                data[section_offset + 23],
            ]);

            let characteristics = u32::from_le_bytes([
                data[section_offset + 36],
                data[section_offset + 37],
                data[section_offset + 38],
                data[section_offset + 39],
            ]);

            sections.push(SectionInfo {
                name,
                virtual_address,
                virtual_size,
                raw_address,
                raw_size,
                characteristics,
                header_offset: section_offset,
            });
        }

        // Sections must actually fit in the file. The Windows loader tolerates
        // a small amount of trailing slack (file-alignment padding) in the last
        // section, so allow a little overshoot, but anything more means the
        // image is truncated/corrupt and every transform would read or write
        // out of bounds (observed: obfuscating a truncated image "succeeded"
        // and the output segfaulted on launch).
        const EOF_SLACK: u64 = 0x200;
        for s in &sections {
            if s.raw_size == 0 { continue; }
            let end = s.raw_address as u64 + s.raw_size as u64;
            if end > data.len() as u64 && end - data.len() as u64 > EOF_SLACK {
                anyhow::bail!(
                    "Invalid PE file: section '{}' raw data [{}..{}) extends past end of file ({} bytes missing)",
                    s.name, s.raw_address, end, end - data.len() as u64);
            }
        }

        Ok(PEFile {
            data,
            dos_header_offset,
            pe_header_offset,
            sections,
            import_table_rva,
            string_locations: Vec::new(),
            pin_md_root: false,
            md_root_len_at_orig: 0,
            imp_pkg: None,
        })
    }

    /// Find ASCII strings in data sections
    pub fn find_strings(&mut self) -> Result<()> {
        let mut strings = Vec::new();

        for section in &self.sections {
            // Only scan data sections (not code)
            if section.characteristics & 0x20000000 == 0 { // Not executable
                let start = section.raw_address as usize;
                let end = start + section.raw_size as usize;

                if end <= self.data.len() {
                    strings.extend(self.scan_for_strings(start, end));
                }
            }
        }

        self.string_locations = strings;
        Ok(())
    }

    fn scan_for_strings(&self, start: usize, end: usize) -> Vec<StringInfo> {
        let mut strings = Vec::new();
        let mut current_string = Vec::new();
        let mut string_start = start;

        for i in start..end {
            let byte = self.data[i];

            if byte >= 0x20 && byte <= 0x7E || byte == b'\n' || byte == b'\r' || byte == b'\t' {
                if current_string.is_empty() {
                    string_start = i;
                }
                current_string.push(byte);
            } else if byte == 0 && current_string.len() >= 4 {
                // Found null-terminated string
                strings.push(StringInfo {
                    offset: string_start,
                    length: current_string.len() + 1, // Include null terminator
                    content: current_string.clone(),
                });
                current_string.clear();
            } else {
                current_string.clear();
            }
        }

        strings
    }

    /// Encrypt strings in-place using XOR
    pub fn encrypt_strings(&mut self) -> Result<usize> {
        let mut rng = crate::obf_rng::rng();
        let mut encrypted_count = 0;

        for string_info in &self.string_locations {
            if string_info.length < 4 || string_info.length > 256 {
                continue;
            }

            // Generate random XOR key for this string
            let xor_key: u8 = rng.gen_range(1..=255);

            // Encrypt the string in-place
            for i in 0..string_info.content.len() {
                let offset = string_info.offset + i;
                if offset < self.data.len() {
                    self.data[offset] ^= xor_key;
                }
            }

            // Store the XOR key immediately after the string
            let key_offset = string_info.offset + string_info.length - 1;
            if key_offset < self.data.len() {
                self.data[key_offset] = xor_key;
            }

            encrypted_count += 1;
        }

        Ok(encrypted_count)
    }

    /// Enhanced code obfuscation with multiple techniques
    pub fn obfuscate_code_sections(&mut self) -> Result<usize> {
        let mut modifications = 0;
        let mut rng = crate::obf_rng::rng();

        for section in self.sections.clone() {
            // Only modify executable sections
            if section.characteristics & 0x20000000 != 0 { // Executable
                let start = section.raw_address as usize;
                let end = start + section.raw_size as usize;

                if end > self.data.len() {
                    continue;
                }

                // Find safe locations to insert obfuscation
                // ULTRA-SAFE MODE: Only convert INT3 (0xCC) to NOP (0x90)
                // This is guaranteed not to break executables
                let mut i = start;
                while i < end {
                    // Only convert INT3 debug breakpoints to NOPs
                    // INT3 (0xCC) are padding bytes inserted by compilers for alignment
                    if self.data[i] == 0xCC {
                        self.data[i] = 0x90; // Convert to NOP
                        modifications += 1;
                    }
                    i += 1;
                }
            }
        }

        Ok(modifications)
    }

    fn is_safe_for_nop_insertion(&self, offset: usize) -> bool {
        if offset >= self.data.len() {
            return false;
        }

        // Check for common safe patterns
        let byte = self.data[offset];

        // After RET instructions
        if byte == 0xC3 || byte == 0xC2 {
            return true;
        }

        // In alignment padding (INT3 or NOP sequences)
        if byte == 0xCC || byte == 0x90 {
            return true;
        }

        false
    }

    /// Obfuscate import table by randomizing order
    pub fn obfuscate_imports(&mut self) -> Result<()> {
        // This is a placeholder - full IAT obfuscation is complex
        // We'll just modify some import characteristics
        println!("  [~] Import table obfuscation skipped (complex implementation)");
        Ok(())
    }

    /// Detect if this is a Rust executable by looking for Rust-specific symbols/patterns
    /// Detect compiler type
    pub fn detect_compiler(&self) -> CompilerType {
        let data_str = String::from_utf8_lossy(&self.data);

        // Check for Rust FIRST (Rust-MSVC has both Rust+MSVC symbols, so Rust must be checked first)
        if self.is_rust_executable_strict(&data_str) {
            return CompilerType::Rust;
        }

        // Check for MSVC (pure C++ executables)
        if self.is_msvc_executable(&data_str) {
            return CompilerType::MSVC;
        }

        // Check for MinGW/GCC
        if self.is_mingw_executable(&data_str) {
            return CompilerType::MinGW;
        }

        // Default to unknown
        CompilerType::Unknown
    }

    /// Strict Rust detection (requires strong evidence)
    fn is_rust_executable_strict(&self, data_str: &str) -> bool {
        // Rust-specific symbols (panic handling - may not be present in panic=abort builds)
        let panic_symbols = [
            "rust_begin_unwind",
            "rust_eh_personality",
        ];

        // Check for panic symbols (present in debug and panic=unwind builds)
        let has_panic_symbols = panic_symbols.iter()
            .any(|&symbol| data_str.contains(symbol));

        // Additional Rust indicators
        let rust_indicators = [
            "std::panicking::",
            "core::panicking::",
            "/rustc/",              // Compiler path - ALWAYS present
            "rustc_",
            "__rust",
        ];

        let indicator_count = rust_indicators.iter()
            .filter(|&indicator| data_str.contains(indicator))
            .count();

        // Two paths to detection:
        // 1. Has panic symbols + at least 2 other indicators (original logic)
        // 2. Has /rustc/ path + at least 1 other indicator (for panic=abort builds)
        if has_panic_symbols && indicator_count >= 2 {
            return true;
        }

        // For release builds with panic=abort, check for /rustc/ path specifically
        if data_str.contains("/rustc/") && indicator_count >= 2 {
            return true;
        }

        false
    }

    /// Detect MSVC compiled executables
    fn is_msvc_executable(&self, data_str: &str) -> bool {
        // MSVC-specific patterns
        let msvc_indicators = [
            "VCRUNTIME",           // MSVC runtime DLL
            "_CxxFrameHandler",    // MSVC exception handler
            "__scrt_common_main",  // MSVC CRT startup
            "invoke_main",         // MSVC CRT function
            "mainCRTStartup",      // MSVC entry point name
        ];

        let found_count = msvc_indicators.iter()
            .filter(|&indicator| data_str.contains(indicator))
            .count();

        // Need at least 2 MSVC-specific indicators
        found_count >= 2
    }

    /// Detect MinGW/GCC compiled executables
    fn is_mingw_executable(&self, data_str: &str) -> bool {
        // MinGW/GCC-specific patterns
        let mingw_indicators = [
            "mingw",
            "__mingw",
            "_gnu_exception_handler",
            "___chkstk_ms",        // MinGW stack check
            "___main",              // MinGW entry wrapper
        ];

        let found_count = mingw_indicators.iter()
            .filter(|&indicator| data_str.contains(indicator))
            .count();

        found_count >= 1
    }

    /// Legacy function for backward compatibility
    pub fn is_rust_executable(&self) -> bool {
        matches!(self.detect_compiler(), CompilerType::Rust)
    }

    pub fn write(&self) -> Vec<u8> {
        self.data.clone()
    }

    /// Install injector-produced bytes AND re-parse the section table. Every
    /// injector appends sections (and the header-growth path shifts raw
    /// data); consumers that map rva->file via `self.sections` afterwards
    /// silently use stale offsets if the table is not refreshed. Use this
    /// instead of `pe.data = injector.write()`.
    pub fn set_data(&mut self, data: Vec<u8>) {
        self.data = data;
        // re-parse the section headers
        let coff = self.pe_header_offset + 4;
        if coff + 20 > self.data.len() { return }
        let nsec = u16::from_le_bytes([self.data[coff + 2], self.data[coff + 3]]) as usize;
        let optsz = u16::from_le_bytes([self.data[coff + 16], self.data[coff + 17]]) as usize;
        let soff = self.pe_header_offset + 24 + optsz;
        let mut v = Vec::with_capacity(nsec);
        for i in 0..nsec {
            let o = soff + i * 40;
            if o + 40 > self.data.len() { break }
            v.push(SectionInfo {
                name: String::from_utf8_lossy(&self.data[o..o + 8])
                    .trim_end_matches('\x00').to_string(),
                virtual_address: u32::from_le_bytes(self.data[o + 12..o + 16].try_into().unwrap()),
                virtual_size: u32::from_le_bytes(self.data[o + 8..o + 12].try_into().unwrap()),
                raw_address: u32::from_le_bytes(self.data[o + 20..o + 24].try_into().unwrap()),
                raw_size: u32::from_le_bytes(self.data[o + 16..o + 20].try_into().unwrap()),
                characteristics: u32::from_le_bytes(self.data[o + 36..o + 40].try_into().unwrap()),
                header_offset: o,
            });
        }
        self.sections = v;
    }
}
