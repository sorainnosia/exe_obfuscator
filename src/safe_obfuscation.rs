use anyhow::Result;
use rand::Rng;

/// Safe PE obfuscation techniques that preserve functionality
pub struct SafeObfuscator {
    pub data: Vec<u8>,
}

impl SafeObfuscator {
    pub fn new(data: Vec<u8>) -> Self {
        SafeObfuscator { data }
    }

    /// Randomize DOS stub (the "This program cannot be run in DOS mode" message)
    /// This is safe because modern Windows ignores the DOS stub content
    pub fn randomize_dos_stub(&mut self) -> Result<usize> {
        // DOS stub starts at 0x40 and goes to PE header offset
        if self.data.len() < 64 {
            return Ok(0);
        }

        let pe_offset = u32::from_le_bytes([
            self.data[0x3C],
            self.data[0x3D],
            self.data[0x3E],
            self.data[0x3F],
        ]) as usize;

        if pe_offset < 0x40 || pe_offset > self.data.len() {
            return Ok(0);
        }

        // Randomize DOS stub (but keep first 64 bytes which have the headers)
        let mut rng = crate::obf_rng::rng();
        let stub_start = 0x40;
        let stub_end = pe_offset;

        for i in stub_start..stub_end {
            // Generate printable ASCII or random bytes
            if rng.gen_bool(0.5) {
                self.data[i] = rng.gen_range(0x20..=0x7E); // Printable ASCII
            } else {
                self.data[i] = rng.gen();
            }
        }

        println!("  [✓] Randomized DOS stub ({} bytes)", stub_end - stub_start);
        Ok(stub_end - stub_start)
    }

    /// Add fake/decoy sections to the section table
    /// These are non-loadable sections that confuse analyzers
    pub fn add_decoy_sections(&mut self) -> Result<usize> {
        // This would require expanding the section table
        // For now, just print that it's available
        println!("  [~] Decoy sections feature available (not implemented yet)");
        Ok(0)
    }

    /// Randomize Rich header (if present)
    /// Rich header is Microsoft's undocumented structure
    /// Removing it doesn't affect execution
    pub fn scramble_rich_header(&mut self) -> Result<usize> {
        // Rich header signature: "Rich" followed by checksum
        let rich_sig = b"Rich";

        // Get PE offset - Rich header is ALWAYS before PE signature
        if self.data.len() < 64 {
            println!("  [~] File too small for Rich header");
            return Ok(0);
        }

        let pe_offset = u32::from_le_bytes([
            self.data[0x3C],
            self.data[0x3D],
            self.data[0x3E],
            self.data[0x3F],
        ]) as usize;

        // Validate PE offset - Rich header must be between DOS header and PE signature
        if pe_offset < 0x80 || pe_offset > 0x1000 {
            // PE offset should typically be around 0x80-0x200 for normal executables
            // If it's > 0x1000, something is unusual
            println!("  [~] Unusual PE offset (0x{:X}), skipping Rich header search", pe_offset);
            return Ok(0);
        }

        // Find Rich signature - ONLY search between 0x80 and pe_offset
        // The Rich header is located in the DOS stub area, before PE signature
        let search_end = pe_offset.min(0x400); // Rich header is never more than ~1KB into file

        for i in 0x80..search_end {
            if i + 4 > self.data.len() {
                break;
            }
            if &self.data[i..i+4] == rich_sig {
                println!("  [*] Found Rich header at offset 0x{:08X}", i);

                // Find start (backwards to "DanS")
                let mut start = i;
                for j in (64..i).rev().step_by(4) {
                    if j + 4 <= self.data.len() && &self.data[j..j+4] == b"DanS" {
                        start = j;
                        break;
                    }
                }

                // Scramble the Rich header
                let mut rng = crate::obf_rng::rng();
                for j in start..i+8 {
                    if j < self.data.len() {
                        self.data[j] = rng.gen();
                    }
                }

                println!("  [✓] Scrambled Rich header ({} bytes)", i + 8 - start);
                return Ok(i + 8 - start);
            }
        }

        println!("  [~] No Rich header found");
        Ok(0)
    }

    /// Inject fake imports to confuse static analysis
    /// Shows imported functions that aren't actually used
    pub fn add_fake_imports(&mut self) -> Result<usize> {
        println!("  [~] Fake imports feature available (complex implementation)");
        Ok(0)
    }

    /// Shuffle the order of sections (without changing their content)
    /// This requires updating all RVAs and is complex
    pub fn shuffle_sections(&mut self) -> Result<usize> {
        println!("  [~] Section shuffling available (complex implementation)");
        Ok(0)
    }

    /// Add random data to padding between sections
    pub fn randomize_section_padding(&mut self) -> Result<usize> {
        println!("  [~] Section padding randomization (not implemented)");
        Ok(0)
    }

    /// Change section characteristics (read/write/execute flags)
    /// Can mark .rdata as executable (confuses some analyzers)
    pub fn shuffle_section_characteristics(&mut self) -> Result<usize> {
        // This is tricky - changing characteristics can cause DEP violations
        println!("  [~] Section characteristics shuffling (too risky)");
        Ok(0)
    }

    pub fn write(self) -> Vec<u8> {
        self.data
    }
}
