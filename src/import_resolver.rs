/// Import Table Parser and API Resolver
///
/// This module parses the PE import table to find kernel32.dll and resolve
/// the address of VirtualProtect function for runtime memory protection changes.

use anyhow::{Result, Context};

#[derive(Debug, Clone)]
pub struct ImportedFunction {
    pub dll_name: String,
    pub function_name: String,
    pub iat_rva: u32,  // Import Address Table RVA
    pub hint: u16,
}

#[derive(Debug, Clone)]
pub struct ImportDirectory {
    pub dll_name: String,
    pub functions: Vec<ImportedFunction>,
    pub iat_rva: u32,
}

pub struct ImportResolver {
    pe_data: Vec<u8>,
    pe_offset: usize,
    image_base: u64,
}

impl ImportResolver {
    pub fn new(pe_data: Vec<u8>) -> Result<Self> {
        // Find PE header
        if pe_data.len() < 64 {
            anyhow::bail!("File too small to be a valid PE");
        }

        let pe_offset = u32::from_le_bytes([
            pe_data[0x3C],
            pe_data[0x3D],
            pe_data[0x3E],
            pe_data[0x3F],
        ]) as usize;

        if pe_offset + 4 > pe_data.len() {
            anyhow::bail!("Invalid PE offset");
        }

        // Verify PE signature
        if &pe_data[pe_offset..pe_offset + 4] != b"PE\0\0" {
            anyhow::bail!("Invalid PE signature");
        }

        // Get image base
        let optional_header_offset = pe_offset + 4 + 20;
        let magic = u16::from_le_bytes([
            pe_data[optional_header_offset],
            pe_data[optional_header_offset + 1],
        ]);

        let image_base = if magic == 0x20B {
            // PE32+ (64-bit)
            let base_offset = optional_header_offset + 24;
            u64::from_le_bytes([
                pe_data[base_offset],
                pe_data[base_offset + 1],
                pe_data[base_offset + 2],
                pe_data[base_offset + 3],
                pe_data[base_offset + 4],
                pe_data[base_offset + 5],
                pe_data[base_offset + 6],
                pe_data[base_offset + 7],
            ])
        } else {
            // PE32 (32-bit)
            let base_offset = optional_header_offset + 28;
            u32::from_le_bytes([
                pe_data[base_offset],
                pe_data[base_offset + 1],
                pe_data[base_offset + 2],
                pe_data[base_offset + 3],
            ]) as u64
        };

        Ok(Self {
            pe_data,
            pe_offset,
            image_base,
        })
    }

    /// Get the import table RVA from data directory
    pub fn get_import_table_rva(&self) -> Result<u32> {
        let optional_header_offset = self.pe_offset + 4 + 20;
        let magic = u16::from_le_bytes([
            self.pe_data[optional_header_offset],
            self.pe_data[optional_header_offset + 1],
        ]);

        // Data directories start at different offsets for PE32 vs PE32+
        let data_dir_offset = if magic == 0x20B {
            optional_header_offset + 112  // PE32+ (64-bit)
        } else {
            optional_header_offset + 96   // PE32 (32-bit)
        };

        // Import table is data directory entry 1 (offset 8 from start of data directories)
        let import_dir_entry = data_dir_offset + 8;

        if import_dir_entry + 8 > self.pe_data.len() {
            anyhow::bail!("Import directory entry out of bounds");
        }

        let import_rva = u32::from_le_bytes([
            self.pe_data[import_dir_entry],
            self.pe_data[import_dir_entry + 1],
            self.pe_data[import_dir_entry + 2],
            self.pe_data[import_dir_entry + 3],
        ]);

        if import_rva == 0 {
            anyhow::bail!("No import table found");
        }

        Ok(import_rva)
    }

    /// Convert RVA to file offset
    pub fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        // Get number of sections
        let coff_offset = self.pe_offset + 4;
        let num_sections = u16::from_le_bytes([
            self.pe_data[coff_offset + 2],
            self.pe_data[coff_offset + 3],
        ]);

        let size_of_optional_header = u16::from_le_bytes([
            self.pe_data[coff_offset + 16],
            self.pe_data[coff_offset + 17],
        ]);

        let section_table_offset = coff_offset + 20 + size_of_optional_header as usize;

        // Find which section contains this RVA
        for i in 0..num_sections {
            let section_offset = section_table_offset + (i as usize * 40);

            if section_offset + 40 > self.pe_data.len() {
                break;
            }

            let virtual_address = u32::from_le_bytes([
                self.pe_data[section_offset + 12],
                self.pe_data[section_offset + 13],
                self.pe_data[section_offset + 14],
                self.pe_data[section_offset + 15],
            ]);

            let virtual_size = u32::from_le_bytes([
                self.pe_data[section_offset + 8],
                self.pe_data[section_offset + 9],
                self.pe_data[section_offset + 10],
                self.pe_data[section_offset + 11],
            ]);

            let pointer_to_raw_data = u32::from_le_bytes([
                self.pe_data[section_offset + 20],
                self.pe_data[section_offset + 21],
                self.pe_data[section_offset + 22],
                self.pe_data[section_offset + 23],
            ]);

            if rva >= virtual_address && rva < virtual_address + virtual_size {
                let offset_in_section = rva - virtual_address;
                return Ok((pointer_to_raw_data + offset_in_section) as usize);
            }
        }

        anyhow::bail!("RVA 0x{:08X} not found in any section", rva)
    }

    /// Read null-terminated string from PE data
    fn read_string(&self, offset: usize) -> Result<String> {
        let mut end = offset;
        while end < self.pe_data.len() && self.pe_data[end] != 0 {
            end += 1;
        }

        if end >= self.pe_data.len() {
            anyhow::bail!("String not null-terminated");
        }

        String::from_utf8(self.pe_data[offset..end].to_vec())
            .context("Invalid UTF-8 in string")
    }

    /// Parse all import directories
    pub fn parse_imports(&self) -> Result<Vec<ImportDirectory>> {
        let import_rva = self.get_import_table_rva()?;
        let mut import_offset = self.rva_to_offset(import_rva)?;

        let mut imports = Vec::new();

        // Each import directory descriptor is 20 bytes
        loop {
            if import_offset + 20 > self.pe_data.len() {
                break;
            }

            // Read import directory descriptor
            let original_first_thunk = u32::from_le_bytes([
                self.pe_data[import_offset],
                self.pe_data[import_offset + 1],
                self.pe_data[import_offset + 2],
                self.pe_data[import_offset + 3],
            ]);

            let name_rva = u32::from_le_bytes([
                self.pe_data[import_offset + 12],
                self.pe_data[import_offset + 13],
                self.pe_data[import_offset + 14],
                self.pe_data[import_offset + 15],
            ]);

            let first_thunk_rva = u32::from_le_bytes([
                self.pe_data[import_offset + 16],
                self.pe_data[import_offset + 17],
                self.pe_data[import_offset + 18],
                self.pe_data[import_offset + 19],
            ]);

            // NULL entry marks end of import table
            if name_rva == 0 {
                break;
            }

            // Read DLL name
            let name_offset = self.rva_to_offset(name_rva)?;
            let dll_name = self.read_string(name_offset)?;

            // Parse imported functions
            let mut functions = Vec::new();
            let thunk_to_use = if original_first_thunk != 0 {
                original_first_thunk
            } else {
                first_thunk_rva
            };

            let mut thunk_offset = self.rva_to_offset(thunk_to_use)?;
            let mut iat_rva = first_thunk_rva;

            // Determine if 64-bit or 32-bit
            let optional_header_offset = self.pe_offset + 4 + 20;
            let magic = u16::from_le_bytes([
                self.pe_data[optional_header_offset],
                self.pe_data[optional_header_offset + 1],
            ]);
            let is_64bit = magic == 0x20B;
            let thunk_size = if is_64bit { 8 } else { 4 };

            loop {
                if thunk_offset + thunk_size > self.pe_data.len() {
                    break;
                }

                let thunk_value = if is_64bit {
                    u64::from_le_bytes([
                        self.pe_data[thunk_offset],
                        self.pe_data[thunk_offset + 1],
                        self.pe_data[thunk_offset + 2],
                        self.pe_data[thunk_offset + 3],
                        self.pe_data[thunk_offset + 4],
                        self.pe_data[thunk_offset + 5],
                        self.pe_data[thunk_offset + 6],
                        self.pe_data[thunk_offset + 7],
                    ])
                } else {
                    u32::from_le_bytes([
                        self.pe_data[thunk_offset],
                        self.pe_data[thunk_offset + 1],
                        self.pe_data[thunk_offset + 2],
                        self.pe_data[thunk_offset + 3],
                    ]) as u64
                };

                // NULL thunk marks end
                if thunk_value == 0 {
                    break;
                }

                // Check if import by ordinal (high bit set)
                let ordinal_flag = if is_64bit { 0x8000000000000000 } else { 0x80000000 };

                if thunk_value & ordinal_flag == 0 {
                    // Import by name
                    let hint_rva = (thunk_value & 0x7FFFFFFF) as u32;
                    let hint_offset = self.rva_to_offset(hint_rva)?;

                    let hint = u16::from_le_bytes([
                        self.pe_data[hint_offset],
                        self.pe_data[hint_offset + 1],
                    ]);

                    let function_name = self.read_string(hint_offset + 2)?;

                    functions.push(ImportedFunction {
                        dll_name: dll_name.clone(),
                        function_name,
                        iat_rva,
                        hint,
                    });
                } else {
                    // Import by ordinal (skip for now)
                }

                thunk_offset += thunk_size;
                iat_rva += thunk_size as u32;
            }

            imports.push(ImportDirectory {
                dll_name,
                functions,
                iat_rva: first_thunk_rva,
            });

            import_offset += 20;
        }

        Ok(imports)
    }

    /// Find VirtualProtect in kernel32.dll imports
    pub fn find_virtualprotect(&self) -> Result<u32> {
        let imports = self.parse_imports()?;

        for import_dir in &imports {
            // Check for kernel32.dll (case-insensitive)
            let dll_lower = import_dir.dll_name.to_lowercase();
            if dll_lower == "kernel32.dll" || dll_lower == "kernel32" {
                // Look for VirtualProtect
                for func in &import_dir.functions {
                    if func.function_name == "VirtualProtect" {
                        println!("  [✓] Found VirtualProtect in kernel32.dll");
                        println!("      IAT RVA: 0x{:08X}", func.iat_rva);
                        println!("      IAT VA: 0x{:016X}", self.image_base + func.iat_rva as u64);
                        return Ok(func.iat_rva);
                    }
                }
            }
        }

        anyhow::bail!("VirtualProtect not found in imports")
    }

    /// Find a specific function in a specific DLL's imports
    /// Returns the IAT RVA for the function
    pub fn find_function(&self, dll_name: &str, function_name: &str) -> Result<u32> {
        let imports = self.parse_imports()?;
        let dll_lower = dll_name.to_lowercase();

        for import_dir in &imports {
            let import_dll_lower = import_dir.dll_name.to_lowercase();
            // Match dll name with or without .dll extension
            if import_dll_lower == dll_lower ||
               import_dll_lower == format!("{}.dll", dll_lower.trim_end_matches(".dll")) {
                for func in &import_dir.functions {
                    if func.function_name == function_name {
                        return Ok(func.iat_rva);
                    }
                }
            }
        }

        anyhow::bail!("{} not found in {} imports", function_name, dll_name)
    }

    /// Get all kernel32.dll functions for debugging
    pub fn list_kernel32_imports(&self) -> Result<Vec<String>> {
        let imports = self.parse_imports()?;
        let mut functions = Vec::new();

        for import_dir in &imports {
            let dll_lower = import_dir.dll_name.to_lowercase();
            if dll_lower == "kernel32.dll" || dll_lower == "kernel32" {
                for func in &import_dir.functions {
                    functions.push(func.function_name.clone());
                }
            }
        }

        Ok(functions)
    }

    pub fn get_image_base(&self) -> u64 {
        self.image_base
    }

    /// Convert file offset to RVA (inverse of rva_to_offset)
    pub fn offset_to_rva(&self, offset: usize) -> Result<u32> {
        // Get number of sections
        let coff_offset = self.pe_offset + 4;
        let num_sections = u16::from_le_bytes([
            self.pe_data[coff_offset + 2],
            self.pe_data[coff_offset + 3],
        ]);

        let size_of_optional_header = u16::from_le_bytes([
            self.pe_data[coff_offset + 16],
            self.pe_data[coff_offset + 17],
        ]);

        let section_table_offset = coff_offset + 20 + size_of_optional_header as usize;

        // Find which section contains this offset
        for i in 0..num_sections {
            let section_offset = section_table_offset + (i as usize * 40);

            if section_offset + 40 > self.pe_data.len() {
                break;
            }

            let virtual_address = u32::from_le_bytes([
                self.pe_data[section_offset + 12],
                self.pe_data[section_offset + 13],
                self.pe_data[section_offset + 14],
                self.pe_data[section_offset + 15],
            ]);

            let size_of_raw_data = u32::from_le_bytes([
                self.pe_data[section_offset + 16],
                self.pe_data[section_offset + 17],
                self.pe_data[section_offset + 18],
                self.pe_data[section_offset + 19],
            ]);

            let pointer_to_raw_data = u32::from_le_bytes([
                self.pe_data[section_offset + 20],
                self.pe_data[section_offset + 21],
                self.pe_data[section_offset + 22],
                self.pe_data[section_offset + 23],
            ]);

            if offset >= pointer_to_raw_data as usize
                && offset < (pointer_to_raw_data + size_of_raw_data) as usize {
                let offset_in_section = offset - pointer_to_raw_data as usize;
                return Ok(virtual_address + offset_in_section as u32);
            }
        }

        anyhow::bail!("Offset 0x{:08X} not found in any section", offset)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_import_parsing() {
        // This test requires a real PE file
        // In production, test with actual pdfmaker_exec.exe
    }
}
