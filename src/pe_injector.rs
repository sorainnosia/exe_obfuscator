use anyhow::{Context, Result};
use std::mem;

/// PE section characteristics flags
const IMAGE_SCN_CNT_CODE: u32 = 0x00000020;
const IMAGE_SCN_MEM_EXECUTE: u32 = 0x20000000;
const IMAGE_SCN_MEM_READ: u32 = 0x40000000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x80000000;

/// Detect a PyInstaller one-file archive at the tail of the image:
/// PyInstaller 4+ CArchive cookie ("MEI\x0c\x0b\x0a\x0b\x0e") or the ZIP
/// End-Of-Central-Directory record ("PK\x05\x06") of a PyInstaller 3.x build.
pub fn has_pyinstaller_archive(data: &[u8]) -> bool {
    // XOR-encoded needles (see main.rs Dart check): stored as plain bytes they
    // would land in this binary's .rdata and make the detector match itself.
    const MEI_ENC: [u8; 8] = [0xe8, 0xe0, 0xec, 0xa9, 0xae, 0xaf, 0xae, 0xab];
    let mei_magic: Vec<u8> = MEI_ENC.iter().map(|b| b ^ 0xa5).collect();
    let tail_start = data.len().saturating_sub(65536 + 22);
    let tail = &data[tail_start..];
    if tail.windows(8).any(|w| w == mei_magic.as_slice()) {
        return true;
    }
    let mut i = 0usize;
    while let Some(pos) = tail[i..].iter().position(|&b| b == 0x50) {
        let at = i + pos;
        if at + 22 <= tail.len() && &tail[at..at + 4] == b"PK\x05\x06" {
            let clen = u16::from_le_bytes([tail[at + 20], tail[at + 21]]) as usize;
            let end = at + 22 + clen;
            if end <= tail.len() && tail.len() - end <= 4096 {
                return true;
            }
        }
        i = at + 1;
    }
    false
}

/// Detect a startpe-wrapped executable: the wrapper appends a "PE3DATA\0"
/// footer and locates it at a fixed offset from EOF (`file_size - footer_len`
/// in the wrapper stub), so any change to file size (new section or overlay)
/// makes the wrapper reject the image with "file signature is invalid".
pub fn has_startpe_footer(data: &[u8]) -> bool {
    if data.len() < 16 { return false; }
    // XOR-encoded needle (see has_pyinstaller_archive)
    const PE3_ENC: [u8; 8] = [0xf5, 0xe0, 0x96, 0xe1, 0xe4, 0xf1, 0xe4, 0xa5];
    let pe3_magic: Vec<u8> = PE3_ENC.iter().map(|b| b ^ 0xa5).collect();
    let tail_start = data.len().saturating_sub(1024);
    let tail = &data[tail_start..];
    tail.windows(8).any(|w| w == pe3_magic.as_slice())
}

/// Section header structure (40 bytes)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub pointer_to_relocations: u32,
    pub pointer_to_linenumbers: u32,
    pub number_of_relocations: u16,
    pub number_of_linenumbers: u16,
    pub characteristics: u32,
}

impl SectionHeader {
    pub fn as_bytes(&self) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(
                self as *const Self as *const u8,
                mem::size_of::<Self>(),
            )
        }
    }

    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        if data.len() < mem::size_of::<Self>() {
            anyhow::bail!("Not enough data for section header");
        }

        Ok(unsafe { std::ptr::read(data.as_ptr() as *const Self) })
    }
}

pub struct PEInjector {
    pub data: Vec<u8>,
    pub pe_offset: usize,
    pub sections_offset: usize,
    pub num_sections: u16,
    pub size_of_optional_header: u16,
    /// Guard CF table additions requested by set_entry_point / TLS-callback
    /// installers; applied as ONE cloned table in write() so a feature that
    /// redirects the entry AND installs a TLS callback does not leave two
    /// orphaned table clones behind.
    pending_cfg: Vec<u32>,
}

/// Toolchain-typical names for injected protection stub sections.
///
/// Self-identifying names (.adbg/.atp/.fcry/...) are protector fingerprints:
/// AV heuristics, YARA rules and identifier tools (Detect It Easy, PEiD) key
/// on them directly. Section names are cosmetic at runtime (everything binds
/// by RVA), so injected stubs take names a compiler/linker would plausibly
/// emit. Pure function of the requested name: lookup sites that need to find
/// a previously-injected section (e.g. the anti-tamper skip for .fcry)
/// recompute the mapped name instead of hardcoding it.
///
/// Exempt on purpose: ".tls" (real TLS semantics; located by name afterwards)
/// and unknown names (pass through unchanged).
pub fn protection_section_name(requested: &str) -> &str {
    match requested {
        ".adbg"    => ".text$x",  // MSVC exception-handling COMDAT
        ".atp"     => ".text$mn", // MSVC default code COMDAT
        ".dcry"    => ".text$zz",
        ".dbgvp"   => ".rdata$r", // MSVC read-only COMDAT
        ".dbg1s"   => ".data$r",
        ".stub"    => ".text$di", // DLL-entry COMDAT
        ".decrypt" => ".text$yc",
        ".vprot"   => ".text$yd",
        ".prot"    => ".text$yp",
        ".nspx"    => ".text",    // duplicate of the real code section: legal,
        ".pcrt"    => ".text",    // common in LTCG/merged layouts, and never
        ".rhook"   => ".text",    // looked up by name afterwards
        ".rust"    => ".text",
        ".fcry"    => ".data",    // unique: the anti-tamper skip finds it by name
        ".aphx"    => ".data",    // api-hash resolver stub: anti-tamper skip + stealth
        ".cfgt"    => ".gfids",   // real CFG function-table section; same
                                  // characteristics (INIT_DATA|READ), name-only
        _          => requested,
    }
}

impl PEInjector {
    pub fn new(data: Vec<u8>) -> Result<Self> {
        // Get PE offset
        if data.len() < 64 {
            anyhow::bail!("File too small");
        }

        let pe_offset = u32::from_le_bytes([
            data[0x3C],
            data[0x3D],
            data[0x3E],
            data[0x3F],
        ]) as usize;

        // Verify PE signature
        if pe_offset + 4 > data.len() || &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
            anyhow::bail!("Invalid PE signature");
        }

        // Read COFF header
        let coff_offset = pe_offset + 4;
        let num_sections = u16::from_le_bytes([
            data[coff_offset + 2],
            data[coff_offset + 3],
        ]);

        let size_of_optional_header = u16::from_le_bytes([
            data[coff_offset + 16],
            data[coff_offset + 17],
        ]);

        let sections_offset = coff_offset + 20 + size_of_optional_header as usize;

        Ok(Self {
            data,
            pe_offset,
            sections_offset,
            num_sections,
            size_of_optional_header,
            pending_cfg: Vec::new(),
        })
    }

    /// Add a new section to the PE file
    pub fn add_section(
        &mut self,
        name: &str,
        code: Vec<u8>,
        characteristics: u32,
    ) -> Result<u32> {
        // Camouflage self-identifying protection-section names (see
        // protection_section_name): the stub binds by RVA, so only the table
        // entry changes. Everything downstream of add_section (RVA prediction,
        // data-directory repointing, by-name lookups via
        // protection_section_name) stays consistent.
        let requested_name = name;
        let name = protection_section_name(name);
        // Align size to file alignment (usually 512 bytes)
        let file_alignment = self.get_file_alignment()?;
        let section_alignment = self.get_section_alignment()?;

        let aligned_size = align_to(code.len(), file_alignment);
        let aligned_virtual_size = align_to(code.len(), section_alignment);

        // Get last section to calculate new section RVA (RVAs are unaffected
        // by the header-growth shift below)
        let last_section = self.get_last_section()?;
        let new_virtual_address = align_to(
            (last_section.virtual_address + last_section.virtual_size) as usize,
            section_alignment,
        ) as u32;

        // Header room: the new header must fit BEFORE the first section's
        // raw data and inside SizeOfHeaders. Tiny toolchains (TCC: 3 sections
        // exactly filling SizeOfHeaders=0x200) leave no room - the naive
        // check against the NEW section's raw address passed while the
        // header overwrote the first section's data. When tight, shift all
        // section raw data forward by one file-alignment step and continue.
        let new_header_end = self.sections_offset + ((self.num_sections as usize + 1) * 40);
        let first_raw = self.get_first_section_raw()?;
        let size_of_headers = self.get_size_of_headers()?;
        if new_header_end > first_raw || new_header_end > size_of_headers {
            let delta = align_to(new_header_end - first_raw, file_alignment).max(file_alignment);
            self.shift_section_raw_data(delta)?;
        }

        // Computed AFTER the header-growth shift: the shift moved every
        // existing section's raw data (and grew the file), so a placement
        // taken from the pre-shift layout would land inside another section.
        let last_raw_end = {
            let last = self.get_last_section()?;
            (last.pointer_to_raw_data + last.size_of_raw_data) as usize
        };
        // Insert BEFORE any existing trailing overlay (PyInstaller CArchive,
        // startpe/zstd self-extracting wrappers, SFX archives). Keeps the
        // payload at EOF and immediately after the last section's raw data;
        // appending at EOF detaches the payload from the last section and
        // breaks self-verifying wrappers (observed: startpe-wrapped
        // cmirror.exe -> "file signature is invalid").
        let insert_before_archive = self.data.len() > last_raw_end + 64;
        let new_raw_address = if self.data.len() > last_raw_end + 64 && !insert_before_archive {
            align_to(self.data.len(), file_alignment) as u32
        } else {
            align_to(last_raw_end, file_alignment) as u32
        };

        // Create new section header
        let mut section_name = [0u8; 8];
        let name_bytes = name.as_bytes();
        let copy_len = name_bytes.len().min(8);
        section_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        let new_section = SectionHeader {
            name: section_name,
            virtual_size: code.len() as u32,
            virtual_address: new_virtual_address,
            size_of_raw_data: aligned_size as u32,
            pointer_to_raw_data: new_raw_address,
            pointer_to_relocations: 0,
            pointer_to_linenumbers: 0,
            number_of_relocations: 0,
            number_of_linenumbers: 0,
            characteristics,
        };

        // Write new section header
        let new_section_offset = self.sections_offset + (self.num_sections as usize * 40);
        self.data[new_section_offset..new_section_offset + 40]
            .copy_from_slice(new_section.as_bytes());

        // Increment section count
        let coff_offset = self.pe_offset + 4;
        self.data[coff_offset + 2..coff_offset + 4]
            .copy_from_slice(&(self.num_sections + 1).to_le_bytes());
        self.num_sections += 1;

        let section_start = new_raw_address as usize;
        if insert_before_archive {
            let mut block = vec![0u8; aligned_size];
            block[..code.len()].copy_from_slice(&code);
            self.data.splice(section_start..section_start, block);
        } else {
            // Extend file to accommodate new section
            let current_size = self.data.len();
            if section_start > current_size {
                self.data.resize(section_start, 0);
            }
            // Write section data
            let section_end = section_start + aligned_size;
            self.data.resize(section_end, 0);
            self.data[section_start..section_start + code.len()].copy_from_slice(&code);
        }

        // Update size of image in optional header
        self.update_size_of_image(new_virtual_address + aligned_virtual_size as u32)?;

        if requested_name == name {
            println!("  [✓] Added section '{}' at RVA 0x{:08X} (size: {} bytes)",
                     name, new_virtual_address, code.len());
        } else {
            println!("  [✓] Added section '{}' (camouflaged '{}' stub) at RVA 0x{:08X} (size: {} bytes)",
                     name, requested_name, new_virtual_address, code.len());
        }

        Ok(new_virtual_address)
    }


    fn get_first_section_raw(&self) -> Result<usize> {
        let off = self.sections_offset;
        if self.num_sections == 0 || off + 40 > self.data.len() {
            anyhow::bail!("No sections in PE");
        }
        Ok(u32::from_le_bytes([self.data[off + 20], self.data[off + 21], self.data[off + 22], self.data[off + 23]]) as usize)
    }

    fn get_size_of_headers(&self) -> Result<usize> {
        let opt = self.pe_offset + 24;
        if opt + 64 > self.data.len() { anyhow::bail!("optional header outside file") }
        Ok(u32::from_le_bytes([self.data[opt + 60], self.data[opt + 61], self.data[opt + 62], self.data[opt + 63]]) as usize)
    }

    /// Move every section's raw data forward by `delta` bytes (inserting
    /// zero padding before the first section) and bump each section's raw
    /// pointer. RVAs are untouched. Used when the section table needs to
    /// grow past SizeOfHeaders / into the first section's data.
    fn shift_section_raw_data(&mut self, delta: usize) -> Result<()> {
        if delta == 0 { return Ok(()) }
        let first_raw = self.get_first_section_raw()?;
        if first_raw > self.data.len() { anyhow::bail!("first section raw outside file") }
        // grow the file and move section bytes
        let tail = self.data[first_raw..].to_vec();
        self.data.truncate(first_raw);
        self.data.resize(first_raw + delta, 0);
        self.data.extend_from_slice(&tail);
        // patch each section header's raw pointer
        for k in 0..self.num_sections as usize {
            let o = self.sections_offset + k * 40;
            if o + 24 > self.data.len() { break }
            let cur = u32::from_le_bytes([self.data[o + 20], self.data[o + 21], self.data[o + 22], self.data[o + 23]]) as usize;
            let nv = (cur + delta) as u32;
            self.data[o + 20..o + 24].copy_from_slice(&nv.to_le_bytes());
        }
        // SizeOfHeaders covers at least the enlarged header area
        let new_header_end = self.sections_offset + ((self.num_sections as usize + 1) * 40);
        let opt = self.pe_offset + 24;
        let soh = u32::from_le_bytes([self.data[opt + 60], self.data[opt + 61], self.data[opt + 62], self.data[opt + 63]]) as usize;
        let want = align_to(new_header_end, self.get_file_alignment()? as usize) as u32;
        if want > soh as u32 {
            self.data[opt + 60..opt + 64].copy_from_slice(&want.to_le_bytes());
        }
        Ok(())
    }

    fn get_last_section(&self) -> Result<SectionHeader> {
        if self.num_sections == 0 {
            anyhow::bail!("No sections in PE");
        }

        let last_section_offset = self.sections_offset + ((self.num_sections as usize - 1) * 40);
        let section_data = &self.data[last_section_offset..last_section_offset + 40];

        SectionHeader::from_bytes(section_data)
    }

    fn get_file_alignment(&self) -> Result<usize> {
        let optional_header_offset = self.pe_offset + 24;
        if optional_header_offset + 40 > self.data.len() {
            return Ok(512); // Default
        }

        let alignment = u32::from_le_bytes([
            self.data[optional_header_offset + 36],
            self.data[optional_header_offset + 37],
            self.data[optional_header_offset + 38],
            self.data[optional_header_offset + 39],
        ]);

        Ok(alignment as usize)
    }

    fn get_section_alignment(&self) -> Result<usize> {
        let optional_header_offset = self.pe_offset + 24;
        if optional_header_offset + 36 > self.data.len() {
            return Ok(4096); // Default
        }

        let alignment = u32::from_le_bytes([
            self.data[optional_header_offset + 32],
            self.data[optional_header_offset + 33],
            self.data[optional_header_offset + 34],
            self.data[optional_header_offset + 35],
        ]);

        Ok(alignment as usize)
    }

    fn update_size_of_image(&mut self, new_size: u32) -> Result<()> {
        let optional_header_offset = self.pe_offset + 24;
        if optional_header_offset + 56 > self.data.len() {
            anyhow::bail!("Invalid optional header");
        }

        self.data[optional_header_offset + 56..optional_header_offset + 60]
            .copy_from_slice(&new_size.to_le_bytes());

        Ok(())
    }

    /// Get the current entry point RVA
    pub fn get_entry_point(&self) -> Result<u32> {
        let optional_header_offset = self.pe_offset + 4 + 20;

        // Entry point is at offset 16 in Optional Header
        let entry_offset = optional_header_offset + 16;

        if entry_offset + 4 > self.data.len() {
            anyhow::bail!("Invalid optional header");
        }

        Ok(u32::from_le_bytes([
            self.data[entry_offset],
            self.data[entry_offset + 1],
            self.data[entry_offset + 2],
            self.data[entry_offset + 3],
        ]))
    }

    /// Set the entry point RVA
    pub fn set_entry_point(&mut self, new_entry_rva: u32) -> Result<()> {
        let optional_header_offset = self.pe_offset + 4 + 20;
        let entry_offset = optional_header_offset + 16;

        if entry_offset + 4 > self.data.len() {
            anyhow::bail!("Invalid optional header");
        }

        self.data[entry_offset..entry_offset + 4]
            .copy_from_slice(&new_entry_rva.to_le_bytes());

        // A CFG-enabled image (/GUARD:CF, e.g. .NET apphosts) validates the
        // entry point against the Guard CF function table at process init; a
        // redirected entry that is not in the table fast-fails (0xC0000409)
        // before the stub ever runs. Extend the table with the new entry RVA
        // (disabling CFG instead would break an instrumented binary's indirect
        // calls, which all route through the guard check).
        self.pending_cfg.push(new_entry_rva);

        Ok(())
    }

    /// Queue an RVA that must be a valid CFG indirect-call target (e.g. an
    /// injected TLS callback the loader invokes through the callback array).
    /// Non-CFG images ignore this. Applied in write().
    pub fn request_cfg_target(&mut self, rva: u32) {
        self.pending_cfg.push(rva);
    }

    /// Repoint the base-relocation directory (data dir 5) at `rva`/`size`.
    pub fn set_relocation_directory(&mut self, rva: u32, size: u32) -> Result<()> {
        let opt = self.pe_offset + 4 + 20;
        let magic = u16::from_le_bytes([self.data[opt], self.data[opt + 1]]);
        let dd = opt + if magic == 0x20B { 112 } else { 96 };
        self.data[dd + 5 * 8..dd + 5 * 8 + 4].copy_from_slice(&rva.to_le_bytes());
        self.data[dd + 5 * 8 + 4..dd + 5 * 8 + 8].copy_from_slice(&size.to_le_bytes());
        Ok(())
    }

    /// Borrow the section header record containing `rva`.
    fn section_of_rva(&self, rva: u32) -> Option<SectionHeader> {
        let coff = self.pe_offset + 4;
        let nsec = u16::from_le_bytes([self.data[coff + 2], self.data[coff + 3]]) as usize;
        let soff = self.pe_offset + 24
            + u16::from_le_bytes([self.data[coff + 16], self.data[coff + 17]]) as usize;
        for i in 0..nsec {
            let o = soff + i * 40;
            if o + 40 > self.data.len() { break }
            let Ok(h) = SectionHeader::from_bytes(&self.data[o..o + 40]) else { break };
            let span = h.virtual_size.max(h.size_of_raw_data);
            if rva >= h.virtual_address && rva < h.virtual_address + span {
                return Some(h);
            }
        }
        None
    }

    /// Map an RVA to a file offset using the CURRENT section table in self.data.
    fn rva_to_off(&self, rva: u32) -> Option<usize> {
        let coff = self.pe_offset + 4;
        let nsec = u16::from_le_bytes([self.data[coff + 2], self.data[coff + 3]]) as usize;
        let soff = self.pe_offset + 24
            + u16::from_le_bytes([self.data[coff + 16], self.data[coff + 17]]) as usize;
        for i in 0..nsec {
            let b = soff + i * 40;
            if b + 16 > self.data.len() { return None }
            let vs = u32::from_le_bytes([self.data[b + 8], self.data[b + 9], self.data[b + 10], self.data[b + 11]]);
            let va = u32::from_le_bytes([self.data[b + 12], self.data[b + 13], self.data[b + 14], self.data[b + 15]]);
            let rs = u32::from_le_bytes([self.data[b + 16], self.data[b + 17], self.data[b + 18], self.data[b + 19]]);
            let rp = u32::from_le_bytes([self.data[b + 20], self.data[b + 21], self.data[b + 22], self.data[b + 23]]);
            if va <= rva && rva < va + vs.max(rs) {
                return Some(rp as usize + (rva - va) as usize);
            }
        }
        None
    }

    /// Add `rvas` to the Guard CF function table (best effort; silently skips
    /// images without CFG). Copies the table into a fresh ".cfgt" section so
    /// the original read-only mapping is untouched. Called once from write()
    /// with every target queued during the injector's lifetime.
    fn add_cfg_targets(&mut self, rvas: &[u32]) -> Result<()> {
        let opt = self.pe_offset + 4 + 20;
        if opt + 2 > self.data.len() { return Ok(()) }
        let magic = u16::from_le_bytes([self.data[opt], self.data[opt + 1]]);
        let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
        let lc_rva = u32::from_le_bytes([self.data[dd_base + 80], self.data[dd_base + 81], self.data[dd_base + 82], self.data[dd_base + 83]]);
        let lc_sz = u32::from_le_bytes([self.data[dd_base + 84], self.data[dd_base + 85], self.data[dd_base + 86], self.data[dd_base + 87]]);
        if lc_rva == 0 || lc_sz == 0 { return Ok(()) }
        let (imgbase, tab_off, cnt_off, flg_off) = match magic {
            0x20B => (8, 0x80, 0x88, 0x90),
            0x10B => (4, 0x68, 0x6C, 0x70),
            _ => return Ok(()),
        };
        if (lc_sz as usize) < flg_off + 4 { return Ok(()) }
        let lc_off = match self.rva_to_off(lc_rva) { Some(o) => o, None => return Ok(()) };
        let read_u64 = |o: usize| -> u64 {
            u64::from_le_bytes(self.data[o..o + 8].try_into().unwrap_or([0; 8]))
        };
        let image_base = match magic {
            0x20B => read_u64(opt + 24),
            _ => read_u64(opt + 20) & 0xFFFF_FFFF,
        };
        let table_va = read_u64(lc_off + tab_off);
        let count = read_u64(lc_off + cnt_off);
        let flags = u32::from_le_bytes(self.data[lc_off + flg_off..lc_off + flg_off + 4].try_into().unwrap_or([0; 4]));
        const IMAGE_GUARD_CF_INSTRUMENTED: u32 = 0x100;
        const IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT: u32 = 0x400;
        if table_va == 0 || count == 0
            || flags & (IMAGE_GUARD_CF_INSTRUMENTED | IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT)
                != IMAGE_GUARD_CF_INSTRUMENTED | IMAGE_GUARD_CF_FUNCTION_TABLE_PRESENT
        {
            return Ok(());
        }
        if flags & 0xF000_0000 != 0 {
            self.data[dd_base + 80..dd_base + 88].fill(0);
            println!("      [i] CFG-enabled image: entry redirection not in the encoded Guard CF table - load config neutralized (CFG off for this output)");
            return Ok(());
        }
        let table_rva = match (table_va as u64).checked_sub(image_base) {
            Some(v) if v <= u32::MAX as u64 => v as u32,
            _ => return Ok(()),
        };
        let tab_off_file = match self.rva_to_off(table_rva) { Some(o) => o, None => return Ok(()) };
        let n = count as usize;
        if tab_off_file + n * 4 > self.data.len() { return Ok(()) }
        let mut entries: Vec<u32> = (0..n)
            .map(|i| u32::from_le_bytes(self.data[tab_off_file + i * 4..tab_off_file + i * 4 + 4].try_into().unwrap()))
            .collect();
        let before = entries.len();
        for rva in rvas {
            if !entries.contains(rva) { entries.push(*rva); }
        }
        if entries.len() == before { return Ok(()) }
        entries.sort_unstable();

        // In-place growth when the CURRENT table's host section has zeroed
        // raw slack after the table (the fcry rebuild reserves slack): write
        // the appended entries at the table's tail and bump the count. This
        // avoids cloning the whole table into yet another .gfids section every
        // time a protection stub queues a CFG target.
        let new_total = entries.len();
        let append_at = tab_off_file + before * 4; // entries are u32s
        let fits_in_place = (|| {
            let host = self.section_of_rva(table_rva)?;
            let host_off = self.rva_to_off(host.virtual_address)?;
            let table_used_end = append_at + (new_total - before) * 4;
            let raw_end = host_off + host.size_of_raw_data as usize;
            if table_used_end > raw_end { return None }
            if host.virtual_size as usize >= (table_used_end - host_off) { return None } // must live in raw slack
            if self.data[append_at..table_used_end].iter().any(|&b| b != 0) { return None }
            Some((host, table_used_end))
        })();
        if let Some((host, used_end)) = fits_in_place {
            for (k, e) in entries[before..].iter().enumerate() {
                self.data[append_at + k * 4..append_at + k * 4 + 4].copy_from_slice(&e.to_le_bytes());
            }
            let lc_off2 = match self.rva_to_off(lc_rva) { Some(o) => o, None => return Ok(()) };
            self.data[lc_off2 + cnt_off..lc_off2 + cnt_off + 8].copy_from_slice(&(new_total as u64).to_le_bytes());
            return Ok(());
        }

        let mut blob = Vec::with_capacity(entries.len() * 4);
        for e in &entries { blob.extend_from_slice(&e.to_le_bytes()); }
        let sec_rva = self.add_section(".cfgt", blob, 0x40000040)?;

        let lc_off = match self.rva_to_off(lc_rva) { Some(o) => o, None => return Ok(()) };
        let new_va = image_base.wrapping_add(sec_rva as u64);
        self.data[lc_off + tab_off..lc_off + tab_off + 8].copy_from_slice(&new_va.to_le_bytes());
        self.data[lc_off + cnt_off..lc_off + cnt_off + 8].copy_from_slice(&(entries.len() as u64).to_le_bytes());
        Ok(())
    }

    /// Append bytes to the END of the last section (growing its raw + virtual
    /// size), instead of creating a new section. Used by --stealth: unchanged
    /// section count and names avoid the "packer section" heuristic. Returns
    /// the RVA of the first appended byte. `executable` additionally ORs the
    /// execute bit into the section characteristics.
    pub fn host_append(&mut self, bytes: &[u8], executable: bool) -> Result<u32> {
        let coff = self.pe_offset + 4;
        let nsec = u16::from_le_bytes([self.data[coff + 2], self.data[coff + 3]]) as usize;
        if nsec == 0 {
            anyhow::bail!("no sections");
        }
        self.host_append_to(nsec - 1, bytes, executable)
    }

    /// Append bytes to the END of a chosen section (growing its raw + virtual
    /// size). Used by --stealth: unchanged section count and names avoid the
    /// "packer section" heuristic. Returns the RVA of the first appended byte.
    /// `executable` additionally ORs the execute bit into the section
    /// characteristics. The appended rvas must stay below the next section's
    /// VA; otherwise an error is returned (caller picks another host).
    pub fn host_append_to(&mut self, sec_idx: usize, bytes: &[u8], executable: bool) -> Result<u32> {
        let coff = self.pe_offset + 4;
        let nsec = u16::from_le_bytes([self.data[coff + 2], self.data[coff + 3]]) as usize;
        if sec_idx >= nsec {
            anyhow::bail!("bad section index");
        }
        let file_alignment = self.get_file_alignment()?;
        let section_alignment = self.get_section_alignment()?;
        let last = self.sections_offset + sec_idx * 40;
        if last + 40 > self.data.len() {
            anyhow::bail!("bad section table");
        }
        let vs = u32::from_le_bytes(self.data[last + 8..last + 12].try_into().unwrap()) as usize;
        let va = u32::from_le_bytes(self.data[last + 12..last + 16].try_into().unwrap()) as usize;
        let rs = u32::from_le_bytes(self.data[last + 16..last + 20].try_into().unwrap()) as usize;
        let rp = u32::from_le_bytes(self.data[last + 20..last + 24].try_into().unwrap()) as usize;
        // Keep the appended rvas strictly below the next section's VA; the
        // loader would otherwise see overlapping sections and the tail writes
        // (IAT snap) land on pages owned by another section.
        let next_va = if sec_idx + 1 < nsec {
            let nb = self.sections_offset + (sec_idx + 1) * 40;
            u32::from_le_bytes(self.data[nb + 12..nb + 16].try_into().unwrap()) as usize
        } else {
            u32::MAX as usize
        };
        if va + vs + bytes.len() > next_va {
            anyhow::bail!("section {} has no room for {} appended bytes", sec_idx, bytes.len());
        }
        // Place the new data so the RVA->file mapping stays AFFINE: bytes at
        // rva X must sit at file offset rp + (X - va). The old code appended at
        // the raw end (rp+rs), which breaks that invariant whenever the raw
        // size exceeds the virtual size (the loader then reads zeros).
        let place = rp + vs;
        let rva_start = (va + vs) as u32;
        let need_rs = align_to(place + bytes.len() - rp, file_alignment);
        if need_rs > rs {
            let grow_to = rp + need_rs;
            if grow_to > self.data.len() {
                self.data.resize(grow_to, 0);
            }
            self.data[last + 16..last + 20].copy_from_slice(&(need_rs as u32).to_le_bytes());
        }
        if place + bytes.len() > self.data.len() {
            self.data.resize(place + bytes.len(), 0);
        }
        self.data[place..place + bytes.len()].copy_from_slice(bytes);
        let new_vs = vs + bytes.len(); // virtual grows by the byte count; place is only a file offset
        self.data[last + 8..last + 12].copy_from_slice(&(new_vs as u32).to_le_bytes());
        if executable {
            let ch = u32::from_le_bytes(self.data[last + 36..last + 40].try_into().unwrap());
            self.data[last + 36..last + 40]
                .copy_from_slice(&(ch | 0x2000_0000 | 0x4000_0000).to_le_bytes());
        }
        let opt = self.pe_offset + 4 + 20;
        let soi = u32::from_le_bytes(self.data[opt + 56..opt + 60].try_into().unwrap()) as usize;
        let need = align_to(va + new_vs, section_alignment);
        if need > soi {
            self.data[opt + 56..opt + 60].copy_from_slice(&(need as u32).to_le_bytes());
        }
        Ok(rva_start)
    }

    /// Ensure `func` is importable from `dll`: append fresh thunk arrays for the
    /// FIRST matching import descriptor, point its OriginalFirstThunk/FirstThunk
    /// at them, and return the RVA of the new IAT slot. Used by --stealth to
    /// avoid marking sections writable in the headers.
    pub fn ensure_import(&mut self, dll: &str, func: &str) -> Result<u32> {
        let opt = self.pe_offset + 4 + 20;
        let magic = u16::from_le_bytes([self.data[opt], self.data[opt + 1]]);
        let dd = opt + if magic == 0x20B { 112 } else { 96 };
        let imp_rva = u32::from_le_bytes(self.data[dd + 8..dd + 12].try_into().unwrap()) as usize;
        if imp_rva == 0 {
            anyhow::bail!("no import directory");
        }
        let map_off = |data: &Vec<u8>, pe_offset: usize, sections_offset: usize, rva: usize| -> Option<usize> {
            let coff = pe_offset + 4;
            let nsec = u16::from_le_bytes([data[coff + 2], data[coff + 3]]) as usize;
            for i in 0..nsec {
                let b = sections_offset + i * 40;
                let vs = u32::from_le_bytes(data[b + 8..b + 12].try_into().unwrap()) as usize;
                let va = u32::from_le_bytes(data[b + 12..b + 16].try_into().unwrap()) as usize;
                let rs = u32::from_le_bytes(data[b + 16..b + 20].try_into().unwrap()) as usize;
                let rp = u32::from_le_bytes(data[b + 20..b + 24].try_into().unwrap()) as usize;
                if va <= rva && rva < va + vs.max(rs) {
                    return Some(rp + (rva - va));
                }
            }
            None
        };
        let is64 = magic == 0x20B;
        let tsz = if is64 { 8usize } else { 4 };
        let d0 = map_off(&self.data, self.pe_offset, self.sections_offset, imp_rva)
            .ok_or_else(|| anyhow::anyhow!("import dir unmapped"))?;
        let mut d = d0;
        let mut found: Option<(usize, u32)> = None; // (descriptor file offset, dll name rva)
        let mut n_desc = 0usize;
        loop {
            if d + 20 > self.data.len() {
                anyhow::bail!("bad import descriptors");
            }
            let oft = u32::from_le_bytes(self.data[d..d + 4].try_into().unwrap()) as usize;
            let name_rva = u32::from_le_bytes(self.data[d + 12..d + 16].try_into().unwrap()) as usize;
            let ft = u32::from_le_bytes(self.data[d + 16..d + 20].try_into().unwrap()) as usize;
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            n_desc += 1;
            if found.is_none() && name_rva != 0 {
                let no = map_off(&self.data, self.pe_offset, self.sections_offset, name_rva);
                if let Some(no) = no {
                    // import descriptor names are ANSI, not UTF-16
                    let end = self.data[no..].iter().position(|&b| b == 0).unwrap_or(0);
                    let name: String = String::from_utf8_lossy(&self.data[no..no + end])
                        .to_ascii_lowercase();
                    if name == dll.to_ascii_lowercase() {
                        found = Some((d, name_rva as u32));
                    }
                }
            }
            d += 20;
        }
        // Without an existing descriptor for this DLL we must also carry the
        // DLL name string ourselves - only the fresh-section path supports
        // that, so the slack path below bails for it.
        let have_dll_name = found.map(|(_, name_rva)| name_rva);
        // Strategy: leave every existing descriptor untouched (the loader snaps
        // their IATs into the original, loader-recognized pages) and add a NEW
        // descriptor carrying a single thunk for `func`. The new descriptor
        // table plus the tiny INT/IAT/name live in the import section's RAW
        // SLACK (raw bytes between VirtualSize and RawSize). Growing a section
        // instead would make the new bytes share file offsets with the NEXT
        // section's raw data (rva<->file aliasing), so later in-place edits
        // (string encryption) would corrupt the thunks.
        let imp_sec = {
            let coff2 = self.pe_offset + 4;
            let nsec2 = u16::from_le_bytes([self.data[coff2 + 2], self.data[coff2 + 3]]) as usize;
            let mut host = None;
            for i in 0..nsec2 {
                let b = self.sections_offset + i * 40;
                let vs2 = u32::from_le_bytes(self.data[b + 8..b + 12].try_into().unwrap()) as usize;
                let va2 = u32::from_le_bytes(self.data[b + 12..b + 16].try_into().unwrap()) as usize;
                let rs2 = u32::from_le_bytes(self.data[b + 16..b + 20].try_into().unwrap()) as usize;
                let rp2 = u32::from_le_bytes(self.data[b + 20..b + 24].try_into().unwrap()) as usize;
                if va2 <= imp_rva && imp_rva < va2 + vs2.max(rs2) {
                    host = Some((i, va2, vs2, rs2, rp2));
                    break;
                }
            }
            host.ok_or_else(|| anyhow::anyhow!("import section not found"))?
        };
        let (_si, sec_va, sec_vs, sec_rs, sec_rp) = imp_sec;
        if sec_rs < sec_vs {
            anyhow::bail!("import section has no raw slack");
        }
        let table_len = (n_desc + 2) * 20; // existing + new + terminator
        let thunks_len = 4 * tsz; // INT(1+term) + IAT(1+term)
        let name_len = 2 + func.len() + 1 + match have_dll_name {
            Some(_) => 0,
            None => dll.len() + 1,
        };
        let total = table_len + thunks_len + name_len;
        let slack_len = sec_rs.saturating_sub(sec_vs);
        let slack_usable = have_dll_name.is_some() && slack_len >= total
            && self.data[sec_rp + sec_vs..sec_rp + sec_vs + total].iter().all(|&b| b == 0);
        // Where the new descriptor table lands: the import section's raw
        // slack when there is any, otherwise a fresh RW section. Modern
        // linkers (LLD/rustc) emit raw_size == virtual_size, so the slack
        // path misses most current binaries - the section path works for
        // every image with an import directory. A fresh section has no
        // rva<->file aliasing, so later in-place edits stay safe.
        let (tab_off, tab_rva) = if slack_usable {
            (sec_rp + sec_vs, (sec_va + sec_vs) as u32)
        } else {
            let rva = self.add_section("injimp", vec![0u8; total], 0xC000_0040)?; // WRITE|READ|INITD
            let off = (|| {
                let coff2 = self.pe_offset + 4;
                let nsec2 = u16::from_le_bytes([self.data[coff2 + 2], self.data[coff2 + 3]]) as usize;
                for i in 0..nsec2 {
                    let b = self.sections_offset + i * 40;
                    let va2 = u32::from_le_bytes(self.data[b + 12..b + 16].try_into().unwrap()) as usize;
                    if va2 == rva as usize {
                        return Some(u32::from_le_bytes(self.data[b + 20..b + 24].try_into().unwrap()) as usize);
                    }
                }
                None
            })().ok_or_else(|| anyhow::anyhow!("new import section not mapped"))?;
            if std::env::var_os("EXEOBF_DEBUG").is_some() {
                eprintln!("[dbg] ensure_import: no slack - new section rva={rva:#x} off={off:#x}");
            }
            (off, rva)
        };
        let new_int_rva = tab_rva + table_len as u32;
        let new_iat_rva = new_int_rva + 2 * tsz as u32;
        let new_name_rva = new_iat_rva + 2 * tsz as u32;
        let dll_name_rva = have_dll_name.unwrap_or(new_name_rva + (2 + func.len() + 1) as u32);

        // Re-map d0 after add_section: header growth can shift all section
        // raw data, invalidating the pre-insertion file offset.
        let d0_now = map_off(&self.data, self.pe_offset, self.sections_offset, imp_rva)
            .ok_or_else(|| anyhow::anyhow!("import dir unmapped after section add"))?;
        let mut tab: Vec<u8> = Vec::with_capacity(total);
        tab.extend_from_slice(&self.data[d0_now..d0_now + n_desc * 20]); // existing descriptors verbatim
        tab.extend_from_slice(&new_int_rva.to_le_bytes()); // OriginalFirstThunk
        tab.extend_from_slice(&[0u8; 8]); // TimeDateStamp + ForwarderChain
        tab.extend_from_slice(&dll_name_rva.to_le_bytes()); // reuse the dll name
        tab.extend_from_slice(&new_iat_rva.to_le_bytes()); // FirstThunk
        tab.extend_from_slice(&[0u8; 20]); // new table terminator
        if is64 {
            tab.extend_from_slice(&(new_name_rva as u64).to_le_bytes());
            tab.extend_from_slice(&[0u8; 8]); // INT terminator
            tab.extend_from_slice(&(new_name_rva as u64).to_le_bytes());
            tab.extend_from_slice(&[0u8; 8]); // IAT terminator
        } else {
            tab.extend_from_slice(&new_name_rva.to_le_bytes());
            tab.extend_from_slice(&[0u8; 4]);
            tab.extend_from_slice(&new_name_rva.to_le_bytes());
            tab.extend_from_slice(&[0u8; 4]);
        }
        tab.extend_from_slice(&[0, 0]); // hint
        tab.extend_from_slice(func.as_bytes());
        tab.push(0);
        if have_dll_name.is_none() {
            tab.extend_from_slice(dll.as_bytes());
            tab.push(0);
        }
        self.data[tab_off..tab_off + total].copy_from_slice(&tab);

        // The new IAT page is NOT one the loader recognizes as import data, so
        // it would stay read-only and the snap would fault on the first write.
        // Slack path: mark the host section writable. Section path: the new
        // section was created with WRITE already.
        if slack_usable {
            let b = self.sections_offset + imp_sec.0 * 40;
            let ch = u32::from_le_bytes(self.data[b + 36..b + 40].try_into().unwrap());
            self.data[b + 36..b + 40].copy_from_slice(&(ch | 0x8000_0000).to_le_bytes());
        }
        // Repoint the import directory at the new table.
        self.data[dd + 8..dd + 12].copy_from_slice(&tab_rva.to_le_bytes());
        self.data[dd + 12..dd + 16].copy_from_slice(&(total as u32).to_le_bytes());
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] ensure_import: {} desc, new desc table rva={tab_rva:#x} iat={new_iat_rva:#x} name={new_name_rva:#x}", n_desc + 1);
        }
        Ok(new_iat_rva)
    }

    /// Batch variant of ensure_import: extends the import table with EVERY
    /// (dll, func) pair in ONE pass - a single new descriptor table, a single
    /// new section, a single directory repoint. Calling ensure_import once per
    /// function rebuilds and repoints the whole table each time (six copies of
    /// every descriptor, six stub sections, and - observed on ffmpeg.exe - a
    /// final import directory pointing into the middle of a discarded copy
    /// with a nonsense size, so the loader resolves garbage and the image
    /// segfaults at startup). Returns the new IAT slot RVA per pair, or an
    /// error when the table cannot be extended (callers fall back to a
    /// reduced feature set).
    pub fn ensure_imports(&mut self, imports: &[(&str, &str)]) -> Result<Vec<u32>> {
        if imports.is_empty() { return Ok(Vec::new()) }
        let opt = self.pe_offset + 4 + 20;
        let magic = u16::from_le_bytes([self.data[opt], self.data[opt + 1]]);
        let dd = opt + if magic == 0x20B { 112 } else { 96 };
        let imp_rva = u32::from_le_bytes(self.data[dd + 8..dd + 12].try_into().unwrap()) as usize;
        if imp_rva == 0 {
            anyhow::bail!("no import directory");
        }
        let is64 = magic == 0x20B;
        let tsz = if is64 { 8usize } else { 4 };
        let map_off = |data: &Vec<u8>, pe_offset: usize, sections_offset: usize, rva: usize| -> Option<usize> {
            let coff = pe_offset + 4;
            let nsec = u16::from_le_bytes([data[coff + 2], data[coff + 3]]) as usize;
            for i in 0..nsec {
                let b = sections_offset + i * 40;
                let vs = u32::from_le_bytes(data[b + 8..b + 12].try_into().unwrap()) as usize;
                let va = u32::from_le_bytes(data[b + 12..b + 16].try_into().unwrap()) as usize;
                let rs = u32::from_le_bytes(data[b + 16..b + 20].try_into().unwrap()) as usize;
                let rp = u32::from_le_bytes(data[b + 20..b + 24].try_into().unwrap()) as usize;
                if va <= rva && rva < va + vs.max(rs) {
                    return Some(rp + (rva - va));
                }
            }
            None
        };
        let d0 = map_off(&self.data, self.pe_offset, self.sections_offset, imp_rva)
            .ok_or_else(|| anyhow::anyhow!("import dir unmapped"))?;
        let mut n_desc = 0usize;
        let cstr = |data: &Vec<u8>, off: usize| -> Option<String> {
            if off >= data.len() { return None }
            let end = data[off..].iter().position(|&b| b == 0).map(|p| off + p).unwrap_or(data.len());
            Some(String::from_utf8_lossy(&data[off..end]).to_string())
        };
        // existing (dll, func) -> IAT slot RVA: when the image ALREADY imports
        // a requested function, reuse its existing slot instead of adding a
        // duplicate descriptor. Duplicate-name snaps observed to fail silently
        // (slot left zero / mis-resolved) on some images - rust CRT binaries
        // import GetProcAddress/GetModuleHandleA themselves, which is exactly
        // where the Wine/lazy checks crashed while go (no such imports) worked.
        let mut existing: std::collections::HashMap<(String, String), u32> = std::collections::HashMap::new();
        {
            let mut d = d0;
            loop {
                if d + 20 > self.data.len() { anyhow::bail!("bad import descriptors") }
                let oft = u32::from_le_bytes(self.data[d..d + 4].try_into().unwrap()) as usize;
                let name_rva = u32::from_le_bytes(self.data[d + 12..d + 16].try_into().unwrap()) as usize;
                let ft = u32::from_le_bytes(self.data[d + 16..d + 20].try_into().unwrap()) as usize;
                if oft == 0 && name_rva == 0 && ft == 0 { break }
                if let Some(dll_nm) = map_off(&self.data, self.pe_offset, self.sections_offset, name_rva)
                    .and_then(|o| cstr(&self.data, o)) {
                    let lookup = if oft != 0 { oft } else { ft };
                    if let Some(lo) = map_off(&self.data, self.pe_offset, self.sections_offset, lookup) {
                        let mut li = lo;
                        let mut idx = 0u32;
                        while li + 8 <= self.data.len() {
                            let v = u64::from_le_bytes(self.data[li..li + 8].try_into().unwrap());
                            if v == 0 { break }
                            if v & 0x8000_0000_0000_0000 == 0 {
                                let hn = (v & 0xFFFF_FFFF) as usize;
                                if let Some(ho) = map_off(&self.data, self.pe_offset, self.sections_offset, hn) {
                                    if let Some(fnm) = cstr(&self.data, ho + 2) {
                                        existing.insert((dll_nm.to_ascii_lowercase(), fnm.to_ascii_lowercase()), ft as u32 + idx * tsz as u32);
                                    }
                                }
                            }
                            idx += 1;
                            li += tsz;
                            if idx > 8192 { break }
                        }
                    }
                }
                n_desc += 1;
                d += 20;
                if n_desc > 4096 { anyhow::bail!("runaway import table") }
            }
        }
        // pairs already imported: reuse the existing slot, no new descriptor
        let mut reused: Vec<Option<u32>> = vec![None; imports.len()];
        let mut fresh: Vec<(&str, &str)> = Vec::new();
        let mut fresh_idx: Vec<usize> = Vec::new();
        for (i, (dll, func)) in imports.iter().enumerate() {
            let key = (dll.to_ascii_lowercase(), func.to_ascii_lowercase());
            if let Some(slot) = existing.get(&key) {
                reused[i] = Some(*slot);
            } else {
                fresh_idx.push(i);
                fresh.push((dll, func));
            }
        }
        // existing DLL name RVAs by lowercase name (descriptors reuse them)
        let mut dll_name_rva: std::collections::HashMap<String, u32> = std::collections::HashMap::new();
        for k in 0..n_desc {
            let d = d0 + k * 20;
            let name_rva = u32::from_le_bytes(self.data[d + 12..d + 16].try_into().unwrap()) as usize;
            if name_rva == 0 { continue }
            if let Some(no) = map_off(&self.data, self.pe_offset, self.sections_offset, name_rva) {
                let end = self.data[no..].iter().position(|&b| b == 0).unwrap_or(0);
                let name = String::from_utf8_lossy(&self.data[no..no + end]).to_ascii_lowercase();
                dll_name_rva.entry(name).or_insert(name_rva as u32);
            }
        }
        // layout: [desc table][INT pairs][IAT pairs][hint+func names][new dll names]
        let n = fresh.len();
        if n == 0 {
            // every pair already imported - nothing to extend
            return Ok(reused.iter().map(|r| r.unwrap_or(0)).collect());
        }
        let table_len = (n_desc + n + 1) * 20;
        let int_base = table_len;
        let iat_base = int_base + n * 2 * tsz;
        let names_base = iat_base + n * 2 * tsz;
        let mut cursor = names_base;
        let mut pair_name_off = Vec::with_capacity(n);
        let mut need_dll_names: Vec<(String, usize)> = Vec::new();
        for (dll, func) in &fresh {
            pair_name_off.push(cursor);
            cursor += 2 + func.len() + 1;
            let key = dll.to_ascii_lowercase();
            if !dll_name_rva.contains_key(&key) && !need_dll_names.iter().any(|(d, _)| *d == key) {
                need_dll_names.push((key, cursor));
                cursor += dll.len() + 1;
            }
        }
        let total = cursor;
        let imp_sec = {
            let coff2 = self.pe_offset + 4;
            let nsec2 = u16::from_le_bytes([self.data[coff2 + 2], self.data[coff2 + 3]]) as usize;
            let mut host = None;
            for i in 0..nsec2 {
                let b = self.sections_offset + i * 40;
                let vs2 = u32::from_le_bytes(self.data[b + 8..b + 12].try_into().unwrap()) as usize;
                let va2 = u32::from_le_bytes(self.data[b + 12..b + 16].try_into().unwrap()) as usize;
                let rs2 = u32::from_le_bytes(self.data[b + 16..b + 20].try_into().unwrap()) as usize;
                let rp2 = u32::from_le_bytes(self.data[b + 20..b + 24].try_into().unwrap()) as usize;
                if va2 <= imp_rva && imp_rva < va2 + vs2.max(rs2) {
                    host = Some((i, va2, vs2, rs2, rp2));
                    break;
                }
            }
            host.ok_or_else(|| anyhow::anyhow!("import section not found"))?
        };
        let (_si, sec_va, sec_vs, sec_rs, sec_rp) = imp_sec;
        if sec_rs < sec_vs { anyhow::bail!("import section has no raw slack") }
        let slack_len = sec_rs.saturating_sub(sec_vs);
        let slack_usable = slack_len >= total
            && self.data[sec_rp + sec_vs..sec_rp + sec_vs + total].iter().all(|&b| b == 0);
        let (tab_off, tab_rva) = if slack_usable {
            (sec_rp + sec_vs, (sec_va + sec_vs) as u32)
        } else {
            let rva = self.add_section("injimp", vec![0u8; total], 0xC000_0040)?;
            let off = (|| {
                let coff2 = self.pe_offset + 4;
                let nsec2 = u16::from_le_bytes([self.data[coff2 + 2], self.data[coff2 + 3]]) as usize;
                for i in 0..nsec2 {
                    let b = self.sections_offset + i * 40;
                    let va2 = u32::from_le_bytes(self.data[b + 12..b + 16].try_into().unwrap()) as usize;
                    if va2 == rva as usize {
                        return Some(u32::from_le_bytes(self.data[b + 20..b + 24].try_into().unwrap()) as usize);
                    }
                }
                None
            })().ok_or_else(|| anyhow::anyhow!("new import section not mapped"))?;
            (off, rva)
        };
        let int_rva0 = tab_rva + int_base as u32;
        let iat_rva0 = tab_rva + iat_base as u32;
        let names_rva0 = tab_rva + names_base as u32;
        // add_section above may have grown the header table past SizeOfHeaders
        // and shifted every section's raw data (observed: 16th section on
        // ffmpeg.exe shifts by 0x200). Re-map d0 AFTER that shift so we copy
        // the real descriptor table, not the previous section's tail.
        let d0_now = map_off(&self.data, self.pe_offset, self.sections_offset, imp_rva)
            .ok_or_else(|| anyhow::anyhow!("import dir unmapped after section add"))?;
        let mut tab: Vec<u8> = Vec::with_capacity(total);
        tab.extend_from_slice(&self.data[d0_now..d0_now + n_desc * 20]); // existing descriptors verbatim
        for (k, (dll, _func)) in fresh.iter().enumerate() {
            let int_rva = int_rva0 + (k * 2 * tsz) as u32;
            let iat_rva = iat_rva0 + (k * 2 * tsz) as u32;
            let key = dll.to_ascii_lowercase();
            let name_rva = dll_name_rva.get(&key).copied().unwrap_or_else(|| {
                need_dll_names.iter().find(|(d, _)| *d == key)
                    .map(|(_, off)| names_rva0 + (*off - names_base) as u32)
                    .unwrap_or(names_rva0)
            });
            tab.extend_from_slice(&int_rva.to_le_bytes());
            tab.extend_from_slice(&[0u8; 8]);
            tab.extend_from_slice(&name_rva.to_le_bytes());
            tab.extend_from_slice(&iat_rva.to_le_bytes());
        }
        tab.extend_from_slice(&[0u8; 20]); // new table terminator
        for (k, (_dll, _func)) in fresh.iter().enumerate() {
            let name_rva = names_rva0 + (pair_name_off[k] - names_base) as u32;
            if is64 {
                tab.extend_from_slice(&(name_rva as u64).to_le_bytes());
                tab.extend_from_slice(&[0u8; 8]);
            } else {
                tab.extend_from_slice(&name_rva.to_le_bytes());
                tab.extend_from_slice(&[0u8; 4]);
            }
        }
        for (k, (_dll, _func)) in fresh.iter().enumerate() {
            let name_rva = names_rva0 + (pair_name_off[k] - names_base) as u32;
            if is64 {
                tab.extend_from_slice(&(name_rva as u64).to_le_bytes());
                tab.extend_from_slice(&[0u8; 8]);
            } else {
                tab.extend_from_slice(&name_rva.to_le_bytes());
                tab.extend_from_slice(&[0u8; 4]);
            }
        }
        // Names region: place every entry at its ABSOLUTE assigned offset.
        // (The offset pass interleaves new DLL names right after the first
        // pair that needs them; emission must match that layout exactly - an
        // order-based emission shifted every later name and produced empty /
        // truncated DLL names, i.e. STATUS_DLL_NOT_FOUND at startup.)
        tab.resize(total, 0);
        for (k, (_dll, func)) in fresh.iter().enumerate() {
            let at = pair_name_off[k];
            tab[at..at + 2].copy_from_slice(&[0, 0]);
            tab[at + 2..at + 2 + func.len()].copy_from_slice(func.as_bytes());
        }
        for (dll, off) in &need_dll_names {
            tab[*off..*off + dll.len()].copy_from_slice(dll.as_bytes());
        }
        if tab.len() != total {
            anyhow::bail!("import table layout mismatch {} != {}", tab.len(), total);
        }
        self.data[tab_off..tab_off + total].copy_from_slice(&tab);
        if slack_usable {
            let b = self.sections_offset + imp_sec.0 * 40;
            let ch = u32::from_le_bytes(self.data[b + 36..b + 40].try_into().unwrap());
            self.data[b + 36..b + 40].copy_from_slice(&(ch | 0x8000_0000).to_le_bytes());
        }
        self.data[dd + 8..dd + 12].copy_from_slice(&tab_rva.to_le_bytes());
        self.data[dd + 12..dd + 16].copy_from_slice(&(total as u32).to_le_bytes());
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            eprintln!("[dbg] ensure_imports: imp_rva={imp_rva:#x} d0={d0_now:#x} n_desc={n_desc} fresh={n} slack={slack_usable} tab_rva={tab_rva:#x} total={total}");
        }
        let fresh_slots: Vec<u32> = (0..n).map(|k| iat_rva0 + (k * 2 * tsz) as u32).collect();
        for (pos, &fi) in fresh_idx.iter().enumerate() {
            reused[fi] = Some(fresh_slots[pos]);
        }
        Ok(reused.iter().map(|r| r.unwrap_or(0)).collect())
    }

    /// Get the image base address
    pub fn get_image_base(&self) -> Result<u64> {
        let optional_header_offset = self.pe_offset + 4 + 20;

        // Check if PE32+ (64-bit)
        let magic = u16::from_le_bytes([
            self.data[optional_header_offset],
            self.data[optional_header_offset + 1],
        ]);

        if magic == 0x20B { // PE32+ (64-bit)
            let base_offset = optional_header_offset + 24;
            if base_offset + 8 > self.data.len() {
                anyhow::bail!("Invalid optional header");
            }
            Ok(u64::from_le_bytes([
                self.data[base_offset],
                self.data[base_offset + 1],
                self.data[base_offset + 2],
                self.data[base_offset + 3],
                self.data[base_offset + 4],
                self.data[base_offset + 5],
                self.data[base_offset + 6],
                self.data[base_offset + 7],
            ]))
        } else { // PE32 (32-bit)
            let base_offset = optional_header_offset + 28;
            if base_offset + 4 > self.data.len() {
                anyhow::bail!("Invalid optional header");
            }
            Ok(u32::from_le_bytes([
                self.data[base_offset],
                self.data[base_offset + 1],
                self.data[base_offset + 2],
                self.data[base_offset + 3],
            ]) as u64)
        }
    }

    /// Update TLS directory entry in Optional Header data directories
    pub fn set_tls_directory(&mut self, tls_rva: u32, tls_size: u32) -> Result<()> {
        let optional_header_offset = self.pe_offset + 4 + 20;

        // Check PE32+ (64-bit)
        let magic = u16::from_le_bytes([
            self.data[optional_header_offset],
            self.data[optional_header_offset + 1],
        ]);

        if magic != 0x20B {
            anyhow::bail!("TLS directory only supported for PE32+ (64-bit)");
        }

        // Data directories start at offset 112 in PE32+ optional header
        // TLS directory is index 9
        let data_dir_offset = optional_header_offset + 112;
        let tls_dir_entry = data_dir_offset + (9 * 8); // Each entry is 8 bytes (RVA + Size)

        if tls_dir_entry + 8 > self.data.len() {
            anyhow::bail!("Invalid optional header size");
        }

        // Write TLS directory RVA and size
        self.data[tls_dir_entry..tls_dir_entry + 4]
            .copy_from_slice(&tls_rva.to_le_bytes());
        self.data[tls_dir_entry + 4..tls_dir_entry + 8]
            .copy_from_slice(&tls_size.to_le_bytes());

        Ok(())
    }

    pub fn write(mut self) -> Vec<u8> {
        if !self.pending_cfg.is_empty() {
            let targets = std::mem::take(&mut self.pending_cfg);
            // best effort: CFG-less images silently skip
            let _ = self.add_cfg_targets(&targets);
        }
        self.data
    }
}

fn align_to(value: usize, alignment: usize) -> usize {
    (value + alignment - 1) / alignment * alignment
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_alignment() {
        assert_eq!(align_to(100, 512), 512);
        assert_eq!(align_to(512, 512), 512);
        assert_eq!(align_to(513, 512), 1024);
    }
}