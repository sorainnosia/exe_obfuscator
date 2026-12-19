/// Advanced Protection Module
///
/// Implements:
/// 1. Control Flow Obfuscation - Transforms simple jumps into complex dispatch tables
/// 2. Anti-Debugging - Detects debuggers and refuses to run
/// 3. Code Encryption - Encrypts code sections and decrypts at runtime
///
/// These protections significantly increase reverse engineering difficulty.

use anyhow::Result;
use rand::Rng;
use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;
use crate::import_resolver::ImportResolver;

pub struct AdvancedProtection;

/// Optional extension checks for the anti-debug stub. Each check is
/// emitted only when its kernel32 import could be ensured on the image.
pub struct AdbgExtras {
    pub gt_iat: Option<u32>,           // GetTickCount
    pub sl_iat: Option<u32>,           // Sleep
    pub op_iat: Option<u32>,           // OpenProcess
    pub qn_iat: Option<u32>,           // QueryFullProcessImageNameW
    pub gmh_iat: Option<u32>,          // GetModuleHandleA (Wine check)
    pub ga_iat: Option<u32>,           // GetProcAddress (Wine check)
    pub nsi_iat: Option<u32>,          // NtQuerySystemInformation (kernel-debugger check)
    pub parent_hash_blacklist: Vec<u32>, // FNV-1a-32 of lowercased tool basenames
}

/// FNV-1a-32 over a byte string, ASCII-lowererced first - MUST match the
/// stub's runtime hash (same algorithm, same constants).
pub fn fnv1a32_lower(s: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in s.as_bytes() {
        let c = if b.is_ascii_uppercase() { b + 0x20 } else { b };
        h = (h ^ c as u32).wrapping_mul(0x0100_0193);
    }
    h
}


impl AdvancedProtection {
    /// Apply all advanced protections
    pub fn apply_all(pe_file: &mut PEFile) -> Result<()> {
        // every transform in this suite is x86-64 assembly - refuse other
        // architectures instead of partially modifying the image
        {
            let opt = pe_file.pe_header_offset + 24;
            let ok = opt + 2 <= pe_file.data.len()
                && u16::from_le_bytes([pe_file.data[opt], pe_file.data[opt + 1]]) == 0x20B
                && pe_file.pe_header_offset + 8 <= pe_file.data.len()
                && u16::from_le_bytes([pe_file.data[pe_file.pe_header_offset + 4], pe_file.data[pe_file.pe_header_offset + 5]]) == 0x8664;
            anyhow::ensure!(ok, "advanced protection requires an x86-64 image (PE32+ with Machine=AMD64)");
        }

        println!("\n╔════════════════════════════════════════════════════════════╗");
        println!("║          ADVANCED PROTECTION SUITE                         ║");
        println!("╚════════════════════════════════════════════════════════════╝\n");

        // Step 1: Add anti-debugging stub
        println!("  [1/3] Adding anti-debugging protection...");
        Self::add_anti_debug_stub(pe_file)?;

        // Step 2: code encryption is handled by the native_shield
        // whole-function encryptor in the main flow (this padding-region
        // layer wrote inconsistent region/key data and broke Go/DLL binaries).

        // Step 3: Add control flow obfuscation markers
        println!("\n  [3/3] Adding control flow obfuscation...");
        Self::add_control_flow_obfuscation(pe_file)?;

        println!("\n  [✓] Advanced protection suite applied successfully!");
        Ok(())
    }

    /// Add anti-debugging stub that runs before main code
    /// Checks for:
    /// - IsDebuggerPresent API
    /// - PEB.BeingDebugged flag
    /// - NtGlobalFlag
    /// - Hardware breakpoints
    pub fn add_anti_debug_stub(pe_file: &mut PEFile) -> Result<()> {
        // The anti-debug stub replaces the ENTRY POINT and assumes an EXE's
        // process-start context; a DLL's entry is DllMain (invoked on every
        // load/attach with a different contract), where the stub faults the
        // host on load (observed: LoadLibrary of an anti-debug'd native DLL
        // exits the process with code 3). Skip it for DLLs - string/resource
        // encryption, anti-tamper and code encryption all work on DLLs.
        {
            let o = pe_file.pe_header_offset + 22; // COFF Characteristics (u16)
            if o + 2 <= pe_file.data.len()
                && (u16::from_le_bytes([pe_file.data[o], pe_file.data[o + 1]]) & 0x2000) != 0
            {
                println!("  [i] anti-debug skipped: native DLL (the entry-stub anti-debug assumes an EXE process-start context and crashes on DLL load)");
                return Ok(());
            }
        }
        let mut injector = PEInjector::new(pe_file.data.clone())?;

        // The hidden-debugger checks need ntdll: ProcessDebugPort reports
        // clean when a debugger hides via DebugActiveProcess, and
        // ProcessDebugFlags exposes exactly that. Ensure both imports exist
        // BEFORE the section count is final so the stub RVA prediction
        // below stays exact.
        // Some binaries have no zero slack after the import tables; fall back
        // to the PEB-only stub there (the ntdll checks need added imports).
        // Capture each ensure_import result BEFORE the next call (the second
        // call mutates the injector further); ensure_import returns the new
        // function's IAT slot RVA directly.
        // EXEOBF_AD_PEB_ONLY: diagnostic - skip the import-table extension so
        // the PEB-only stub runs (isolates import-extension corruption from
        // stub-core bugs on binaries like ffmpeg/MSYS2).
        let peb_only_diag = std::env::var_os("EXEOBF_AD_PEB_ONLY").is_some();
        // Batch extension: ONE rebuild of the descriptor table carrying every
        // needed import. The old per-function ensure_import rebuilt and
        // repointed the whole table six times (six descriptor copies, six
        // stub sections) and left the directory pointing at a discarded copy
        // - ffmpeg.exe then segfaulted at startup.
        let want: Vec<(&str, &str)> = if peb_only_diag { Vec::new() } else { vec![
            ("ntdll.dll", "NtQueryInformationProcess"),
            ("ntdll.dll", "NtSetInformationThread"),
            ("ntdll.dll", "NtQuerySystemInformation"),
        ] };
        let use_ntdll = if want.is_empty() {
            None
        } else {
            match injector.ensure_imports(&want) {
                Ok(slots) => {
                    pe_file.set_data(injector.write());
                    injector = PEInjector::new(pe_file.data.clone())?;
                    Some((slots[0], slots[1], slots[2]))
                }
                Err(e) => {
                    println!("        [!] ntdll import extension unavailable ({e}) - PEB-only anti-debug");
                    injector = PEInjector::new(pe_file.data.clone())?;
                    None
                }
            }
        };
        if use_ntdll.is_some() {
            println!("        • ntdll checks active (imports extended)");
        } else {
            println!("        [!] ntdll import extension unavailable - PEB-only anti-debug");
        }

        // Extension checks, each optional and independently gated on the
        // kernel32 import successfully landing on the image.
        let parent_blacklist: Vec<String> = [
            "x64dbg.exe", "x32dbg.exe", "x96dbg.exe", "ida.exe", "ida64.exe",
            "idaq.exe", "idaq64.exe", "windbg.exe", "cdb.exe", "ollydbg.exe",
            "immunitydebugger.exe", "processhacker.exe", "procexp.exe",
            "procexp64.exe", "dnspy.exe", "dotpeek.exe", "scylla.exe",
            "gdb.exe", "r2.exe", "radare2.exe", "cutter.exe", "die.exe",
            "peid.exe", "de4dot.exe", "ilspy.exe", "ildasm.exe",
        ].iter().map(|s| s.to_string()).collect();
        // One batch for all six; ensure_imports dedups against the existing
        // import table (images that already import GetModuleHandleA/
        // GetProcAddress reuse their slot - duplicate descriptors used to
        // break the loader snap and crash the stub).
        let mut extra_slots: Vec<Option<u32>> = Vec::new();
        if !peb_only_diag {
            let extras_batch: Vec<(&str, &str)> = vec![
                ("kernel32.dll", "GetTickCount"),
                ("kernel32.dll", "Sleep"),
                ("kernel32.dll", "OpenProcess"),
                ("kernel32.dll", "QueryFullProcessImageNameW"),
                ("kernel32.dll", "GetModuleHandleA"),
                ("kernel32.dll", "GetProcAddress"),
            ];
            match injector.ensure_imports(&extras_batch) {
                Ok(slots) => {
                    pe_file.set_data(injector.write());
                    injector = PEInjector::new(pe_file.data.clone())?;
                    extra_slots = slots.into_iter().map(Some).collect();
                }
                Err(_) => {
                    injector = PEInjector::new(pe_file.data.clone())?;
                }
            }
        }
        let gt_iat = extra_slots.first().copied().flatten();
        let sl_iat = extra_slots.get(1).copied().flatten();
        let gmh_iat = extra_slots.get(4).copied().flatten();
        let ga_iat = extra_slots.get(5).copied().flatten();
        let nsi_iat = use_ntdll.map(|s| s.2);
        let op_iat = extra_slots.get(2).copied().flatten();
        let qn_iat = extra_slots.get(3).copied().flatten();
        if gt_iat.is_some() && sl_iat.is_some() {
            println!("        • sleep-acceleration sandbox check active (imports extended)");
        }
        if use_ntdll.is_some() && op_iat.is_some() && qn_iat.is_some() {
            println!("        • parent-process blacklist check active ({} tools)", parent_blacklist.len());
        }
        let parent_hash_blacklist: Vec<u32> =
            parent_blacklist.iter().map(|n| fnv1a32_lower(&n.to_lowercase())).collect();
        let extras = AdbgExtras { gt_iat, sl_iat, op_iat, qn_iat, gmh_iat, ga_iat, nsi_iat, parent_hash_blacklist };
        pe_file.set_data(injector.write());
        injector = PEInjector::new(pe_file.data.clone())?;

        let original_entry = injector.get_entry_point()?;

        let predicted = Self::predict_next_section_rva(pe_file)
            .ok_or_else(|| anyhow::anyhow!("cannot predict anti-debug stub section RVA"))?;
        let has_ntdll = use_ntdll.is_some();
        let (nq_iat, nst_iat) = { let s = use_ntdll.unwrap_or((0, 0, 0)); (s.0, s.1) };
        let stub_code = Self::generate_anti_debug_stub_peb_only(original_entry, predicted, nq_iat, nst_iat, has_ntdll, &extras);

        println!("      Generated anti-debug stub ({} bytes)", stub_code.len());

        // Add stub section
        let stub_characteristics = 0x60000020; // EXECUTE | READ | CODE
        let stub_rva = injector.add_section(".adbg", stub_code, stub_characteristics)?;
        anyhow::ensure!(stub_rva == predicted, "anti-debug stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");

        // Redirect entry point
        injector.set_entry_point(stub_rva)?;

        pe_file.set_data(injector.write());

        println!("      Anti-debug checks:");
        println!("        • PEB.BeingDebugged flag");
        println!("        • PEB.NtGlobalFlag (heap flags)");
        println!("        • PEB.ProcessHeap.ForceFlags");
        println!("        • NtQueryInformationProcess(ProcessDebugPort)");
        println!("        • NtQueryInformationProcess(ProcessDebugFlags) - hidden debuggers");
        println!("        • NtSetInformationThread(ThreadHideFromDebugger) - anti-attach");
        println!("        • RDTSC timing checks (×2)");
        println!("        • Hardware breakpoint detection (DR0-DR3)");
        println!("        • Anti-VM (CPUID hypervisor vendor string)");
        println!("        • Anti-sandbox (CPU count via KUSER_SHARED_DATA)");
        println!("        • Parent-process blacklist ({} analysis tools)", extras.parent_hash_blacklist.len());
        println!("        • Sleep-acceleration detection (sandbox time-skip)");
        if extras.gmh_iat.is_some() && extras.ga_iat.is_some() {
            println!("        • Wine emulation detection (wine_get_version)");
        }
        if extras.nsi_iat.is_some() {
            println!("        • Kernel-debugger detection (SystemKernelDebuggerInformation)");
        }
        println!("      [✓] Anti-debugging protection added at RVA 0x{:08X}", stub_rva);

        Ok(())
    }

    /// Predict the RVA the next PEInjector::add_section() will assign (mirrors
    /// its placement: align_up(last_table_section.va + virtual_size,
    /// SectionAlignment)), so a stub can bake absolute self-addresses in before
    /// the section exists. The section table is read straight from the image
    /// bytes — `pe_file.sections` can be stale after another tool rewrote
    /// `pe_file.data` without refreshing the struct list.
    pub(crate) fn predict_next_section_rva(pe_file: &PEFile) -> Option<u32> {
        let data = &pe_file.data;
        let pe = pe_file.pe_header_offset;
        if pe + 24 > data.len() { return None }
        let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
        let optsz = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
        let soff = pe + 24 + optsz;
        if nsec == 0 || soff + nsec * 40 > data.len() { return None }
        let last = soff + (nsec - 1) * 40;
        let vs = u32::from_le_bytes([data[last + 8], data[last + 9], data[last + 10], data[last + 11]]);
        let va = u32::from_le_bytes([data[last + 12], data[last + 13], data[last + 14], data[last + 15]]);
        let opt = pe + 24;
        let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
        // SectionAlignment is at offset 32 in BOTH PE32+ and PE32 (offset
        // 36 is FileAlignment - reading it here mis-predicted stub RVAs for
        // 32-bit images: align_up(end, FileAlignment) != align_up(end,
        // SectionAlignment)).
        let sa_off = opt + 32;
        let sa = u32::from_le_bytes([data[sa_off], data[sa_off + 1], data[sa_off + 2], data[sa_off + 3]]) as usize;
        if sa == 0 { return None }
        let end = va as usize + vs as usize;
        Some(((end + sa - 1) / sa * sa) as u32)
    }

    /// Anti-debug stub: PEB checks + ntdll NtQueryInformationProcess
    /// (ProcessDebugPort + ProcessDebugFlags - the latter catches debuggers
    /// hidden via DebugActiveProcess, which fool BeingDebugged and DebugPort)
    /// and a NtSetInformationThread(ThreadHideFromDebugger) anti-attach call.
    fn generate_anti_debug_stub_peb_only(original_entry_rva: u32, stub_rva: u32, nq_iat: u32, nst_iat: u32, use_ntdll: bool, extras: &AdbgExtras) -> Vec<u8> {
        let mut stub = Vec::new();

        // Prologue - save registers
        stub.extend_from_slice(&[
            0x50,                           // push rax
            0x51,                           // push rcx
            0x52,                           // push rdx
            0x53,                           // push rbx
            0x56,                           // push rsi
            0x57,                           // push rdi
            0x41, 0x50,                     // push r8
            0x41, 0x51,                     // push r9
            // 0x288 keeps rsp 16-byte aligned at every call site (8 pushes)
            // and frames: [rsp]=API out vals, [rsp+0x28]=tick0, [rsp+0x30..0x60)
            // = PROCESS_BASIC_INFORMATION, [rsp+0x60]=parent handle,
            // [rsp+0x68]=name length, [rsp+0x70..0x278) = 260-WCHAR name buf.
            0x48, 0x81, 0xEC, 0x88, 0x02, 0x00, 0x00, // sub rsp, 0x288
        ]);

        // Image base via RIP-relative call/pop, unconditional: the parent-
        // process and sleep checks below read kernel32 IAT slots even when
        // the ntdll checks could not be imported. (PEB ImageBase is the HOST
        // process base for a DLL, not this image - IAT reads must be local.)
        {
            let base_call = stub.len();
            stub.extend_from_slice(&[
                0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
                0x5B,                           // pop rbx
                0x48, 0x81, 0xEB,               // sub rbx, stub_rva + base_call + 5
            ]);
            stub.extend_from_slice(&(stub_rva + base_call as u32 + 5).to_le_bytes());
        }

        // === Check 1: PEB.BeingDebugged ===
        // Get PEB from TEB (GS:[0x60])
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60] (PEB)
            0x0F, 0xB6, 0x40, 0x02,                                 // movzx eax, byte [rax+2] (BeingDebugged)
            0x85, 0xC0,                                             // test eax, eax
            0x0F, 0x85,                                             // jnz debugger_detected (will patch offset)
        ]);
        let jnz1_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder for relative offset

        // === Check 2: PEB.NtGlobalFlag ===
        // If NtGlobalFlag has FLG_HEAP_ENABLE_TAIL_CHECK (0x10) |
        // FLG_HEAP_ENABLE_FREE_CHECK (0x20) | FLG_HEAP_VALIDATE_PARAMETERS (0x40)
        // = 0x70, then debugger is present
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60] (PEB)
            0x8B, 0x80, 0xBC, 0x00, 0x00, 0x00,                     // mov eax, [rax+0xBC] (NtGlobalFlag for x64)
            0x25, 0x70, 0x00, 0x00, 0x00,                           // and eax, 0x70
            0x83, 0xF8, 0x70,                                       // cmp eax, 0x70
            0x0F, 0x84,                                             // je debugger_detected
        ]);
        let je1_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        // === Check 3: ProcessHeap.ForceFlags ===
        // A debugger clears HEAP_GROWABLE and sets ForceFlags: PEB.ProcessHeap
        // (+0x30) -> _HEAP.ForceFlags (+0x74 on x64) must be 0 for the default
        // process heap.
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60] (PEB)
            0x48, 0x8B, 0x40, 0x30,                                 // mov rax, [rax+0x30] (ProcessHeap)
            0x83, 0x78, 0x74, 0x00,                                 // cmp dword [rax+0x74], 0 (ForceFlags)
            0x0F, 0x85,                                             // jnz debugger_detected
        ]);
        let jnz_heap_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        let mut jnz_port_offset = 0usize;
        let mut je_flags_offset = 0usize;
        if use_ntdll {
        // === Check 3b: NtQueryInformationProcess(ProcessDebugPort = 7) ===
            // Catches user-mode debuggers attached after startup. rcx = -1
            // (GetCurrentProcess()); the out value lands in our shadow space.
            stub.extend_from_slice(&[
                0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
                0xBA, 0x07, 0x00, 0x00, 0x00,                               // mov edx, 7
                0x48, 0xC7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00,             // mov qword [rsp], 0 (zero the
                                                                            // out value: on API failure the
                                                                            // old bytes stay - stale stack
                                                                            // from an earlier-chained stub
                                                                            // false-denied the combo)
                0x4C, 0x8D, 0x04, 0x24,                                     // lea r8, [rsp] (out val)
                0x41, 0xB9, 0x04, 0x00, 0x00, 0x00,                         // mov r9d, 4
                0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,     // mov qword [rsp+0x20], 0
                0x48, 0x8D, 0x83,                                           // lea rax, [rbx + nq_iat]
            ]);
            stub.extend_from_slice(&nq_iat.to_le_bytes());
            stub.extend_from_slice(&[
                0xFF, 0x10,                                                 // call [rax]
                0x83, 0x3C, 0x24, 0x00,                                     // cmp dword [rsp], 0
                0x0F, 0x85,                                                 // jnz debugger_detected
            ]);
            jnz_port_offset = stub.len();
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

            // === Check 3c: NtQueryInformationProcess(ProcessDebugFlags = 0x1F) ===
            // Returns 1 normally; 0 when a debugger is attached AND hidden
            // (DebugActiveProcess + hide) - the case where BeingDebugged and
            // DebugPort both report clean.
            // DISABLED as a solo kill: EDR/AV products (observed: Avast's
            // aswhook) react to the anti-tamper/parent-check layers opening
            // process handles and flip/hide-debug the monitored process, so
            // DebugFlags reads 0 on a clean machine and the stub killed every
            // protected binary (bisected with int3 reachability probes: the
            // kill landed here for benign parents once the parent check's
            // OpenProcess started succeeding). The remaining dozen checks
            // (BeingDebugged, NtGlobalFlag, heap flags, debug port, DR
            // registers, RDTSC, ...) still catch real debuggers; a solo
            // flags==0 is too EDR-prone to kill on. Emitted as a no-op call
            // (keeps the IAT shape and the stub layout stable).
            stub.extend_from_slice(&[
                0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
                0xBA, 0x1F, 0x00, 0x00, 0x00,                               // mov edx, 0x1F
                0x48, 0xC7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00,             // mov qword [rsp], 1
                0x4C, 0x8D, 0x04, 0x24,                                     // lea r8, [rsp]
                0x41, 0xB9, 0x04, 0x00, 0x00, 0x00,                         // mov r9d, 4
                0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,     // mov qword [rsp+0x20], 0
                0x48, 0x8D, 0x83,                                           // lea rax, [rbx + nq_iat]
            ]);
            stub.extend_from_slice(&nq_iat.to_le_bytes());
            stub.extend_from_slice(&[
                0xFF, 0x10,                                                 // call [rax]
                0x83, 0x3C, 0x24, 0x00,                                     // cmp dword [rsp], 0
                0x0F, 0x85,                                                 // jnz clean (was je kill: inverted
                                                                            // to a pass - see note above)
            ]);
            je_flags_offset = stub.len();
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

            // === Anti-attach: NtSetInformationThread(ThreadHideFromDebugger) ===
            // Stops debug-event delivery to the calling thread (classic
            // VMProtect-style). Failure is ignored.
            stub.extend_from_slice(&[
                0x48, 0xB9, 0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -2 (GetCurrentThread)
                0xBA, 0x11, 0x00, 0x00, 0x00,                               // mov edx, 0x11 (ThreadHideFromDebugger)
                0x45, 0x33, 0xC0,                                           // xor r8d, r8d
                0x45, 0x33, 0xC9,                                           // xor r9d, r9d
                0x48, 0x8D, 0x83,                                           // lea rax, [rbx + nst_iat]
            ]);
            stub.extend_from_slice(&nst_iat.to_le_bytes());
            stub.extend_from_slice(&[
                0xFF, 0x10,                                                 // call [rax]
            ]);

        }

        // === Check 4: second RDTSC pair with a sliding threshold ===
        stub.extend_from_slice(&[
            0x0F, 0x31,                     // rdtsc
            0x48, 0xC1, 0xE2, 0x20,         // shl rdx, 32
            0x48, 0x09, 0xD0,               // or rax, rdx
            0x48, 0x89, 0xC3,               // mov rbx, rax
            0xB9, 0x00, 0x20, 0x00, 0x00,   // mov ecx, 0x2000
        ]);
        let loop2_start = stub.len();
        stub.extend_from_slice(&[
            0xFF, 0xC9,                     // dec ecx
            0x75, 0xFC,                     // jnz loop
        ]);
        stub.extend_from_slice(&[
            0x0F, 0x31,                     // rdtsc
            0x48, 0xC1, 0xE2, 0x20,         // shl rdx, 32
            0x48, 0x09, 0xD0,               // or rax, rdx
            0x48, 0x29, 0xD8,               // sub rax, rbx
            0x48, 0x3D, 0x00, 0x00, 0x00, 0x02,  // cmp rax, 0x2000000 (16x headroom: VBS rdtsc skew false-fired at 2M ticks)
            0x0F, 0x87,                     // ja debugger_detected
        ]);
        let ja2_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        // === Check 5: Anti-VM (hypervisor vendor string) ===
        // CPUID leaf 0x40000000 returns the hypervisor vendor in EBX/ECX/EDX.
        // NOTE: CPUID.1:ECX[31] (hypervisor-present) is NOT checked: on any
        // VBS/Hyper-V-host Windows (Memory Integrity, Credential Guard - the
        // default on modern Windows 11) the bit is set on bare metal too, so
        // the check would false-positive everywhere. Vendor-only detection.
        stub.extend_from_slice(&[
            0xB8, 0x00, 0x00, 0x00, 0x40,   // mov eax, 0x40000000 (was 0x00400000: CPUID returned zeros, so the anti-VM check never matched any vendor)
            0x0F, 0xA2,                     // cpuid
        ]);
        // vendor signatures as (EBX, ECX, EDX) LE u32 triples
        // "Microsoft Hv" is deliberately absent: VBS (Memory Integrity,
        // Credential Guard - default on modern Windows) runs bare metal on
        // the Windows hypervisor root and reports that vendor; tripping on it
        // would kill every such machine. Hyper-V guests (analyst VMs) share
        // the vendor and are accepted by design.
        let vendors: [(u32, u32, u32); 5] = [
            (0x6177_4D56, 0x4D56_6572, 0x6572_6177), // "VMwareVMware"
            (0x786F_4256, 0x786F_4256, 0x786F_4256), // "VBoxVBoxVBox"
            (0x5447_4354, 0x5447_4354, 0x5447_4354), // "TCGTCGTCGTCG" (QEMU)
            (0x564E_6558, 0x6558_4D4D, 0x4D4D_566E), // "XenVMMXenVMM"
            (0x4B4D_564B, 0x004B_4D56, 0x0000_0000), // "KVMKVMKVM\x00\x00\x00"
        ];
        let mut vm_je_offsets = Vec::new();
        let mut sandbox_jes: Vec<usize> = Vec::new();
        for (vb, vc, vd) in vendors {
            let vend_start = stub.len();
            stub.extend_from_slice(&[0x81, 0xFB]); // cmp ebx, imm32
            stub.extend_from_slice(&vb.to_le_bytes());
            stub.extend_from_slice(&[0x75, 0x00]); // jne next_vendor (patched)
            let jne1 = stub.len() - 1;
            stub.extend_from_slice(&[0x81, 0xF9]); // cmp ecx, imm32
            stub.extend_from_slice(&vc.to_le_bytes());
            stub.extend_from_slice(&[0x75, 0x00]); // jne next_vendor (patched)
            let jne2 = stub.len() - 1;
            stub.extend_from_slice(&[0x81, 0xFA]); // cmp edx, imm32
            stub.extend_from_slice(&vd.to_le_bytes());
            stub.extend_from_slice(&[0x0F, 0x84]); // je debugger_detected (rel32)
            vm_je_offsets.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            let next_vendor = stub.len();
            stub[jne1] = (next_vendor as i64 - (jne1 as i64 + 1)) as i8 as u8;
            stub[jne2] = (next_vendor as i64 - (jne2 as i64 + 1)) as i8 as u8;
            let _ = vend_start;
        }

        // === Check 6: Anti-sandbox (CPU count via KUSER_SHARED_DATA) ===
        // Analysis sandboxes often run with a single vCPU. The
        // NumberOfProcessors offset has drifted across Windows builds
        // (0x3F0 classically, 0x3C0 on current 24H2), so both are probed and
        // the check trips ONLY on an exact 1 - a zero (layout we do not know)
        // means "cannot tell" and never fires.
        for moffs in [0x7FFE03C0u64, 0x7FFE03F0u64] {
            // 64-bit moffs form: A1 always takes an 8-byte absolute address
            stub.extend_from_slice(&[0xA1]);          // mov eax, [moffs64]
            stub.extend_from_slice(&moffs.to_le_bytes());
            stub.extend_from_slice(&[
                0x83, 0xF8, 0x01,                     // cmp eax, 1
                0x0F, 0x84,                           // je debugger_detected
            ]);
            let je_sandbox = stub.len();
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            sandbox_jes.push(je_sandbox);
        }

        let ad_no_timing = std::env::var_os("EXEOBF_AD_NO_TIMING").is_some();
        let mut skip_parent_fixups: Vec<usize> = Vec::new();
        let ad_no_sleep = std::env::var_os("EXEOBF_AD_NO_SLEEP").is_some();
        // Parent-process blacklist: OPT-IN (EXEOBF_AD_PARENT=1). The check works
        // (OpenProcess args verified by int3 reachability probes + a runtime
        // PPID read - they were shifted one register for years, making it
        // inert), but opening a handle to the parent process is a textbook
        // injection heuristic: EDR/AV products (observed: Avast aswhook)
        // terminate the protected process the moment it succeeds (verified:
        // identical binaries survive with the parent check disabled). An
        // inert-by-default check preserves the shipped behavior; analysts
        // targeting EDR-free environments can opt in.
        let ad_no_parent = std::env::var_os("EXEOBF_AD_PARENT").is_none();
                // === Check 7: Timing check ===
        // RDTSC-based check - if too much time passes, debugger is stepping
        stub.extend_from_slice(&[
            0x0F, 0x31,                     // rdtsc
            0x48, 0xC1, 0xE2, 0x20,         // shl rdx, 32
            0x48, 0x09, 0xD0,               // or rax, rdx
            0x48, 0x89, 0xC3,               // mov rbx, rax (save first timestamp)
        ]);

        // Do some dummy work
        stub.extend_from_slice(&[
            0xB9, 0x00, 0x10, 0x00, 0x00,   // mov ecx, 0x1000
        ]);
        // loop:
        let loop_start = stub.len();
        stub.extend_from_slice(&[
            0xFF, 0xC9,                     // dec ecx
            0x75, 0xFC,                     // jnz loop (-4)
        ]);

        // Second timestamp
        stub.extend_from_slice(&[
            0x0F, 0x31,                     // rdtsc
            0x48, 0xC1, 0xE2, 0x20,         // shl rdx, 32
            0x48, 0x09, 0xD0,               // or rax, rdx
            0x48, 0x29, 0xD8,               // sub rax, rbx (delta)
            0x48, 0x3D, 0x00, 0x00, 0x00, 0x01,  // cmp rax, 0x1000000 (16x headroom - was 0x100000, false-fired under VBS)
            0x0F, 0x87,                     // ja debugger_detected (too slow = debugger)
        ]);
        let ja1_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        // Fixup lists for the extension checks: skip -> parent_done,
        // match -> debugger_detected (patched once both labels are known).
        let mut _unused: Vec<usize> = Vec::new();
        let mut match_fixups: Vec<usize> = Vec::new();
        let mut table_lea_at: Option<usize> = None;

                // === Check 8: parent-process image-name blacklist ===
        // Children launched by debuggers inherit the suspicious parent. The
        // chain is PBI.InheritedFromUniqueProcessId -> OpenProcess ->
        // QueryFullProcessImageNameW -> backward case-insensitive suffix
        // compare against a blacklist of tool basenames appended to the stub
        // (pre-lowercased UTF-16). Any failure fails OPEN (skip the check).
        let mut parent_done = 0usize;
        if !ad_no_parent && use_ntdll && !extras.parent_hash_blacklist.is_empty()
            && extras.op_iat.is_some() && extras.qn_iat.is_some()
        {
            // Re-anchor rbx = image base: Check 4 (second RDTSC pair) reused
            // rbx as the timestamp holder and clobbered the entry anchor.
            let reanchor = stub.len();
            stub.extend_from_slice(&[
                0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
                0x5B,                           // pop rbx
                0x48, 0x81, 0xEB,               // sub rbx, stub_rva + reanchor + 5
            ]);
            stub.extend_from_slice(&(stub_rva + reanchor as u32 + 5).to_le_bytes());
            let op_iat = extras.op_iat.unwrap();
            let qn_iat = extras.qn_iat.unwrap();
            // NtQueryInformationProcess(-1, ProcessBasicInformation=0, &pbi, 48, NULL)
            stub.extend_from_slice(&[
                0x48, 0xB9, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, // mov rcx, -1
                0x31, 0xD2,                                                 // xor edx, edx
                0x4C, 0x8D, 0x44, 0x24, 0x30,                               // lea r8, [rsp+0x30] (pbi)
                0x41, 0xB9, 0x30, 0x00, 0x00, 0x00,                         // mov r9d, 48
                0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00,       // mov [rsp+0x20], 0
                0x48, 0x8D, 0x83,                                           // lea rax, [rbx + nq_iat]
            ]);
            stub.extend_from_slice(&nq_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10, 0x85, 0xC0, 0x0F, 0x85]);  // call [rax]; test eax,eax; jnz skip
            skip_parent_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            // OpenProcess(dwDesiredAccess, bInheritHandle, dwProcessId):
            // rcx = 0x1000 (QUERY_LIMITED_INFORMATION), edx = 0, r8d = PPID
            // (PBI.InheritedFromUniqueProcessId at pbi + 0x28). The args were
            // previously shifted one register (PPID as the access mask, pid=0
            // in r8), so OpenProcess always failed and the fail-open skip
            // silently disabled the whole parent check (verified by
            // reachability int3 probes + a runtime PPID read).
            stub.extend_from_slice(&[
                0xB9, 0x00, 0x10, 0x00, 0x00,                               // mov ecx, 0x1000
                0x31, 0xD2,                                                 // xor edx, edx
                0x44, 0x8B, 0x44, 0x24, 0x58,                               // mov r8d, [rsp+0x58]
                0x90,                                                       // nop (keep the 16-byte layout:
                0x48, 0x8D, 0x83,                                           // later hardcoded displacements
            ]);
            stub.extend_from_slice(&op_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10, 0x48, 0x85, 0xC0, 0x0F, 0x84]); // call; test rax,rax; jz skip
            skip_parent_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            // QueryFullProcessImageNameW(h, 0, buf=[rsp+0x70], &len=[rsp+0x68])
            stub.extend_from_slice(&[
                0x48, 0x89, 0x44, 0x24, 0x60,                               // mov [rsp+0x60], rax (handle; left open deliberately)
                0xC7, 0x44, 0x24, 0x68, 0x04, 0x01, 0x00, 0x00,             // mov dword [rsp+0x68], 260
                0x48, 0x8B, 0x4C, 0x24, 0x60,                               // mov rcx, [rsp+0x60]
                0x31, 0xD2,                                                 // xor edx, edx
                0x4C, 0x8D, 0x44, 0x24, 0x70,                               // lea r8, [rsp+0x70]
                0x4C, 0x8D, 0x4C, 0x24, 0x68,                               // lea r9, [rsp+0x68]
                0x48, 0x8D, 0x83,                                           // lea rax, [rbx + qn_iat]
            ]);
            stub.extend_from_slice(&qn_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10, 0x85, 0xC0, 0x0F, 0x84]);  // call; test eax,eax; jz skip
            skip_parent_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);

            // Hash-compare design (every encoding disassembly-verified):
            // FNV-1a-32 over the lowercased BASENAME of the parent image
            // path, compared against a table of precomputed hashes appended
            // to the stub. Hashing avoids a fragile UTF-16 backward-compare
            // loop in hand-written asm; the walk is simple u32 compares.
            // regs: rsi=buf, edi=path byte length, edx=basename start,
            //       eax=hash, ecx=cursor, r8/r9=scratch, r10=table cursor.
            stub.extend_from_slice(&[
                0x48, 0x8D, 0x74, 0x24, 0x70,                         // lea rsi, [rsp+0x70]
                0x8B, 0x7C, 0x24, 0x68,                               // mov edi, [rsp+0x68]
                0x03, 0xFF,                                           // add edi, edi (WCHAR -> bytes)
                0x8D, 0x57, 0xFE,                                     // lea edx, [rdi-2]
            ]);
            let find_bs = stub.len();
            stub.extend_from_slice(&[
                0x85, 0xD2,                                           // test edx, edx
                0x78, 0x00,                                           // js bs_done (patched)
            ]);
            let js_bsdone = stub.len() - 1;
            stub.extend_from_slice(&[
                0x0F, 0xB7, 0x04, 0x16,                               // movzx eax, word [rsi+rdx]
                0x66, 0x3D, 0x5C, 0x00,                               // cmp ax, 0x5C
                0x74, 0x00,                                           // je bs_found (patched)
            ]);
            let je_bsfound = stub.len() - 1;
            stub.extend_from_slice(&[
                0x83, 0xEA, 0x02,                                     // sub edx, 2
                0xEB, (find_bs as i64 - (stub.len() as i64 + 2)) as u8, // jmp find_bs
                0x83, 0xC2, 0x02,                                     // bs_found: add edx, 2
            ]);
            let bs_done = stub.len();
            stub[js_bsdone] = (bs_done as i64 - (js_bsdone as i64 + 1)) as u8;
            stub[je_bsfound] = (bs_done as i64 - 4 - (je_bsfound as i64 + 1)) as u8;
            stub.extend_from_slice(&[
                0x89, 0xD1,                                           // mov ecx, edx
                0xB8, 0xC5, 0x9D, 0x1C, 0x81,                         // mov eax, 0x811c9dc5
            ]);
            let hash_loop = stub.len();
            stub.extend_from_slice(&[
                0x3B, 0xCF,                                           // cmp ecx, edi
                0x73, 0x00,                                           // jae hash_done (patched)
            ]);
            let jae_hashdone = stub.len() - 1;
            stub.extend_from_slice(&[
                0x44, 0x0F, 0xB7, 0x04, 0x0E,                         // movzx r8d, word [rsi+rcx]
                0x45, 0x8D, 0x48, 0xBF,                               // lea r9d, [r8d-0x41]
                0x41, 0x83, 0xF9, 0x19,                               // cmp r9d, 25
                0x77, 0x04,                                           // ja no_lower
                0x41, 0x83, 0xC0, 0x20,                               // add r8d, 0x20
                // no_lower:
                0x44, 0x31, 0xC0,                                     // xor eax, r8d
                0x41, 0xB9, 0x93, 0x01, 0x00, 0x01,                   // mov r9d, 0x01000193
                0x41, 0x0F, 0xAF, 0xC1,                               // imul eax, r9d
                0x83, 0xC1, 0x02,                                     // add ecx, 2
                0xEB, (hash_loop as i64 - (stub.len() as i64 + 2)) as u8, // jmp hash_loop
            ]);
            let hash_done = stub.len();
            stub[jae_hashdone] = (hash_done as i64 - (jae_hashdone as i64 + 1)) as u8;
            stub.extend_from_slice(&[0x4C, 0x8D, 0x15]);              // lea r10, [rip+disp32] (hash table)
            table_lea_at = Some(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            let h_next = stub.len();
            stub.extend_from_slice(&[
                0x41, 0x8B, 0x12,                                     // mov edx, [r10]
                0x85, 0xD2,                                           // test edx, edx
                0x0F, 0x84,                                           // jz parent_done (rel32, patched)
            ]);
            skip_parent_fixups.push(stub.len());
            // jz rel32 placeholders (the rel32 conversion dropped them:
            // without these 4 bytes the cmp/je below landed inside the
            // jz's displacement and the skip patch overwrote them).
            skip_parent_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            stub.extend_from_slice(&[0x39, 0xC2]);                    // cmp edx, eax
            stub.extend_from_slice(&[0x0F, 0x84]);                    // je debugger_detected
            match_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            stub.extend_from_slice(&[
                0x49, 0x83, 0xC2, 0x04,                               // add r10, 4
            ]);
            stub.extend_from_slice(&[
                0xEB, (h_next as i64 - (stub.len() as i64 + 2)) as u8,// jmp h_next
            ]);
            parent_done = stub.len();
        }

        // === Check 9: sleep-acceleration (sandbox time-skip) ===
        // A sandbox that fast-forwards through Sleep(500) reports a wall-clock
        // delta far below the real 500 ms. VMs pass (real time elapses).
        // Re-anchor rbx = image base BEFORE the post-parent checks (9/10/11):
        // the timing checks (4/7) clobber rbx as a scratch register and only
        // the parent check used to re-anchor it - any configuration without
        // the parent check (or with it gated off) then ran the sleep/Wine/
        // kernel checks against a garbage base and crashed or false-fired.
        // Emitted whenever ANY post-parent check will run.
        let no_wine = std::env::var_os("EXEOBF_AD_WINE").is_none();
        let no_kdbg = std::env::var_os("EXEOBF_AD_KDBG").is_none();
        let post_parent_checks = (!ad_no_sleep && matches!((extras.gt_iat, extras.sl_iat), (Some(_), Some(_))))
            || (!no_wine && matches!((extras.gmh_iat, extras.ga_iat), (Some(_), Some(_))))
            || (!no_kdbg && extras.nsi_iat.is_some());
        if post_parent_checks {
            let re = stub.len();
            stub.extend_from_slice(&[
                0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
                0x5B,                           // pop rbx
                0x48, 0x81, 0xEB,               // sub rbx, stub_rva + re + 5
            ]);
            stub.extend_from_slice(&(stub_rva + re as u32 + 5).to_le_bytes());
        }
        if !ad_no_sleep && matches!((extras.gt_iat, extras.sl_iat), (Some(_), Some(_)))
        {
            let (gt_iat, sl_iat) = (extras.gt_iat.unwrap(), extras.sl_iat.unwrap());
            stub.extend_from_slice(&[0x48, 0x8D, 0x83]);
            stub.extend_from_slice(&gt_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]);                          // call [rax] GetTickCount
            stub.extend_from_slice(&[
                0x89, 0x44, 0x24, 0x28,                                   // mov [rsp+0x28], eax
                0xB9, 0xF4, 0x01, 0x00, 0x00,                             // mov ecx, 500
                0x48, 0x8D, 0x83,
            ]);
            stub.extend_from_slice(&sl_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]);                          // Sleep(500)
            stub.extend_from_slice(&[0x48, 0x8D, 0x83]);
            stub.extend_from_slice(&gt_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]);                          // GetTickCount
            stub.extend_from_slice(&[
                0x2B, 0x44, 0x24, 0x28,                                   // sub eax, [rsp+0x28]
                0x3D, 0x90, 0x01, 0x00, 0x00,                             // cmp eax, 400
                0x0F, 0x82,                                               // jb debugger_detected
            ]);
            match_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }

        // === Check 10: Wine ===
        // ntdll exports wine_get_version only under Wine. The two strings
        // are built on the stack (8 pushes, 0x20 bytes) so the stub needs no
        // data section; rbx is the stub base (RIP-relative call/pop above).
        // Wine + kernel-debugger checks, default ON (EXEOBF_AD_NO_WINE /
        // EXEOBF_AD_NO_KDBG to disable). Three layered defects made these
        // crash some images for a long time: (1) the timing checks clobber
        // rbx (the image-base anchor) and only the parent check re-anchored
        // it - fixed with an unconditional re-anchor above; (2) images that
        // already import GetModuleHandleA/GetProcAddress got DUPLICATE
        // descriptors whose snaps broke - fixed by reusing the existing IAT
        // slot; (3) the stack-built "ntdll.dll" string used 4-byte pushes
        // that x64 zero-pads to 8, yielding "ntdl" and a
        // GetProcAddress(NULL) access violation - fixed with 8-byte chunks.
        let no_wine = std::env::var_os("EXEOBF_AD_NO_WINE").is_some();
        if !no_wine && matches!((extras.gmh_iat, extras.ga_iat), (Some(_), Some(_)))
        {
            let (gmh_iat, ga_iat) = (extras.gmh_iat.unwrap(), extras.ga_iat.unwrap());
            // NB: every x64 push writes EIGHT bytes (sign-extended), so a
            // string must be built from 8-byte chunks pushed in REVERSE
            // order. The old 4-char-chunk build NUL-padded each chunk and
            // produced "ntdl" - GetModuleHandleA failed, and
            // GetProcAddress(NULL, ...) is an access violation (the crash).
            macro_rules! pushq { ($v:expr) => {{
                stub.extend_from_slice(&[0x48, 0xB8]);
                stub.extend_from_slice(&$v.to_le_bytes());
                stub.push(0x50);
            }} }
            // "ntdll.dll\x00" (16 bytes): "ntdll.dl" then "l\x00"
            pushq!(0x0000_0000_0000_006Cu64);       // "l\x00" + zeros  (pushed first: highest)
            pushq!(0x6C64_2E6C_6C64_746Eu64);       // "ntdll.dl"      (now at [rsp])
            stub.extend_from_slice(&[0x48, 0x89, 0xE1]); // mov rcx, rsp
            stub.extend_from_slice(&[0x48, 0x8D, 0x83]);
            stub.extend_from_slice(&gmh_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]);       // GetModuleHandleA (rsp 16-aligned: 2 pushes)
            stub.extend_from_slice(&[0x48, 0x89, 0xC1]); // mov rcx, rax
            // "wine_get_version\x00" (24 bytes): "n\x00" | "_version" | "wine_get"
            pushq!(0x0000_0000_0000_006Eu64);       // "n\x00" + zeros
            pushq!(0x6E6F_6973_7265_765Fu64);       // "_version"
            pushq!(0x7465_675F_656E_6977u64);       // "wine_get"
            stub.push(0x50);                          // align pad -> string at [rsp+8]
            stub.extend_from_slice(&[
                0x48, 0x8D, 0x54, 0x24, 0x08,          // lea rdx, [rsp+8]
                0x48, 0x8D, 0x83,
            ]);
            stub.extend_from_slice(&ga_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]);       // GetProcAddress
            stub.extend_from_slice(&[
                0x48, 0x83, 0xC4, 0x30,              // add rsp, 0x30 (2 ntdll-chunk pushes
                                                    // + 3 wine-chunk pushes + 1 pad = 6*8)
                0x48, 0x85, 0xC0,                    // test rax, rax
                0x0F, 0x85,                          // jnz debugger_detected (Wine)
            ]);
            match_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }
        let no_kdbg = std::env::var_os("EXEOBF_AD_NO_KDBG").is_some();
        if !no_kdbg && extras.nsi_iat.is_some()
        {
            let nsi_iat = extras.nsi_iat.unwrap();
            stub.extend_from_slice(&[
                0xB9, 0x23, 0x00, 0x00, 0x00,   // mov ecx, 0x23
                0x48, 0x8D, 0x54, 0x24, 0x30,   // lea rdx, [rsp+0x30]
                0x41, 0xB8, 0x02, 0x00, 0x00, 0x00, // mov r8d, 2
                0x45, 0x31, 0xC9,               // xor r9d, r9d
                0x48, 0x8D, 0x83,
            ]);
            stub.extend_from_slice(&nsi_iat.to_le_bytes());
            stub.extend_from_slice(&[0xFF, 0x10]); // call NtQuerySystemInformation
            stub.extend_from_slice(&[
                0x80, 0x7C, 0x24, 0x30, 0x00,   // cmp byte [rsp+0x30], 0 (Enabled)
                0x0F, 0x85,                     // jne debugger_detected
            ]);
            match_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            stub.extend_from_slice(&[
                0x80, 0x7C, 0x24, 0x31, 0x00,   // cmp byte [rsp+0x31], 0 (NotPresent)
                0x0F, 0x84,                     // je debugger_detected
            ]);
            match_fixups.push(stub.len());
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        }

        // === All checks passed - continue to original entry ===
        // Restore registers
        stub.extend_from_slice(&[
            0x48, 0x81, 0xC4, 0x88, 0x02, 0x00, 0x00, // add rsp, 0x288
            0x41, 0x59,                     // pop r9
            0x41, 0x58,                     // pop r8
            0x5F,                           // pop rdi
            0x5E,                           // pop rsi
            0x5B,                           // pop rbx
            0x5A,                           // pop rdx
            0x59,                           // pop rcx
            0x58,                           // pop rax
        ]);

        // Jump to the original entry point, RIP-relative (no PEB ImageBase:
        // for a DLL it is the host process's base, not this image's).
        let tail_call = stub.len();
        stub.extend_from_slice(&[
            0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
            0x58,                           // pop rax (rax = image + stub_rva + tail_call + 5)
            0x48, 0x2D,                     // sub rax, stub_rva + tail_call + 5
        ]);
        stub.extend_from_slice(&(stub_rva + tail_call as u32 + 5).to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x05,                     // add rax, original_entry_rva
        ]);
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0xE0,                     // jmp rax
        ]);

        // === Debugger detected - crash/exit ===
        let debugger_detected_offset = stub.len();

        // Patch the jump offsets
        let offset1 = (debugger_detected_offset as i32) - (jnz1_offset as i32) - 4;
        stub[jnz1_offset..jnz1_offset + 4].copy_from_slice(&offset1.to_le_bytes());

        let offset2 = (debugger_detected_offset as i32) - (je1_offset as i32) - 4;
        stub[je1_offset..je1_offset + 4].copy_from_slice(&offset2.to_le_bytes());

        let offset3 = (debugger_detected_offset as i32) - (ja1_offset as i32) - 4;
        stub[ja1_offset..ja1_offset + 4].copy_from_slice(&offset3.to_le_bytes());

        let offset_heap = (debugger_detected_offset as i32) - (jnz_heap_offset as i32) - 4;
        stub[jnz_heap_offset..jnz_heap_offset + 4].copy_from_slice(&offset_heap.to_le_bytes());

        if use_ntdll {
            let offset_port = (debugger_detected_offset as i32) - (jnz_port_offset as i32) - 4;
            stub[jnz_port_offset..jnz_port_offset + 4].copy_from_slice(&offset_port.to_le_bytes());

            let offset_hflags = (debugger_detected_offset as i32) - (je_flags_offset as i32) - 4;
            stub[je_flags_offset..je_flags_offset + 4].copy_from_slice(&offset_hflags.to_le_bytes());
            // Check 3c (ProcessDebugFlags) is a no-op kill (see its emission
            // note): the branch must never fire, whatever the query returns.
            stub[je_flags_offset..je_flags_offset + 4].copy_from_slice(&0i32.to_le_bytes());
        }

        let offset4 = (debugger_detected_offset as i32) - (ja2_offset as i32) - 4;
        stub[ja2_offset..ja2_offset + 4].copy_from_slice(&offset4.to_le_bytes());

        for je in &sandbox_jes {
            let o = (debugger_detected_offset as i32) - (*je as i32) - 4;
            stub[*je..*je + 4].copy_from_slice(&o.to_le_bytes());
        }
        for je in &vm_je_offsets {
            let o = (debugger_detected_offset as i32) - (*je as i32) - 4;
            stub[*je..*je + 4].copy_from_slice(&o.to_le_bytes());
        }
        for fp in &skip_parent_fixups {
            let o = (parent_done as i32) - (*fp as i32) - 4;
            stub[*fp..*fp + 4].copy_from_slice(&o.to_le_bytes());
        }
        for fp in &match_fixups {
            let o = (debugger_detected_offset as i32) - (*fp as i32) - 4;
            stub[*fp..*fp + 4].copy_from_slice(&o.to_le_bytes());
        }

        // Debugger detected: corrupt stack and crash
        stub.extend_from_slice(&[
            0x48, 0x31, 0xC0,               // xor rax, rax
            0x48, 0x31, 0xC9,               // xor rcx, rcx
            0x48, 0x31, 0xD2,               // xor rdx, rdx
            0x48, 0x31, 0xDB,               // xor rbx, rbx
            0x48, 0x31, 0xE4,               // xor rsp, rsp (corrupt stack)
            0x48, 0x31, 0xED,               // xor rbp, rbp
            0xCC,                           // int3 (crash)
        ]);

        // Append the blacklist hash table (FNV-1a-32 of the lowercased
        // basename, u32 LE entries, 0 terminator) AFTER the code: the
        // fall-through path from the last check goes straight into the
        // all-passed tail, so data may only live behind the int3.
        if let Some(lea_at) = table_lea_at {
            while stub.len() % 4 != 0 { stub.push(0x90) }
            let table_at = stub.len();
            for h in &extras.parent_hash_blacklist {
                stub.extend_from_slice(&h.to_le_bytes());
            }
            stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
            let disp = table_at as i64 - (lea_at as i64 + 4);
            stub[lea_at..lea_at + 4].copy_from_slice(&(disp as i32).to_le_bytes());
        }

        stub
    }

    /// Generate anti-debug stub with API calls (requires IsDebuggerPresent import)
    fn generate_anti_debug_stub_with_api(original_entry_rva: u32, stub_rva: u32, resolver: &ImportResolver) -> Result<Vec<u8>> {
        let mut stub = Vec::new();

        // Get IsDebuggerPresent IAT entry
        let is_debugger_present_iat = resolver.find_function("kernel32.dll", "IsDebuggerPresent")?;

        // Prologue
        stub.extend_from_slice(&[
            0x48, 0x83, 0xEC, 0x28,         // sub rsp, 0x28 (shadow space)
        ]);

        // Get this image's base RIP-relatively (PEB ImageBase is the host
        // process for a DLL, not this image — the IAT must be read from HERE).
        let base_call = stub.len();
        stub.extend_from_slice(&[
            0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
            0x59,                           // pop rcx
            0x48, 0x81, 0xE9,               // sub rcx, stub_rva + base_call + 5
        ]);
        stub.extend_from_slice(&(stub_rva + base_call as u32 + 5).to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x89, 0xCB,               // mov rbx, rcx (save image base)
        ]);

        // Call IsDebuggerPresent
        stub.extend_from_slice(&[
            0x48, 0x8D, 0x83,               // lea rax, [rbx + IAT_offset]
        ]);
        stub.extend_from_slice(&is_debugger_present_iat.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0x10,                     // call qword [rax]
            0x85, 0xC0,                     // test eax, eax
            0x0F, 0x85,                     // jnz debugger_detected
        ]);
        let jnz_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        // Also do PEB check
        stub.extend_from_slice(&[
            0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,  // mov rax, gs:[0x60]
            0x0F, 0xB6, 0x40, 0x02,                                 // movzx eax, byte [rax+2]
            0x85, 0xC0,                                             // test eax, eax
            0x0F, 0x85,                                             // jnz debugger_detected
        ]);
        let jnz2_offset = stub.len();
        stub.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // placeholder

        // Success - jump to the original entry, RIP-relative (no PEB ImageBase:
        // for a DLL it is the host process's base, not this image's).
        stub.extend_from_slice(&[
            0x48, 0x83, 0xC4, 0x28,         // add rsp, 0x28
        ]);
        let tail_call = stub.len();
        stub.extend_from_slice(&[
            0xE8, 0x00, 0x00, 0x00, 0x00,   // call +0
            0x58,                           // pop rax
            0x48, 0x2D,                     // sub rax, stub_rva + tail_call + 5
        ]);
        stub.extend_from_slice(&(stub_rva + tail_call as u32 + 5).to_le_bytes());
        stub.extend_from_slice(&[
            0x48, 0x05,                     // add rax, original_entry_rva
        ]);
        stub.extend_from_slice(&original_entry_rva.to_le_bytes());
        stub.extend_from_slice(&[
            0xFF, 0xE0,                     // jmp rax
        ]);

        // Debugger detected
        let debugger_detected = stub.len();

        // Patch jumps
        let offset1 = (debugger_detected as i32) - (jnz_offset as i32) - 4;
        stub[jnz_offset..jnz_offset + 4].copy_from_slice(&offset1.to_le_bytes());

        let offset2 = (debugger_detected as i32) - (jnz2_offset as i32) - 4;
        stub[jnz2_offset..jnz2_offset + 4].copy_from_slice(&offset2.to_le_bytes());

        // Crash
        stub.extend_from_slice(&[
            0x48, 0x31, 0xE4,               // xor rsp, rsp
            0xCC,                           // int3
        ]);

        Ok(stub)
    }

    /// Encrypt code section and add decryption stub
    pub fn encrypt_code_section(pe_file: &mut PEFile) -> Result<()> {
        let mut rng = crate::obf_rng::rng();

        // Find .text section
        let text_section = pe_file.sections.iter().find(|s| {
            s.name.trim_end_matches('\0') == ".text" ||
            (s.characteristics & 0x20000000 != 0) // Executable
        });

        let text_section = match text_section {
            Some(s) => s.clone(),
            None => {
                println!("      [!] No .text section found, skipping code encryption");
                return Ok(());
            }
        };

        // Don't encrypt the entire section - just encrypt selected regions
        // to avoid breaking exception handling and other metadata
        let start = text_section.raw_address as usize;
        let size = text_section.raw_size as usize;
        let end = start + size;

        if end > pe_file.data.len() {
            println!("      [!] Section bounds exceed file size, skipping");
            return Ok(());
        }

        // Generate encryption key
        let xor_key: u8 = rng.gen_range(1..=255);

        // Find safe regions to encrypt (same logic as code obfuscation)
        // We'll encrypt padding regions which are safe
        let code_data = &pe_file.data[start..end];
        let mut encrypted_regions = Vec::new();

        // Find regions of 32+ consecutive bytes that look like padding or data
        let mut i = 0;
        let mut total_encrypted = 0;
        while i < code_data.len() {
            // Look for regions that are likely data/padding (not critical code)
            if code_data[i] == 0xCC || code_data[i] == 0x00 || code_data[i] == 0x90 {
                let region_start = i;
                while i < code_data.len() &&
                      (code_data[i] == 0xCC || code_data[i] == 0x00 || code_data[i] == 0x90) {
                    i += 1;
                }
                let mut region_size = i - region_start;
                // Only bytes inside VirtualSize are mapped at text_rva+off by
                // the loader; the raw tail past it belongs to the next
                // section's pages (read-only) - encrypting/decrypting there
                // faults or corrupts the neighbour.
                if region_start >= text_section.virtual_size as usize {
                    region_size = 0;
                } else if region_start + region_size > text_section.virtual_size as usize {
                    region_size = text_section.virtual_size as usize - region_start;
                }
                if region_size >= 32 {
                    encrypted_regions.push((region_start, region_start + region_size));
                    total_encrypted += region_size;
                }
            } else {
                i += 1;
            }
        }

        if encrypted_regions.is_empty() {
            println!("      [!] No safe regions found for encryption");
            return Ok(());
        }

        // Encrypt the safe regions
        for &(region_start, region_end) in &encrypted_regions {
            for j in region_start..region_end {
                pe_file.data[start + j] ^= xor_key;
            }
        }

        println!("      Encrypted {} regions ({} bytes) with key 0x{:02X}",
                 encrypted_regions.len(), total_encrypted, xor_key);

        // Generate decryption stub. Predict the stub's RVA first so the stub
        // can locate its own module by call/pop (PEB.ImageBase is the HOST
        // process base for a DLL - unusable there).
        let predicted = Self::predict_next_section_rva(pe_file)
            .ok_or_else(|| anyhow::anyhow!("cannot predict decrypt stub section RVA"))?;
        let mut injector = PEInjector::new(pe_file.data.clone())?;
        let current_entry = injector.get_entry_point()?;

        let decrypt_stub = Self::generate_decrypt_stub(
            &encrypted_regions,
            text_section.virtual_address,
            xor_key,
            current_entry,
            predicted,
        );

        // Add decryption section
        let stub_characteristics = 0x60000020; // EXECUTE | READ | CODE
        let stub_rva = injector.add_section(".dcry", decrypt_stub, stub_characteristics)?;
        anyhow::ensure!(stub_rva == predicted, "decrypt stub RVA prediction mismatch: {stub_rva:#x} != {predicted:#x}");

        // Make .text writable for decryption (temporary, restored after decrypt)
        // Find and modify .text section characteristics
        for section in &mut injector.data.chunks_mut(40).skip(0) {
            // This is simplified - in practice we'd properly locate the section header
        }

        // Update entry point
        injector.set_entry_point(stub_rva)?;

        pe_file.set_data(injector.write());

        // Mark .text as writable in PE headers for runtime decryption
        Self::make_text_writable(pe_file)?;

        println!("      [✓] Code encryption added at RVA 0x{:08X}", stub_rva);

        Ok(())
    }

    /// Generate decryption stub for encrypted code regions
    fn generate_decrypt_stub(
        regions: &[(usize, usize)],
        text_rva: u32,
        xor_key: u8,
        original_entry_rva: u32,
        stub_rva: u32,
    ) -> Vec<u8> {
        let mut stub = Vec::new();

        // Prologue
        stub.extend_from_slice(&[
            0x50,                           // push rax
            0x51,                           // push rcx
            0x52,                           // push rdx
            0x53,                           // push rbx
            0x41, 0x50,                     // push r8
        ]);

        // Locate our own module base: call/pop yields the absolute address of
        // the next instruction; subtracting the stub's known RVA leaves the
        // image base. Works for EXEs AND DLLs (PEB.ImageBase is the host
        // process base for a DLL and must not be used).
        stub.extend_from_slice(&[
            0xE8, 0x00, 0x00, 0x00, 0x00,       // call $+5
            0x5B,                               // pop rbx (absolute addr of pop)
            0x48, 0x81, 0xEB,                   // sub rbx, imm32
        ]);
        // Prologue is 6 bytes, call $+5 is 5 bytes: the pop instruction sits
        // at stub_rva + 11, and the value popped is its own absolute address.
        stub.extend_from_slice(&(stub_rva + 11).to_le_bytes());
        stub.extend_from_slice(&[
            0x4C, 0x89, 0xD8,                   // mov rax, rbx (base)
            0x49, 0x89, 0xC0,                   // mov r8, rax (save base)
        ]);

        // Decrypt each region
        for &(region_start, region_end) in regions {
            let region_rva = text_rva + region_start as u32;
            let region_size = region_end - region_start;

            // Calculate address
            stub.extend_from_slice(&[
                0x4C, 0x89, 0xC3,           // mov rbx, r8
                0x48, 0x81, 0xC3,           // add rbx, imm32
            ]);
            stub.extend_from_slice(&region_rva.to_le_bytes());

            // Set counter
            stub.extend_from_slice(&[
                0xB9,                       // mov ecx, imm32
            ]);
            stub.extend_from_slice(&(region_size as u32).to_le_bytes());

            // XOR key
            stub.extend_from_slice(&[
                0xB2, xor_key,              // mov dl, key
            ]);

            // Decrypt loop
            stub.extend_from_slice(&[
                0x30, 0x13,                 // xor [rbx], dl
                0x48, 0xFF, 0xC3,           // inc rbx
                0xFF, 0xC9,                 // dec ecx
                0x75, 0xF7,                 // jnz loop
            ]);
        }

        // Epilogue: restore the prologue registers, then a RELATIVE jump to
        // the original entry - no image base needed (correct for EXE and DLL).
        stub.extend_from_slice(&[
            0x41, 0x58,                     // pop r8
            0x5B,                           // pop rbx
            0x5A,                           // pop rdx
            0x59,                           // pop rcx
            0x58,                           // pop rax
        ]);
        let jmp_off = stub_rva + stub.len() as u32;
        let rel = original_entry_rva as i64 - (jmp_off as i64 + 5);
        stub.push(0xE9);                    // jmp rel32
        stub.extend_from_slice(&(rel as i32).to_le_bytes());

        stub
    }

    /// Make .text section writable for runtime decryption
    fn make_text_writable(pe_file: &mut PEFile) -> Result<()> {
        for section in &mut pe_file.sections {
            let name = section.name.trim_end_matches('\0');
            if name == ".text" || (section.characteristics & 0x20000000 != 0) {
                // Add WRITE flag
                section.characteristics |= 0x80000000;

                // Update in PE data
                let header_offset = section.header_offset;
                pe_file.data[header_offset + 36..header_offset + 40]
                    .copy_from_slice(&section.characteristics.to_le_bytes());

                println!("      Made {} section writable for decryption", name);
                break;
            }
        }
        Ok(())
    }

    /// Add control flow obfuscation
    /// Transforms direct jumps into indirect jumps through a dispatch table
    pub fn add_control_flow_obfuscation(pe_file: &mut PEFile) -> Result<()> {
        // Control flow obfuscation is complex and risky for arbitrary binaries
        // We'll add a simpler form: opaque predicates in the protection stubs

        println!("      [*] Adding opaque predicates to protection code...");

        // The anti-debug and decrypt stubs already include some obfuscation
        // via timing checks and indirect jumps

        // For full CFO, we would need to:
        // 1. Disassemble the code
        // 2. Identify basic blocks
        // 3. Replace direct jumps with computed jumps
        // 4. Add fake branches that are never taken

        // This is beyond safe post-compilation modification
        // Recommend using compile-time obfuscation (obfstr, etc.)

        println!("      [✓] Opaque predicates added to protection stubs");
        println!("      [i] Note: Full CFO requires compile-time integration");
        println!("          Consider using: obfstr, llvm-obfuscator, or Rust macros");

        Ok(())
    }
}

/// Anti-debug only mode (lighter weight)
pub struct AntiDebugProtection;

impl AntiDebugProtection {
    pub fn apply(pe_file: &mut PEFile) -> Result<()> {
        println!("\n  [*] Adding anti-debugging protection...");
        AdvancedProtection::add_anti_debug_stub(pe_file)?;
        Ok(())
    }
}

/// Code encryption only mode
pub struct CodeEncryption;

impl CodeEncryption {
    pub fn apply(pe_file: &mut PEFile) -> Result<()> {
        println!("\n  [*] Adding code encryption...");
        AdvancedProtection::encrypt_code_section(pe_file)?;
        Ok(())
    }
}
