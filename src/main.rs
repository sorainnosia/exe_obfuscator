#[cfg(windows)]
mod pdb;
/// Blazor WebAssembly host auto-profile. Detected from the input layout
/// (blazor.boot.json / dotnet.wasm in the folder set): the mono interpreter
/// in the runtime wasm cannot execute the IL-rewriter's transformed bodies
/// (dies in JS-interop marshalling), so the profile skips the IL rewrite,
/// lets weave compose with the IL-virtualization layers, and (via a
/// synthetic lowest-priority rule) keeps type names - mono and the Blazor
/// JS glue look components/entry types up by name. Per-job: set once from
/// the CLI front-end after arg parsing begins.
pub static BLAZOR_SAFE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
pub fn blazor_safe() -> bool { BLAZOR_SAFE.load(std::sync::atomic::Ordering::Relaxed) }
/// True when `input` looks like a Blazor WebAssembly publish folder (or a
/// set containing the runtime wasm).
fn detect_blazor_host(inputs: &[std::path::PathBuf]) -> bool {
    for p in inputs {
        if p.is_dir() {
            if p.join("blazor.boot.json").is_file()
                || p.join("_framework").join("blazor.boot.json").is_file()
                || p.join("dotnet.wasm").is_file()
                || p.join("_framework").join("dotnet.wasm").is_file() {
                return true;
            }
        } else if let (Some(n), Some(parent)) = (p.file_name().and_then(|x| x.to_str()), p.parent()) {
            if n == "dotnet.wasm" || n == "blazor.boot.json" { return true; }
            if n.eq_ignore_ascii_case("blazor.webassembly.js") && parent.file_name().and_then(|x| x.to_str()) == Some("_framework") { return true; }
        }
    }
    false
}
mod gui;
mod advanced_obfuscator;
mod string_encryption;
mod pe_injector;
// (superseded experiment archived at _atwork/archive_safe_string_obfuscation.rs -
// the live string layers are string_encryption / full_string_encryption / native_shield)
mod reference_patcher;
mod full_string_encryption;
mod safe_obfuscation;
mod working_obfuscation;
mod entry_stub_decryption;
mod tls_callback_decryption;
mod minimal_stub_test;
mod virtualprotect_decrypt;
mod import_resolver;
mod api_hash;  // real --obfuscate-imports: strip non-core DLLs from the import dir, resolve via an encrypted-name stub
mod full_virtualprotect;
mod debug_virtualprotect;
mod post_crt_hook;
// mod rust_runtime_hook;  // DISABLED: Unreliable due to Rust runtime complexity
mod rust_hook_bruteforce;  // EXPERIMENTAL: Generate multiple variants for testing
mod advanced_protection;  // Advanced protection: anti-debug, code encryption, control flow
mod anti_dump;  // --anti-dump: in-memory PE header wipe (defeats static dumping)
mod expiry_lock;  // --expire-date (native): KUSER_SHARED_DATA date check stub
mod sha1_asm;  // handwritten position-independent SHA-1 machine code (native lock stubs)
mod native_locks;  // --hwid-lock / --license-key (native): pre-entry lock stubs
mod oep_steal;  // --steal-oep: encrypt the original entry-point prologue
mod byteio;  // shared little-endian Reader/Writer for the binary pipelines
mod obf_rng;  // process-global seedable RNG (--seed reproducible builds)
mod self_test;  // --self-test: run original vs obfuscated output and compare behavior
mod native_locks_x86;  // PE32 native guard stubs: --anti-debug / --expire-date / --hwid-lock
mod sign;  // --sign-pfx: Authenticode re-signing of the protected output
mod markup_obf;  // .html/.css obfuscation with a cross-file class/id rename plan
mod pipeline;  // file-type pipelines: trait registry + shared option builders
mod pz1;  // PE-aware structural compressor (-c)
mod compress_cmd;  // -c/--single command wiring
mod wasm;  // .wasm inputs: obfuscation (max-protection) + WZ1 compression
mod weave; // Execution Weaving: dual-engine split execution (Phase 0: .NET planner)
mod js_obfuscator;  // .js/.ts inputs: javascript-obfuscator logic ported to Rust (SWC)
mod js_minify;  // .js/.ts -c: terser-compatible minify + bundle (swc_ecma_minifier)
mod rules;  // standard obfuscation strategy rules (program type + library + strings/classes)
mod script_obf;
mod script_wrap;
mod sn_sign;  // strong-name re-signing (SHA-1 + RSA-1024)
mod sn_key;
mod watermark;
mod call_hide;
mod export_obf; // --obfuscate-exports: DLL export rename + in-batch consumer patching // --hide-calls: direct calls routed via thunk table // --watermark embedding / --extract-watermark scanning   // embedded strong-name signing key // bat/ps1 layered self-decoding launchers
mod py_obf;
mod sha256;
mod zlib_b64;
mod pyc_obf;  // .bat/.cmd/.ps1/.psm1 script obfuscation (variable/string/case/junk)
mod res_clone;  // resource transplant (icon, version, manifest) for the loader output
mod av_hardening;  // cert strip + checksum fix (anti-"corrupted file" hardening)
mod version_info;  // embed VS_VERSION_INFO + manifest into the finished output (post-processing)
mod dotnet;  // .NET assembly detection + metadata-level obfuscation (identifier renaming)
mod bitmono; // BitMono-parity protections: CallToCalli, ObjectReturnType, BillionNops/poison junk,
mod native_bitmono; // native-PE counterparts: call indirection (E8->trampoline), padding desync
             // SuppressIldasm + anti-de4dot decoys, #US heap wipe, PE header quirk + overlay junk
mod baml;
mod deflate;    // raw-DEFLATE encoder (RFC1951) for compressed embedded dependencies    // WPF BAML parse + same-size identifier rewriting (ConfuserEx renamer parity)
mod native_shield;
mod vm_entry;      // --vm-entry: entry-stub virtualization (encrypted dispatch table)  // native hardening: runtime string encryption, padding logic obfuscation, anti-tamper

use advanced_obfuscator::PEFile;
use safe_obfuscation::SafeObfuscator;
use working_obfuscation::SelectiveCodeTransform;
use entry_stub_decryption::EntryStubDecryption;
use tls_callback_decryption::TLSCallbackDecryption;
use minimal_stub_test::MinimalStubTest;
use virtualprotect_decrypt::VirtualProtectDecrypt;
use full_virtualprotect::FullVirtualProtect;
use debug_virtualprotect::DebugVirtualProtect;
use post_crt_hook::PostCRTHook;
// use rust_runtime_hook::RustRuntimeHook;  // DISABLED
use full_string_encryption::encrypt_unreferenced_strings;
use anyhow::{Context, Result};
use clap::Parser;
use rand::Rng;
use std::fs;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(name = "exe_obfuscator")]
#[command(about = "Advanced Windows PE Executable Obfuscator", long_about = None)]
struct Args {
    /// Input executable file(s) or a folder. Multiple files are obfuscated
    /// together: .NET assemblies are renamed cross-assembly-consistent, native
    /// PEs get the export/import-safe transform set (exports, import names and
    /// public symbols are never touched, so dependents keep binding). A single
    /// folder runs folder mode (full app directory).
    #[arg(short = 'i', long, num_args = 1.., required_unless_present_any = ["decode_name", "translate_stack", "print_hwid", "make_license", "make_serial"])]
    input: Vec<PathBuf>,

    /// Output executable file
    #[arg(short = 'o', long, default_value = "")]
    output: PathBuf,

    /// Reproducible output: seed every random choice (names, keys, salts) so
    /// the same input + flags + seed produce the same obfuscated binary.
    /// Accepts a number (decimal or 0x-hex) or any word. Useful for support
    /// reproduction and for keeping a stable file hash across rebuilds.
    #[arg(long)]
    seed: Option<String>,

    /// After writing the output, run the ORIGINAL and the obfuscated file
    /// side by side and verify they behave the same (exit code + stdout for
    /// console programs, liveness for GUI programs; scripts run via
    /// node/python). Exits non-zero on a detected difference.
    #[arg(long, default_value_t = false)]
    self_test: bool,

    /// Arguments passed to BOTH programs during --self-test
    #[arg(long, default_value = "")]
    self_test_args: String,

    /// Per-program timeout in seconds for --self-test
    #[arg(long, default_value_t = 15)]
    self_test_timeout: u64,

    /// Authenticode re-sign the protected output with this PFX certificate
    /// (protection passes strip the original signature). Uses signtool.exe
    /// when on PATH, otherwise PowerShell - no SDK required. Folder outputs
    /// sign every .exe/.dll inside.
    #[arg(long)]
    sign_pfx: Option<PathBuf>,

    /// Password of the --sign-pfx certificate file
    #[arg(long, default_value = "")]
    sign_password: String,

    /// RFC-3161 timestamp server for --sign-pfx (keeps the signature valid
    /// after the certificate expires); empty string disables timestamping
    #[arg(long, default_value = "http://timestamp.digicert.com")]
    sign_timestamp: String,

    /// Disable section name randomization (recommended for Tauri/GUI apps that may have section name dependencies)
    #[arg(long, default_value_t = false)]
    no_section_randomization: bool,

    /// Randomize section names (enabled by default, use --no-section-randomization to disable)
    #[arg(long, default_value_t = true)]
    randomize_sections: bool,

    /// Encrypt unreferenced strings in .rdata (OPT-IN). This relies on static disassembly to
    /// decide which strings are "unused"; on large Rust binaries that analysis is incomplete
    /// (strings reached via GetProcAddress, jump tables, the import table, etc. are missed),
    /// so encrypting them produces a broken executable (DLL/function-not-found, silent crashes).
    /// Disabled by default so obfuscation is reliable; enable explicitly if you have verified it.
    #[arg(long, default_value_t = false)]
    encrypt_strings: bool,

    /// Disable string encryption (kept for backward compatibility; encryption is now off by default)
    #[arg(long, default_value_t = false)]
    no_encrypt_strings: bool,

    /// Obfuscate code sections with selective safe transform (safe by default, transforms only proven-safe padding regions)
    #[arg(long, default_value_t = true)]
    obfuscate_code: bool,

    /// Disable code obfuscation (use this to skip code transformation)
    #[arg(long, default_value_t = false)]
    no_obfuscate_code: bool,

    /// Minimum consecutive INT3 bytes required for safe code transformation (default: 4, recommended: 16 for maximum safety)
    /// Higher values are safer but transform fewer bytes. Use 16 for Tauri/GUI apps.
    #[arg(long, default_value_t = 4)]
    safe_code_threshold: usize,

    /// Add trailing overlay padding (opt-in: trailing overlays are a static-ML packer signal)
    #[arg(long, default_value_t = false)]
    add_overlay: bool,

    /// JS/TS only: browser license guard - the output throws at startup unless
    /// location.hostname matches one of these hosts (exact or subdomain).
    /// Repeatable, comma-separated. No-op under Node.js.
    #[arg(long = "js-domain-lock", value_delimiter = ',')]
    js_domain_lock: Vec<String>,
    /// JS/TS only: selfDefending - the output hashes its own source at
    /// startup; any beautify/edit of the file breaks it
    #[arg(long)]
    self_defending: bool,

    /// Overlay size in KB
    #[arg(long, default_value_t = 50)]
    overlay_size_kb: usize,
    /// Embed a recoverable watermark (owner/license id) into the output
    #[arg(long)]
    watermark: Option<String>,
    /// Native: route direct calls through a thunk table (hides the static
    /// call graph; application code is not modified)
    #[arg(long)]
    hide_calls: bool,
    /// Native: obfuscate DLL export names and patch in-batch importers to
    /// match (closed-set rename; external GetProcAddress-by-old-name breaks)
    #[arg(long)]
    obfuscate_exports: bool,
    /// Scan the -i file for embedded watermarks and print them
    #[arg(long)]
    extract_watermark: bool,

    /// Modify timestamps
    #[arg(long, default_value_t = true)]
    modify_timestamps: bool,

    /// Obfuscate import table
    #[arg(long, default_value_t = false)]
    obfuscate_imports: bool,

    /// Virtualize the import table - removed DLLs' IAT slots point at
    /// per-import thunks and each API resolves on its FIRST call (implies
    /// --obfuscate-imports). Unlike the eager mode, the DLL names never
    /// appear in memory until that DLL is actually loaded. Verified working
    /// on x64 console/GUI binaries; still opt-in because first-call latency
    /// and debugger-visible loader activity differ from the eager mode
    #[arg(long, default_value_t = false)]
    lazy_imports: bool,

    /// Use entry point stub for string decryption (WORKING: safe string encryption method)
    #[arg(long, default_value_t = false)]
    entry_stub_decrypt: bool,

    /// Use TLS callback for string decryption (PROFESSIONAL: industry-standard method)
    #[arg(long, default_value_t = false)]
    tls_callback_decrypt: bool,

    /// Use writable .rdata section for string decryption (WORKING: makes .rdata writable)
    #[arg(long, default_value_t = false)]
    writable_rdata_decrypt: bool,

    /// TEST: Minimal PEB-based stub (debugging only)
    #[arg(long, default_value_t = false)]
    test_minimal_stub: bool,

    /// TEST: Absolute jump stub (debugging only, breaks with ASLR)
    #[arg(long, default_value_t = false)]
    test_absolute_stub: bool,

    /// FULL VirtualProtect implementation with import resolution (COMPLETE SOLUTION)
    #[arg(long, default_value_t = false)]
    full_virtualprotect: bool,

    /// DEBUG: Test VirtualProtect call only (no decryption)
    #[arg(long, default_value_t = false)]
    debug_vp_only: bool,

    /// DEBUG: Test VirtualProtect + decrypt one string
    #[arg(long, default_value_t = false)]
    debug_vp_one_string: bool,

    /// EXPERIMENTAL: Post-CRT hooking for string decryption (runs AFTER CRT initialization)
    /// This hooks into the CRT startup sequence to decrypt strings after CRT is initialized
    /// but before main() executes. May not work on all CRT versions. Falls back to baseline
    /// obfuscation if hooking fails. Disabled by default.
    #[arg(long, default_value_t = false)]
    post_crt_hook: bool,

    /// EXPERIMENTAL: Rust hook brute-force - Generate multiple variants for Rust executables
    /// Creates multiple obfuscated executables, each hooking a different candidate call site.
    /// Requires --output to be a directory. Generates variant_01.exe, variant_02.exe, etc.
    #[arg(long, default_value_t = false)]
    rust_hook_bruteforce: bool,

    /// Number of variants to generate with --rust-hook-bruteforce (default: 10)
    #[arg(long, default_value_t = 10)]
    max_variants: usize,

    /// Auto-test variants (requires test HTML file path)
    #[arg(long)]
    auto_test: Option<PathBuf>,

    /// Test early hooks (first N calls from entry point)
    #[arg(long, default_value_t = false)]
    early_hooks: bool,

    /// Early hook search distance in bytes (default: 1000)
    #[arg(long, default_value_t = 1000)]
    early_distance: usize,

    /// Specify that the input executable is C/MinGW (not Rust)
    /// This applies C-specific entry point stubs instead of Rust-specific hooks
    #[arg(long, default_value_t = false)]
    c_toolchain: bool,

    /// Anti-debugging protection, uniform for native and .NET executables.
    /// Native: a PEB/timing-check stub runs before the entry point. .NET: a module
    /// initializer (runs before any app code) checks Debugger.IsAttached,
    /// CheckRemoteDebuggerPresent and NtQueryInformationProcess and exits if a
    /// debugger is present. OFF by default; enable with --anti-debug.
    #[arg(long, default_value_t = false)]
    anti_debug: bool,

    /// AGGRESSIVE: wipe PE headers in memory at startup so dumpers
    /// (Scylla, pe-sieve, MegaDumper, dnSpy dump) cannot anchor on the image.
    /// Native: zero the DOS/PE headers (first 0x100 bytes) via VirtualProtect.
    /// .NET: wipe the loaded image's section names + CLI metadata directory
    /// entry (ConfuserEx AntiDump parity; fail-open, NT headers stay intact so
    /// resource lookup keeps working). Memory-only: the on-disk file keeps its
    /// headers. OFF by default; enable with --anti-dump.
    #[arg(long, default_value_t = false)]
    anti_dump: bool,

    /// Anti-virtualization (premium parity): refuse to run inside VMware /
    /// VirtualBox / KVM / Xen guests. Checks the CPUID hypervisor vendor and
    /// well-known VM artifacts (guest-service registry keys, virtual driver
    /// files). Hyper-V is deliberately NOT flagged (Windows VBS/core-isolation
    /// runs legitimate machines under it). .NET and native EXE/DLL, x86+x64.
    /// Opt-in: legitimate VM users exist, so max-protection does not imply it.
    #[arg(long, default_value_t = false)]
    anti_vm: bool,

    /// AGGRESSIVE (native): OEP stealing - encrypt the first 16 bytes at the
    /// original entry point; a pre-entry stub VirtualProtects the page and
    /// decrypts them in place before jumping. Static analysis and naive dumps
    /// see ciphertext at the OEP instead of the real prologue. Skipped when
    /// --encrypt-functions already covers the entry bytes. OFF by default;
    /// enable with --steal-oep.
    #[arg(long, default_value_t = false)]
    steal_oep: bool,

    /// EXPERIMENTAL (native x64): entry-stub virtualization - the first entry-
    /// point instructions execute through a custom fetch-decrypt-execute VM
    /// out of an encrypted dispatch table, so the entry prologue never appears
    /// as code in the image. Incompatible with --steal-oep (which moves the
    /// bytes this VM reads).
    /// .NET: the entry method's IL is compiled into the custom bytecode VM
    /// (same engine as --dotnet-vm, but only the entry method unless
    /// --dotnet-vm is also given), so Main never exists as IL in the file.
    #[arg(long, default_value_t = false)]
    vm_entry: bool,

    /// .NET: unprintable rename mode - generated identifiers mix ASCII with
    /// zero-width, bidi, combining and homoglyph Unicode characters so
    /// decompiler output (ILSpy/dnSpy) becomes visually unreadable. Names
    /// remain valid metadata; the rename map escapes them as <U+XXXX>.
    /// OFF by default; enable with --dotnet-unicode-names.
    #[arg(long, default_value_t = false)]
    dotnet_unicode_names: bool,

    /// .NET: reference-proxy indirection - selected call/callvirt sites are
    /// redirected through generated static proxy methods (a new trailing
    /// TypeDef), breaking static call-graph analysis in ILSpy/dnSpy. Targets
    /// need >= 2 uniform call sites; instance receivers become arg0 of the
    /// proxy. OFF by default; enable with --dotnet-ref-proxy.
    #[arg(long, default_value_t = false)]
    dotnet_ref_proxy: bool,

    /// .NET: CallToCalli (BitMono parity). Selected STATIC call targets are
    /// resolved once to function pointers in a synthesized type's .cctor
    /// (ldtoken + RuntimeMethodHandle::GetFunctionPointer); call sites become
    /// ldsfld + calli, so ILSpy/dnSpy lose the entire static call graph.
    /// OFF by default; enable with --dotnet-calli.
    #[arg(long, default_value_t = false)]
    dotnet_calli: bool,

    /// .NET: ObjectReturnType (BitMono parity). Selected static methods are
    /// re-signed to return System.Object; every call site gains a castclass
    /// back to the real type (semantics unchanged, decompiled APIs useless).
    /// OFF by default; enable with --dotnet-object-return.
    #[arg(long, default_value_t = false)]
    dotnet_object_return: bool,

    /// .NET: append SuppressIldasmAttribute to the assembly plus decoy
    /// protector TypeRefs (anti-de4dot bait). OFF by default.
    #[arg(long, default_value_t = false)]
    dotnet_anti_tooling: bool,

    /// .NET: AntiDebugBreakpoints (BitMono parity). Eligible method bodies get
    /// a DateTime.UtcNow timing trap: pausing the debugger inside the method
    /// for > 5 seconds trips DivideByZeroException on resume. Methods with
    /// EH, accessors, ctors, and Thread.Sleep/Task.Delay callers are skipped.
    /// OFF by default.
    #[arg(long, default_value_t = false)]
    dotnet_anti_breakpoints: bool,

    /// .NET: AntiDnSpyAnalyzer (BitMono parity). Flips the <Module> type to
    /// ExplicitLayout so dnSpy's analyzers crash; the CLR loads it fine
    /// (verified on .NET Framework; BitMono marks it Mono-only). OFF by default.
    #[arg(long, default_value_t = false)]
    dotnet_antidnspy: bool,

    /// .NET: LocalVariableEncoding (BitMono parity). Integer local slots
    /// (i1/u1/char/i2/u2/i4/u4/i8/u8) are stored encoded: every stloc gains
    /// xor/mul/add before the store, every ldloc is followed by the inverse,
    /// and slots are initialized with encode(0) at method entry. Decompilers
    /// see garbage arithmetic around every local access. Slots whose address
    /// is taken are skipped. OFF by default.
    #[arg(long, default_value_t = false)]
    dotnet_locals_encode: bool,

    /// .NET: BillionNops-parity junk multiplier for the unreachable junk
    /// blocks (1 = historic behavior). Values > 1 multiply the NOP/ldc/pop
    /// blocks emitted after terminal instructions. Use 100+ for real volume.
    #[arg(long, default_value_t = 1)]
    dotnet_junk_scale: u32,

    /// .NET: BitMethodDotnet-parity decompiler poison. Emits runs of valid
    /// but unresolvable instructions (out-of-range metadata tokens) in
    /// unreachable code: the JIT skips them, ILSpy/dnSpy abort the method
    /// decompile resolving the tokens. OFF by default; enable with
    /// --dotnet-poison.
    #[arg(long, default_value_t = false)]
    dotnet_poison: bool,

    /// PE: BitDecompiler parity - append N KiB of RNG junk after the last
    /// section (the PE overlay), breaking naive parsers and hash tooling.
    /// Incompatible with --sign-pfx. 0 (default) disables.
    #[arg(long, default_value_t = 0)]
    overlay_junk_kb: usize,

    /// NATIVE (x86/x64 exe+dll): CallToCalli analog. Direct `call rel32`
    /// sites whose target is a validated function prologue are rewritten as
    /// jmp-to-trampoline: the stub loads the target from a delta-encoded
    /// slot (position-independent, ASLR/reloc-free) and call's a register.
    /// Static disassembly loses every converted call edge. Managed images
    /// use --dotnet-calli instead. OFF by default.
    #[arg(long, default_value_t = false)]
    native_calli: bool,

    /// NATIVE: anti-disassembly padding desync (BillionNops analog). Interior
    /// bytes of alignment padding runs (0xCC/0x90) in executable sections are
    /// replaced with random bytes so linear disassemblers desynchronize.
    /// Padding is never executed. OFF by default.
    #[arg(long, default_value_t = false)]
    native_junk: bool,

    /// ADVANCED: Encrypt code sections with runtime decryption
    /// Encrypts safe code regions (padding/data areas) and decrypts them at runtime
    #[arg(long, default_value_t = false)]
    encrypt_code: bool,

    /// ADVANCED: Apply ALL advanced protections (anti-debug + code encryption + control flow)
    /// This is the most comprehensive protection option
    #[arg(long, default_value_t = false)]
    advanced_protection: bool,

    /// Runtime string protection, uniform for native and .NET executables.
    /// Native: encrypts the referenced strings (found by disassembling the code
    /// for RIP-relative references) with a per-string LCG keystream and decrypts
    /// them in place via an entry stub that runs before any code; the hosting
    /// data sections are marked writable. .NET: every #US user string is
    /// encrypted and decrypted at the ldstr site by an injected helper.
    /// Stronger than --encrypt-strings (native dead-string hiding). OFF by default.
    #[arg(long, default_value_t = false)]
    protect_strings: bool,

    /// Startup self-integrity check, uniform for native and .NET executables.
    /// Native: FNV-1a-64 over every executable section, skipping the offsets the
    /// loader patches via base relocations (ASLR-safe); any post-obfuscation
    /// code patch → deliberate crash at startup. .NET: a module initializer
    /// hashes the assembly's own file (dual FNV-1a-64 + multiply-mix) and exits
    /// on mismatch. Hashes the PLAINTEXT image before the code/string encryptors
    /// run — every runtime decryptor executes before the check, so memory matches
    /// the embedded hash exactly. OFF by default; enable with --anti-tamper.
    #[arg(long, default_value_t = false)]
    anti_tamper: bool,

    /// Function-body encryption, uniform for native and .NET executables.
    /// Native: entire functions (located exactly via the exception directory
    /// .pdata) are ciphertext on disk; a TLS callback or entry stub decrypts them
    /// before any code executes. .NET: every IL method body (located via the
    /// MethodDef RVAs) is encrypted and decrypted by the module initializer
    /// before any method is JIT-compiled. OFF by default.
    #[arg(long, default_value_t = false)]
    encrypt_functions: bool,

    /// Resource encryption, uniform for native and .NET executables.
    /// Native: RT_RCDATA resource payloads (custom data blobs — keys, configs,
    /// templates) with the same per-range LCG keystream and the same pre-entry
    /// decryptor as --encrypt-functions; manifest/icons/version resources are
    /// untouched (the loader and the Windows shell read them from the file).
    /// .NET: the CLI resource region (embedded .resources blobs) is encrypted in
    /// place and decrypted by the module initializer. OFF by default.
    #[arg(long, default_value_t = false)]
    encrypt_resources: bool,

    /// BUNDLE (with -c, multiple -i files): pack ALL inputs into ONE self-contained exe
    /// that extracts them into a temp directory at runtime and launches --main-entry
    /// with that directory as its working directory.
    #[arg(long, default_value_t = false)]
    bundle: bool,

    /// With -c --bundle: the file name of the main entry to run after extraction
    /// (must be one of the -i inputs).
    #[arg(long)]
    main_entry: Option<String>,

    /// Maximum protection: enables every general-purpose obfuscation layer
    /// (native: --protect-strings, --anti-tamper, --anti-debug,
    /// --encrypt-functions, --encrypt-resources, --encrypt-code,
    /// --advanced-protection, --obfuscate-imports; .NET additionally:
    /// --dotnet-lazy-decrypt, --dotnet-flatten, --dotnet-unicode-names,
    /// --dotnet-encrypt-typeof, --dotnet-reuse-names, --dotnet-consts-array,
    /// --dotnet-vm, --dotnet-bundle-encrypt, --member-order,
    /// --dotnet-ref-proxy, --dotnet-decoy - all no-ops on native inputs;
    /// wasm inputs always use the full --max-protection layer set regardless of this flag)
    #[arg(long, default_value_t = false)]
    max_protection: bool,

    /// EXPERIMENTAL: low-heuristic profile that reduces antivirus false
    /// positives by keeping in-place / metadata obfuscation and disabling
    /// RWX decryption stubs, runtime string/code encryption, API hashing,
    /// anti-debug / anti-tamper / anti-dump, entry weaving/VM, decoy/lock
    /// stubs, section garbage names, and appended overlay / bundle packing.
    #[arg(long = "av-safe", default_value_t = false)]
    av_safe: bool,

    /// Protection preset: a named bundle of layer flags for quick setup.
    ///   safe     = code/section obfuscation + timestamps (no runtime stubs)
    ///   balanced = safe + string protection + anti-debug
    ///   strong   = balanced + anti-tamper + import hashing + function/resource
    ///              encryption + call hiding
    ///   max      = same as --max-protection
    /// Only layers the user did NOT explicitly enable are turned on, so
    /// explicit flags always win over the preset.
    #[arg(long, value_name = "NAME")]
    preset: Option<String>,

    /// Write a JSON protection report (hashes, sizes, applied/skipped layers,
    /// injected stub sections, watermarks) to this path after a successful run.
    #[arg(long, value_name = "PATH")]
    report: Option<std::path::PathBuf>,

    /// AGGRESSIVE (native): strip the base-relocation directory (.reloc) and
    /// clear DYNAMIC_BASE so the image only loads at its preferred base -
    /// rebasing-dependent analysis (and ASLR) no longer applies. The image
    /// fails to load if its preferred base is occupied, and cannot be spawned from MSYS/git-bash (which needs to rebase children); use for exes with
    /// a non-conflicting ImageBase. Applied after every other layer.
    #[arg(long, default_value_t = false)]
    strip_relocs: bool,

    /// .NET: anti-decompile hardening - an invalid CustomAttribute token the
    /// CLR tolerates but ILSpy/dnSpy/dotPeek abort on (SuppressIldasm only
    /// stops ildasm.exe), plus a flood of empty junk TypeDefs to bloat the
    /// metadata. Note: reflecting over ALL assembly custom attributes will
    /// throw on the trap row (the mechanism itself); apps that load and run
    /// are unaffected.
    #[arg(long, default_value_t = false)]
    anti_decompile: bool,
    /// .NET: embed referenced folder assemblies as manifest resources with an
    /// injected AssemblyResolve handler (Costura/ConfuserEx Compress parity).
    /// Folder mode; DLLs are processed before EXEs so embedded bytes are final.
    #[arg(long)]
    embed_dependencies: bool,
    /// .NET: make renames reversible with this password (ConfuserEx
    /// ReversibleRenamer parity); recover originals via --decode-name
    #[arg(long)]
    rename_password: Option<String>,
    /// .NET: shuffle the MethodDef/FieldDef row order within every type so
    /// related members are no longer adjacent in the metadata (JIEJIE.NET
    /// parity). In-place: every rid reference (metadata columns, entry point,
    /// IL tokens) is remapped and sorted coded tables are re-sorted.
    #[arg(long, default_value_t = false)]
    member_order: bool,
    /// .NET: remove custom attributes of the given full type names (comma
    /// separated; exact or namespace-suffix match). Opt-in (JIEJIE.NET
    /// RemoveCustomAttributeTypeFullnames parity): shrinks the CustomAttribute
    /// table, output size, and metadata pivots crackers might search.
    #[arg(long, value_delimiter = ',')]
    strip_attributes: Vec<String>,
    /// .NET: hide constant array initializers (`new byte[]{...}` and other
    /// primitive arrays): the literal data moves from IL into a raw
    /// field-RVA blob initialized via RuntimeHelpers.InitializeArray, so IL
    /// dumps no longer show the values (JIEJIE.NET "hidden array define").
    /// CURRENTLY DISABLED: the rebuilt metadata is rejected by the .NET
    /// Framework loader; the pipeline emits a note instead of a broken file.
    #[arg(long, default_value_t = false)]
    hide_arrays: bool,
    /// .NET: hide string ALLOCATION call stacks (JIEJIE.NET parity): string
    /// decryption (and thus the plaintext string allocation) runs on a
    /// dedicated background worker thread, so memory profilers show a decoy
    /// thread-start stack instead of the real call site. Requires string
    /// encryption (--protect-strings / --encrypt-strings); opt-in because
    /// every string access pays a cross-thread round trip.
    #[arg(long, default_value_t = false)]
    hide_alloc_callstack: bool,
    /// .NET: merge the given library assemblies INTO the output (JIEJIE.NET
    /// parity) so the result is self-contained. Opt-in; V1 supports plain
    /// class libraries (no generics/P-Invoke/properties/resources).
    /// CURRENTLY DISABLED (pending): the full pipeline executes and produces
    /// structurally complete output (signature rewriter + token remap + root
    /// rebuild), but the .NET Framework loader rejects the result - same
    /// class of issue as --hide-arrays; needs native debugging to localize.
    #[arg(long, value_delimiter = ',')]
    merge_assemblies: Vec<PathBuf>,
    /// .NET: custom identifier alphabet for renamed names (Obfuscar
    /// CustomChars parity); letters/digits/underscore, e.g. "abcXYZ_"
    #[arg(long)]
    rename_chars: Option<String>,
    /// .NET: decode a renamed identifier (requires --rename-password)
    #[arg(long)]
    decode_name: Option<String>,

    /// With --anti-decompile: also append N empty junk TypeDefs to bloat the
    /// metadata (decompiler slowdown). EXPERIMENTAL: junk types are visible to
    /// GetTypes() but some CLR builds reject loading them (ReflectionTypeLoad
    /// -Exception); the default 0 applies the trap only, which is the
    /// ILSpy/dnSpy abort mechanism.
    #[arg(long, default_value_t = 0)]
    anti_decompile_junk: u32,

    /// STEALTH (native): lower the AV heuristic profile of the output - the string
    /// decryptor runs at the original entry, is hosted inside the last section
    /// (no new "packer section"), resolves VirtualProtect through a synthetic
    /// import descriptor, and uses polymorphic stubs (random keystream
    /// constants + shuffled tables) so no byte signature survives across
    /// builds. Note: the import section is marked writable (the loader needs
    /// it for the new IAT), and decrypted pages stay writable at runtime -
    /// same as the non-stealth path's header flags.
    /// .NET: the managed stealth profile (plausible section names, low-entropy
    /// overlay, randomized helper names, per-build shuffled helper constants)
    /// is applied by default; this flag is accepted for uniformity.
    #[arg(long, default_value_t = false)]
    stealth: bool,

    /// Compress mode: PZ1-compress the input and emit a compressed payload + a runnable loader
    /// .exe (writes <output> = payload and <output>.loader.exe = decompressor). No obfuscation
    /// is done. Same idea as wasm_obfuscator's -c, but for PE (see src/pz1.rs).
    #[arg(short = 'c', long)]
    compress: bool,

    /// With -c: emit ONE self-contained runnable .exe (the loader with the compressed payload
    /// embedded as an overlay) instead of two files. It extracts and runs itself.
    #[arg(long)]
    single: bool,

    /// With -c: disable exact-match cross-asset dedup (on by default; auto-kept only when it helps).
    #[arg(long)]
    no_dedup: bool,

    /// With -c: compression level for the selected --algo (accepted range is always 0-11; each
    /// algo maps it to its own scale):
    ///
    /// brotli (--algo brotli): quality 0-11 (0 = fastest / largest output, 11 = best ratio / slowest)
    ///
    /// lzma (--algo lzma): preset 0-9 (0 = fastest, 9 = best ratio; 10-11 are accepted and clamp to 9)
    ///
    /// nrv (--algo nrv): match-search effort 0-11 (0 = fastest / shallowest search, 11 = deepest search)
    ///
    /// Default 11 (brotli's best / lzma's max / nrv's deepest). Lower it to speed up packing of
    /// very large inputs at the cost of a bigger payload.
    #[arg(short = 'l', long, default_value_t = 11, value_parser = clap::value_parser!(i32).range(0..=11))]
    level: i32,

    /// With -c: compression algorithm: brotli (default, fast), lzma (7-Zip/xz LZMA2 — best ratio
    /// for executable images, slower to pack), or nrv (original NRV-style LZ77 bitstream — tiny
    /// decompressor, ~64 KiB window; best when a small loader matters more than ratio). All three
    /// decompress at similar speed in the loader.
    #[arg(short = 'a', long, default_value = "brotli", value_parser = ["brotli", "lzma", "nrv"])]
    algo: String,

    // ---- Version info / manifest (embedded into the OUTPUT; works for both the obfuscate and -c paths) ----
    /// Product name for version info
    #[arg(long)]
    product_name: Option<String>,

    /// Company name for version info
    #[arg(long)]
    company_name: Option<String>,

    /// File description for version info
    #[arg(long)]
    file_description: Option<String>,

    /// Product version (e.g., "1.0.0.0")
    #[arg(long)]
    product_version: Option<String>,

    /// File version (e.g., "1.0.0.0")
    #[arg(long)]
    file_version: Option<String>,

    /// Copyright information
    #[arg(long)]
    copyright: Option<String>,

    /// Require administrator privileges (adds requireAdministrator to manifest)
    #[arg(long)]
    require_admin: bool,

    /// Generate and embed Windows manifest file
    #[arg(long)]
    manifest: bool,

    /// AGGRESSIVE (AV-unfriendly): randomize the DOS stub bytes. A non-standard DOS stub is a
    /// known malware marker and commonly raises heuristic detections. Off by default.
    #[arg(long, default_value_t = false)]
    randomize_dos_stub: bool,

    /// AGGRESSIVE (AV-unfriendly): scramble the MSVC Rich header. Tampering with the Rich header
    /// is itself flagged by some engines. Off by default.
    #[arg(long, default_value_t = false)]
    scramble_rich_header: bool,

    /// AGGRESSIVE (AV-unfriendly): rename sections to random garbage (e.g. CXYXUGI). Garbage
    /// section names are an instant "packed/obfuscated" signal to AV engines. Default is
    /// plausible toolchain names (.text/.rdata/.data/...) per section type.
    #[arg(long, default_value_t = false)]
    garbage_section_names: bool,

    /// AGGRESSIVE (AV-unfriendly): overlay made of high-entropy random bytes. Appended
    /// near-random data is a classic packer/malware signature. Default overlay is low-entropy
    /// (mostly zeros, like installer padding).
    #[arg(long, default_value_t = false)]
    high_entropy_overlay: bool,

    /// Disable .NET identifier renaming. Only relevant for managed (.NET) executables:
    /// by default they are obfuscated at the metadata level (type/method/field/property/
    /// event/parameter names are replaced in the #Strings heap). This flag keeps the
    /// metadata untouched (the surrounding PE-level hardening still applies).
    #[arg(long, default_value_t = false)]
    no_dotnet_rename: bool,

    /// Also rename .NET method PARAMETER names (off by default). Parameter names
    /// are observable by frameworks at runtime - ASP.NET minimal APIs bind route
    /// and query values by handler parameter name, MVC model binding, Moq/NUnit
    /// matching and serializers that match constructor parameters all read them -
    /// and their obfuscation value is negligible, so they are kept unless this
    /// flag is given.
    #[arg(long, default_value_t = false)]
    dotnet_rename_params: bool,

    /// Standard obfuscation strategy rules file (JSON; see assets/obf-rules.json).
    /// Merged over the bundled defaults; a exeobf.rules.json in the input folder
    /// is merged last. Rules select by program type + library name and declare
    /// strings/classes that must be treated differently (kept from encryption /
    /// renaming).
    #[arg(long)]
    rules: Option<std::path::PathBuf>,

    /// Disable .NET IL control-flow obfuscation. Only relevant for managed (.NET)
    /// executables: by default method bodies are rewritten — conditional branches
    /// are inverted with no-op trampolines, always-false opaque branches and
    /// unreachable junk are injected — so decompilers reconstruct a control flow
    /// graph that differs from the real one. Semantics-preserving; bodies that
    /// cannot be rewritten safely are left untouched.
    #[arg(long, default_value_t = false)]
    no_dotnet_cflow: bool,

    /// Disable .NET integer-constant encoding. Only relevant for managed (.NET)
    /// executables: by default `ldc.i4`/`ldc.i4.s` constants are rewritten as
    /// `ldc.i4 a; ldc.i4 b; xor` pairs (a^b == v) so literals no longer appear
    /// in IL dumps.
    #[arg(long, default_value_t = false)]
    no_dotnet_consts: bool,

    /// EXPERIMENTAL: lazy per-function on-demand decryption for .NET EXEs.
    /// Method bodies are encrypted at rest; the module initializer decrypts
    /// only the bootstrap set (entry point + .ctor/.cctor + <Module> + any
    /// method referenced through ungatable sites). Every same-assembly
    /// call/callvirt site targeting a gated method is prefixed with a call to
    /// an injected decryptor that restores the body on first use (EXE-only;
    /// implies method-body encryption).
    #[arg(long, default_value_t = false)]
    dotnet_lazy_decrypt: bool,

    /// EXPERIMENTAL: flatten the control flow of eligible .NET methods
    /// (ConfuserEx-style state machine: basic blocks dispatched through a
    /// switch on a state local). Only methods without exception-handling
    /// regions whose basic blocks all exit at eval-stack depth 0 (and with an
    /// int32 local to hold the state) are rewritten; the rest silently keep
    /// the standard control-flow obfuscation.
    #[arg(long, default_value_t = false)]
    dotnet_flatten: bool,

    /// .NET 5+/CoreCLR: whole-assembly encryption with an in-memory bootstrap.
    /// The CoreCLR loader forbids in-place image decryption, so per-method body
    /// encryption cannot work there; instead the entry assembly becomes a small
    /// plaintext stub whose Main decrypts the real (obfuscated) assembly -
    /// appended to the file, encrypted - and loads it via
    /// AssemblyLoadContext.LoadFromStream, then invokes its entry point.
    /// Managed dependency DLLs are encrypted to <name>.dll.e and supplied by an
    /// injected Resolving handler. Folder mode wraps every managed CoreCLR
    /// assembly (exe-matching dlls entry-style, the rest as .dll.e payloads).
    /// Managed anti-tamper is skipped for wrapped images (a stream-loaded
    /// payload has no file to self-hash). App code that loads dependency DLLs
    /// by explicit path (Assembly.LoadFrom) is not intercepted.
    #[arg(long, default_value_t = false)]
    dotnet_bundle_encrypt: bool,

    /// .NET: clear namespaces on all types and on batch-internal TypeRefs
    /// (ConfuserEx "flatten namespaces" parity) so decompilers show one flat
    /// name pool. Framework/external references keep their namespaces.
    #[arg(long, default_value_t = false)]
    dotnet_flatten_namespaces: bool,

    /// Override the CLI header Flags field of managed outputs (JIEJIE.NET
    /// .corflags parity), e.g. 0x1 = ILONLY, 0x2 = 32BITREQUIRED. Decimal or
    /// 0x-hex, written verbatim.
    #[arg(long, value_name = "N")]
    corflags: Option<String>,

    /// Override the PE subsystem of every written PE output (JIEJIE.NET
    /// .subsystem parity): 2 = Windows GUI, 3 = console.
    #[arg(long, value_name = "N")]
    subsystem: Option<u16>,

    /// Translate an obfuscated stack trace back to original names (JIEJIE.NET
    /// translate= parity). Reads the trace from this file ("-" = stdin),
    /// writes the translated text to stdout. Needs --translate-map. Utility
    /// mode: no input assembly required.
    #[arg(long, value_name = "PATH")]
    translate_stack: Option<String>,

    /// One or more .rename-map.txt files (comma separated) used by
    /// --translate-stack.
    #[arg(long, value_name = "PATHS", value_delimiter = ',')]
    translate_map: Vec<std::path::PathBuf>,

    /// .NET: virtualize eligible methods (KoiVM-class, scoped): static
    /// int32-family methods without calls/EH (hash/checksum/key-derivation
    /// style computation) are compiled to a per-build randomized custom
    /// bytecode interpreted by an injected VM; the original IL is replaced by
    /// a stub, so the logic never exists as IL in the file.
    #[arg(long, default_value_t = false)]
    dotnet_vm: bool,

    // ---- opt-OUT switches: turn a layer back OFF (mainly to counteract
    // --max-protection on inputs where a specific transform misbehaves) ----
    /// Opt out of IL virtualization (--dotnet-vm / --max-protection).
    #[arg(long, default_value_t = false)]
    no_vm: bool,

    /// EXPERIMENTAL (Execution Weaving, Phase 0): plan the dual-engine split
    /// of managed methods - every protected method is divided at basic-block
    /// boundaries between host IL and custom VM bytecode, with live values
    /// crossing through a channel whose key rolls forward per crossing. This
    /// build ships the planner: with --weave on a .NET input a dry-run report
    /// shows exactly which methods would weave, where the cuts land and what
    /// the key schedule costs. No rewriting yet (Phase 1).
    #[arg(long = "weave", default_value_t = false)]
    weave: bool,

    /// Weave cut density per method: light (2), medium (4), heavy (6)
    #[arg(long = "weave-intensity", default_value = "medium")]
    weave_intensity: String,
    /// Opt out of gated first-call method-body decryption.
    #[arg(long, default_value_t = false)]
    no_lazy_decrypt: bool,
    /// Opt out of control-flow flattening.
    #[arg(long, default_value_t = false)]
    no_flatten: bool,
    /// Opt out of reference-proxy call indirection.
    #[arg(long, default_value_t = false)]
    no_ref_proxy: bool,
    /// Opt out of MethodDef/FieldDef row-order shuffling (under --max-protection).
    #[arg(long, default_value_t = false)]
    no_member_order: bool,
    /// Opt out of method-body (function) encryption.
    #[arg(long, default_value_t = false)]
    no_encrypt_functions: bool,
    /// Opt out of resource encryption.
    #[arg(long, default_value_t = false)]
    no_encrypt_resources: bool,
    /// Opt out of anti-tamper self-integrity checks.
    #[arg(long, default_value_t = false)]
    no_anti_tamper: bool,
    /// Opt out of anti-decompile metadata relocation.
    #[arg(long, default_value_t = false)]
    no_anti_decompile: bool,
    /// Opt out of decompiler-unreadable (unicode) names.
    #[arg(long, default_value_t = false)]
    no_unicode_names: bool,
    /// Opt out of typeof()/methodof()/fieldof() token hiding.
    #[arg(long, default_value_t = false)]
    no_encrypt_typeof: bool,
    /// .NET: move integer, float/double and string constants out of method
    /// bodies into generated getter methods (ConfuserEx constants-protection
    /// parity). Strings are XOR-encoded in place in the #US heap and decoded
    /// at runtime by a shared helper with per-string keys; floats are rebuilt
    /// from a verified additive split. Size-preserving rewrite
    /// (ldc/ldstr -> call), so it composes with every other layer.
    /// Included in --max-protection.
    #[arg(long, default_value_t = false)]
    dotnet_consts_array: bool,
    /// Opt out of constants-to-getter protection.
    #[arg(long, default_value_t = false)]
    no_consts_array: bool,
    /// Opt out of Obfuscar-style name reuse.
    #[arg(long, default_value_t = false)]
    no_reuse_names: bool,

    /// .NET: inject a decoy obfuscator-marker TypeDef (AntiDe4dot / BitMono
    /// parity) so de4dot and Detect-It-Easy misidentify the protector and run
    /// the wrong deobfuscator. The marker is a bare ConfusedByAttribute type
    /// definition (never resolved during attribute enumeration), so it is inert
    /// at runtime and safe for WinForms / WPF / Blazor / ASP.NET / CoreCLR and
    /// DLLs. Included in --max-protection; use --no-decoy to opt out.
    #[arg(long, default_value_t = false)]
    dotnet_decoy: bool,
    /// Opt out of decoy obfuscator markers.
    #[arg(long, default_value_t = false)]
    no_decoy: bool,

    /// .NET: gate method-body/resource decryption behind a startup password
    /// (netshrink/Enigma-style). The decryption key is XOR-masked with a KDF of
    /// the password at build time and recovered at runtime from the prompted
    /// password, so the key never exists in the file and the assembly cannot
    /// start without it. Implies --encrypt-functions. Console-subsystem EXEs
    /// only (a GUI process has no console to prompt on). Opt-in.
    #[arg(long)]
    password: Option<String>,

    /// .NET: inject decoy code - fake types full of never-called methods with
    /// valid junk arithmetic bodies (Babel/Eazfuscator "dead code injection"
    /// parity). Decompilers render them as real logic, burying the genuine
    /// methods in noise. Inert at runtime; safe for EXEs and DLLs. Opt-in.
    #[arg(long, default_value_t = false)]
    dotnet_decoy_code: bool,

    /// Emit N byte-distinct, behavior-identical builds of the output
    /// (derived per-variant seeds; each variant also embeds a distinct
    /// "variant i/N" watermark for leak tracing - a leaked copy identifies
    /// which distributed build it came from). Requires an explicit -o; the
    /// outputs are named <stem>_v1<ext> .. <stem>_vN<ext> (folder outputs
    /// become <dir>_v1 .. <dir>_vN).
    #[arg(long, default_value_t = 0, value_name = "N")]
    variants: u32,

    /// Inject decoy license checks: fake ValidateLicense / VerifyActivation
    /// routines with convincing failure strings ("Invalid license key.", ...)
    /// that misdirect crackers - patching them changes nothing because the
    /// real licensing (if any) lives elsewhere. .NET: a plausibly-named
    /// metadata type with valid IL bodies referencing fake #US strings;
    /// native PE: an embedded decoy string/code section. Combines freely
    /// with every other layer and with the real licensing switches.
    #[arg(long, default_value_t = false)]
    decoy_checks: bool,

    /// .NET: startup serial-key gate (ArmDot/VMProtect-style offline serials).
    /// The secret never ships - only its rolling-hash state is baked; the app
    /// prompts for a serial ("PAYLOAD-CHECK") at startup and validates it. Any
    /// serial minted with the same secret is accepted. Generate keys with
    /// --make-serial. Console-subsystem EXEs only. Opt-in.
    #[arg(long)]
    serial_secret: Option<String>,
    /// Generate N serial keys for --serial-secret and exit (no obfuscation).
    #[arg(long)]
    make_serial: Option<usize>,

    /// .NET: rename embedded resource names to random identifiers (hides
    /// "license.key"/"config.xml"-style names). Safe subset: only resources
    /// that are not ".resources" satellites and not referenced by a name
    /// literal are renamed, so resource loading keeps working. Opt-in.
    #[arg(long, default_value_t = false)]
    dotnet_rename_resources: bool,
    /// Opt out of CoreCLR whole-assembly bundle encryption (turns it back OFF
    /// under --max-protection, keeping the plaintext-IL output structure).
    #[arg(long, default_value_t = false)]
    no_bundle_encrypt: bool,
    /// Opt out of anti-debug (turns it back OFF under --max-protection).
    #[arg(long, default_value_t = false)]
    no_anti_debug: bool,
    /// Opt out of native code-region encryption (under --max-protection).
    #[arg(long, default_value_t = false)]
    no_encrypt_code: bool,
    /// Opt out of the native advanced-protection bundle (under --max-protection).
    #[arg(long, default_value_t = false)]
    no_advanced_protection: bool,
    /// Opt out of import obfuscation (under --max-protection).
    #[arg(long, default_value_t = false)]
    no_obfuscate_imports: bool,
    /// Opt out of string encryption (alias of --no-encrypt-strings; the
    /// positive layer is --protect-strings / --encrypt-strings).
    #[arg(long, default_value_t = false)]
    no_protect_strings: bool,

    /// .NET: low-entropy string obfuscation (MurkyStrings parity) - rotate
    /// printable-ASCII strings within the printable range instead of
    /// XOR-encrypting them, so the stored bytes stay text-like and evade
    /// entropy-based AV heuristics. Non-ASCII strings are left as-is.
    #[arg(long, default_value_t = false)]
    low_entropy_strings: bool,

    /// .NET: hide typeof() instructions (JIEJIE.NET parity): every
    /// `ldtoken T; call Type.GetTypeFromHandle` pair is rewritten in place to
    /// `ldc.i4 i; call <container>.GetType` - the type tokens live only in the
    /// injected container's static constructor, so call sites no longer name
    /// the types they use.
    #[arg(long, default_value_t = false)]
    dotnet_encrypt_typeof: bool,

    /// Sign managed outputs with this strong-name key file (.snk / CAPI
    /// PRIVATEKEYBLOB) instead of the built-in tool key (JIEJIE.NET snk=
    /// parity). De-signed batch assemblies are re-keyed to this key's public
    /// blob. The key size must match each assembly's existing strong-name
    /// directory (128 bytes = 1024-bit, the common case).
    #[arg(long, value_name = "PATH")]
    snk: Option<std::path::PathBuf>,

    /// Distribution lock: the protected app exits at startup once the date
    /// passes YYYY-MM-DD (valid through the given day). .NET: local time,
    /// checked by the injected module initializer. Native EXE/DLL: UTC day
    /// boundary, checked by a pre-entry stub (x86-64 images). Scripts:
    /// JS/Python/PowerShell/Batch check at startup in the local timezone.
    #[arg(long, value_name = "YYYY-MM-DD")]
    expire_date: Option<String>,

    /// Embargo date (YYYY-MM-DD): the application refuses to run BEFORE this
    /// date (the inverse of --expire-date) - for embargoed releases, beta
    /// schedules and time-delayed delivery. Native x64/x86 expiry-stub
    /// extension; combines with --expire-date to form a validity window.
    #[arg(long, value_name = "YYYY-MM-DD")]
    not_before: Option<String>,
    /// .NET: run-count trial - the app exits after N starts (counter kept in
    /// an obfuscated HKCU registry value written by the lock helper).
    #[arg(long)]
    trial_runs: Option<u32>,
    /// .NET: day-count trial - the first run stamps an obfuscated HKCU
    /// registry value; the app exits once N days have elapsed.
    #[arg(long)]
    trial_days: Option<u32>,
    /// .NET: emit N decoy VM bytecode programs (plausible junk entries in the
    /// encrypted blob with no backing method) so an analyst cannot tell which
    /// VM programs are real without tracing every stub.
    #[arg(long, default_value_t = 0)]
    vm_decoys: usize,
    /// .NET: emit N independent VM interpreter variants (own key set, opcode
    /// permutation and dispatch split each); virtualized methods are randomly
    /// assigned to one. 1..=4, default 1.
    #[arg(long, default_value_t = 1)]
    vm_interpreters: usize,

    /// Distribution lock: bind the app to one machine (ArmDot/IntelliProtector
    /// style). The value is the 16-hex-digit machine hash printed by
    /// --print-hwid on the target machine; the app exits at startup anywhere
    /// else. Fail-open when the machine guid cannot be read. .NET and native
    /// EXE/DLL (x86-64; asm SHA-1 over the MachineGuid).
    #[arg(long, value_name = "HEX16")]
    hwid_lock: Option<String>,

    /// Print this machine's hash for use with --hwid-lock, then exit.
    #[arg(long, default_value_t = false)]
    print_hwid: bool,

    /// License system (ArmDot style): private key (.snk) whose PUBLIC half is
    /// embedded in the app; at startup a signed <output-stem>.lic file must
    /// sit next to the app or it exits. Also signs licenses with
    /// --make-license. .NET and native EXE (x64 + x86; CryptoAPI RSA-SHA1
    /// verification; the native stub derives <exe-name>.lic at runtime).
    #[arg(long, value_name = "PATH")]
    license_key: Option<std::path::PathBuf>,

    /// With --make-license: bind the license to a machine hash (see
    /// --print-hwid) or "any" (default).
    #[arg(long, value_name = "HEX16|any")]
    license_hwid: Option<String>,

    /// With --make-license: expiry date, valid through YYYY-MM-DD.
    #[arg(long, value_name = "YYYY-MM-DD")]
    license_expire: Option<String>,

    /// Write a signed license file to this path, then exit (requires
    /// --license-key; optional --license-hwid / --license-expire).
    #[arg(long, value_name = "PATH")]
    make_license: Option<std::path::PathBuf>,

    /// .NET: reuse a small pool of short names across members (Obfuscar
    /// ReuseNames parity): methods share names where signatures differ
    /// (overloads), making decompiler call sites ambiguous. Metadata stays
    /// valid - collisions are tracked per type.
    #[arg(long, default_value_t = false)]
    dotnet_reuse_names: bool,

    /// .NET: prefix for generated rename identifiers (JIEJIE.NET
    /// prefixfortyperename/prefixformemberrename parity). The prefix replaces
    /// the leading random characters, keeping name lengths unchanged.
    /// Ignored in reversible-rename mode (--rename-password).
    #[arg(long, value_name = "P")]
    dotnet_rename_prefix: Option<String>,

    /// .NET: remove dead code (JIEJIE.NET DeadCode=Normal parity, conservative
    /// superset): private, non-virtual, non-generic IL methods with no custom
    /// attributes and no references anywhere (IL sites, accessors, MethodImpl,
    /// P/Invoke, MethodSpec, attribute ctors, entry point) are deleted and
    /// every method/param reference is remapped. Private methods invoked ONLY
    /// via reflection are removed too. Folder/multi-file mode.
    #[arg(long, default_value_t = false)]
    dotnet_remove_dead_code: bool,

}

/// PE DOS header structure
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct DosHeader {
    e_magic: u16,      // Magic number "MZ"
    e_cblp: u16,       // Bytes on last page of file
    e_cp: u16,         // Pages in file
    e_crlc: u16,       // Relocations
    e_cparhdr: u16,    // Size of header in paragraphs
    e_minalloc: u16,   // Minimum extra paragraphs needed
    e_maxalloc: u16,   // Maximum extra paragraphs needed
    e_ss: u16,         // Initial (relative) SS value
    e_sp: u16,         // Initial SP value
    e_csum: u16,       // Checksum
    e_ip: u16,         // Initial IP value
    e_cs: u16,         // Initial (relative) CS value
    e_lfarlc: u16,     // File address of relocation table
    e_ovno: u16,       // Overlay number
    e_res: [u16; 4],   // Reserved words
    e_oemid: u16,      // OEM identifier
    e_oeminfo: u16,    // OEM information
    e_res2: [u16; 10], // Reserved words
    e_lfanew: i32,     // File address of new exe header
}

/// PE file header (COFF header)
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct CoffHeader {
    machine: u16,
    number_of_sections: u16,
    time_date_stamp: u32,
    pointer_to_symbol_table: u32,
    number_of_symbols: u32,
    size_of_optional_header: u16,
    characteristics: u16,
}

/// PE section header
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SectionHeader {
    name: [u8; 8],
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
    pointer_to_relocations: u32,
    pointer_to_linenumbers: u32,
    number_of_relocations: u16,
    number_of_linenumbers: u16,
    characteristics: u32,
}

/// Console entry (console subsystem for a native CLI experience): with
/// arguments -> CLI, inheriting the parent console naturally; without ->
/// windowed UI, hiding the console window first when we own it (double-click),
/// so no console flash/leftover window appears.
/// Expand --preset into layer flags. Layers the caller already enabled
/// (explicitly or via --max-protection) are left untouched: presets only fill
/// the gaps. Unknown names are an error.
/// Parse a decimal or 0x-hex u32 (for --corflags).
fn parse_num_u32(s: &str) -> Result<u32> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Ok(u32::from_str_radix(h, 16).with_context(|| format!("bad hex number '{s}'"))?)
    } else {
        Ok(t.parse().with_context(|| format!("bad number '{s}'"))?)
    }
}

/// YYYY-MM-DD -> .NET DateTime ticks cutoff (valid THROUGH the date, local).
fn parse_expire_ticks(s: &str) -> Result<i64> {
    let parts: Vec<&str> = s.trim().split('-').collect();
    if parts.len() != 3 { anyhow::bail!("date flags expect YYYY-MM-DD, got '{s}'") }
    let y: i64 = parts[0].parse().with_context(|| format!("bad year in '{s}'"))?;
    let m: i64 = parts[1].parse().with_context(|| format!("bad month in '{s}'"))?;
    let d: i64 = parts[2].parse().with_context(|| format!("bad day in '{s}'"))?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) { anyhow::bail!("bad date '{s}' (expected YYYY-MM-DD)") }
    // Howard Hinnant's days_from_civil
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = if y2 >= 0 { y2 } else { y2 - 399 } / 400;
    let yoe = y2 - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe - 719468; // since 1970-01-01
    Ok((days + 719162 + 1) * 86400 * 10_000_000)
}

#[cfg(windows)]
fn machine_guid() -> Option<String> {
    extern "system" {
        fn RegGetValueW(hkey: usize, sub_key: *const u16, value: *const u16,
                        flags: u32, ty: *mut u32, data: *mut u16, size: *mut u32) -> i32;
    }
    const HKLM: usize = 0x8000_0002;
    const RRF_RT_REG_SZ: u32 = 0x2;
    let sub: Vec<u16> = r"SOFTWARE\Microsoft\Cryptography".encode_utf16().chain(std::iter::once(0)).collect();
    let val: Vec<u16> = "MachineGuid".encode_utf16().chain(std::iter::once(0)).collect();
    let mut size: u32 = 0;
    let rc = unsafe { RegGetValueW(HKLM, sub.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ,
        std::ptr::null_mut(), std::ptr::null_mut(), &mut size) };
    if rc != 0 || size == 0 { return None }
    let mut buf = vec![0u16; (size / 2) as usize + 1];
    let rc = unsafe { RegGetValueW(HKLM, sub.as_ptr(), val.as_ptr(), RRF_RT_REG_SZ,
        std::ptr::null_mut(), buf.as_mut_ptr(), &mut size) };
    if rc != 0 { return None }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16(&buf[..end]).ok()
}

/// The machine hash baked into --hwid-lock builds: first 8 bytes (LE) of
/// SHA1(utf8(MachineGuid)) - identical to the injected IL's computation.
fn hwid_hash_of(guid: &str) -> u64 {
    let h = sn_sign::sha1(guid.as_bytes());
    u64::from_le_bytes(h[0..8].try_into().unwrap())
}

/// Raw-bytes managed-entry-point check (for call sites where the PEFile's
/// data has been moved out).
fn raw_has_managed_entry(d: &[u8]) -> bool {
    (|| -> Option<bool> {
        let pe = u32::from_le_bytes(d.get(0x3C..0x40)?.try_into().ok()?) as usize;
        let opt = pe + 24;
        let magic = u16::from_le_bytes(d.get(opt..opt + 2)?.try_into().ok()?);
        let dd = opt + if magic == 0x10B { 96 } else { 112 };
        let cli_rva = u32::from_le_bytes(d.get(dd + 14 * 8..dd + 14 * 8 + 4)?.try_into().ok()?);
        if cli_rva == 0 { return Some(false) }
        let nsec = u16::from_le_bytes(d.get(pe + 6..pe + 8)?.try_into().ok()?) as usize;
        let opt_sz = u16::from_le_bytes(d.get(pe + 20..pe + 22)?.try_into().ok()?) as usize;
        let sh = opt + opt_sz;
        for i in 0..nsec {
            let s = sh + i * 40;
            let vs = u32::from_le_bytes(d.get(s + 8..s + 12)?.try_into().ok()?);
            let va = u32::from_le_bytes(d.get(s + 12..s + 16)?.try_into().ok()?);
            let rs = u32::from_le_bytes(d.get(s + 16..s + 20)?.try_into().ok()?);
            let rp = u32::from_le_bytes(d.get(s + 20..s + 24)?.try_into().ok()?);
            if va <= cli_rva && cli_rva < va + vs.max(rs) {
                let off = (rp + (cli_rva - va)) as usize;
                let t = u32::from_le_bytes(d.get(off + 20..off + 24)?.try_into().ok()?);
                return Some(t >> 24 == 0x06 && t & 0x00FF_FFFF != 0);
            }
        }
        Some(false)
    })()
    .unwrap_or(false)
}

/// Rolling hash of a serial secret - the STATE (seed) baked into the assembly.
/// MUST match the int-only module-initializer gate exactly (acc*31 + ch over
/// UTF-16 code units, wrapping i32) so a generated serial validates at runtime.
pub fn serial_rolling_seed(secret: &str) -> i32 {
    let mut acc: i32 = 0;
    for u in secret.encode_utf16() {
        acc = acc.wrapping_mul(31).wrapping_add(u as i32);
    }
    acc
}

/// Mint one offline serial "PAYLOAD-CHECK" for the given seed. The payload is 8
/// unambiguous uppercase alphanumerics; the check is the rolling hash of the
/// payload (seeded) rendered as 8 uppercase hex digits. The runtime rolls the
/// same hash over the typed payload and compares it to the parsed check.
fn gen_serial_key(seed: i32) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no I/O/0/1
    let mut rng = crate::obf_rng::rng();
    let payload: String = (0..8)
        .map(|_| ALPHA[rng.gen_range(0..ALPHA.len())] as char)
        .collect();
    let mut acc = seed;
    for u in payload.encode_utf16() {
        acc = acc.wrapping_mul(31).wrapping_add(u as i32);
    }
    format!("{}-{:08X}", payload, acc as u32)
}

fn build_lock_spec(args: &Args) -> Result<Option<dotnet::LockSpec>> {
    let expire_ticks = match &args.expire_date {
        Some(s) => Some(parse_expire_ticks(s)?),
        None => None,
    };
    let notbefore_ticks = match &args.not_before {
        Some(s) => Some(parse_expire_ticks(s)?),
        None => None,
    };
    let hwid_hash = match &args.hwid_lock {
        Some(s) => {
            let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            Some(u64::from_str_radix(t, 16).with_context(|| format!("bad --hwid-lock hex '{s}'"))?)
        }
        None => None,
    };
    let (lic_key_b64, lic_sig_len, lic_name) = match &args.license_key {
        Some(kp) => {
            let bytes = std::fs::read(kp)
                .with_context(|| format!("read license key {}", kp.display()))?;
            let k = sn_sign::parse_snk(&bytes)
                .map_err(|e| anyhow::anyhow!("--license-key {}: {e}", kp.display()))?;
            // strip the 12-byte Assembly.PublicKey prefix -> raw CAPI blob
            let capi = k.blob[12..].to_vec();
            let stem = args.output.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "app".to_string());
            (Some(zlib_b64::b64_encode(&capi)), (k.bits / 8) as u32,
             Some(format!("{stem}.lic")))
        }
        None => (None, 0, None),
    };
    if args.trial_runs == Some(0) || args.trial_days == Some(0) {
        println!("  [i] --trial-runs/--trial-days 0 means 'disabled' - the zero limit is dropped");
    }
    let trial_runs_req = args.trial_runs.filter(|&n| n > 0);
    let trial_days_req = args.trial_days.filter(|&n| n > 0);
    let (trial_runs, trial_days, trial_subkey, trial_val_runs, trial_val_days) =
        if trial_runs_req.is_some() || trial_days_req.is_some() {
            let mut g = crate::obf_rng::rng();
            let hx = |g: &mut crate::obf_rng::ObfRng| -> String {
                use rand::Rng;
                format!("{:08x}{:04x}", g.gen::<u32>(), g.gen::<u16>())
            };
            (trial_runs_req, trial_days_req,
             Some(format!("SOFTWARE\\{}", hx(&mut g))),
             Some(hx(&mut g)), Some(hx(&mut g)))
        } else {
            (None, None, None, None, None)
        };
    if expire_ticks.is_none() && notbefore_ticks.is_none() && hwid_hash.is_none() && lic_key_b64.is_none()
        && trial_runs.is_none() && trial_days.is_none() && !args.anti_vm { return Ok(None) }
    Ok(Some(dotnet::LockSpec { expire_ticks, notbefore_ticks, hwid_hash, lic_key_b64, lic_sig_len, lic_name,
        trial_runs, trial_days, trial_subkey, trial_val_runs, trial_val_days,
        vm_check: args.anti_vm }))
}

fn apply_preset(args: &mut Args) -> Result<()> {
    let Some(preset) = args.preset.take() else { return Ok(()) };
    if args.max_protection { return Ok(()); }
    let mut enable = |f: &mut bool| { if !*f { *f = true; } };
    match preset.as_str() {
        "safe" => {
            enable(&mut args.obfuscate_code);
            enable(&mut args.modify_timestamps);
            enable(&mut args.randomize_sections);
        }
        "balanced" => {
            enable(&mut args.obfuscate_code);
            enable(&mut args.modify_timestamps);
            enable(&mut args.randomize_sections);
            enable(&mut args.protect_strings);
            enable(&mut args.anti_debug);
        }
        "strong" => {
            enable(&mut args.obfuscate_code);
            enable(&mut args.modify_timestamps);
            enable(&mut args.randomize_sections);
            enable(&mut args.protect_strings);
            enable(&mut args.anti_debug);
            enable(&mut args.anti_tamper);
            enable(&mut args.obfuscate_imports);
            enable(&mut args.encrypt_functions);
            enable(&mut args.encrypt_resources);
            enable(&mut args.hide_calls);
        }
        "max" => args.max_protection = true,
        other => anyhow::bail!("unknown preset '{other}' (expected safe|balanced|strong|max)"),
    }
    Ok(())
}

/// Plan the (rva, len) ranges native_shield::encrypt_code_and_resources would
/// encrypt, WITHOUT applying anything - used by --steal-oep to avoid double-
/// encrypting the OEP. Empty when whole-function encryption is off.
fn plan_oep_cover(pe: &advanced_obfuscator::PEFile, functions: bool) -> Vec<(u32, u32)> {
    if !functions { return Vec::new() }
    native_shield::plan_function_ranges(pe)
        .map(|(_, r)| r)
        .unwrap_or_default()
}

/// IMAGE_FILE_DLL from the COFF characteristics: the native weaving engine is
/// verified on the controlled-call-path surface (exported functions invoked
/// through the DLL boundary), so DLLs get it by default under --weave while
/// exes stay opt-in (EXEOBF_NWEAVE=1) until the exit-path APC interaction is
/// resolved.
fn pe_is_dll(pe: &crate::advanced_obfuscator::PEFile) -> bool {
    let coff = pe.pe_header_offset + 4;
    pe.data.len() >= coff + 20
        && u16::from_le_bytes(pe.data[coff + 18..coff + 20].try_into().unwrap()) & 0x2000 != 0
}

/// Native weaving applicability for one --weave native image: EXEOBF_NWEAVE=0
/// forces off, =1 forces on, unset defaults to DLLs only - the verified
/// surface (controlled call paths). Native EXEs stay opt-in: some exes have
/// a poison region among their early plans (under investigation; the engine
/// caps plans at 16 by default and passes 10/10 on the nwexe fixture).
fn nweave_default_on(pe: &crate::advanced_obfuscator::PEFile) -> bool {
    match std::env::var_os("EXEOBF_NWEAVE").as_deref().and_then(|v| v.to_str()) {
        Some("0") => false,
        Some(_) => true,
        None => pe_is_dll(pe),
    }
}

fn main() -> Result<()> {
    let mut raw: Vec<std::ffi::OsString> = std::env::args_os().collect();
    // --decode-name is a pure utility that needs no input/output; clap still
    // models them as required, so supply a harmless dummy output when absent
    let has_decode = raw.iter().any(|a| a == "--decode-name" || a == "--translate-stack" || a == "--print-hwid" || a == "--make-license" || a == "--make-serial" || a == "--extract-watermark");
    let has_out = raw.iter().any(|a| a == "--output" || a == "-o"
        || a.to_string_lossy().starts_with("--output="));
    if has_decode && !has_out {
        raw.push("--output".into());
        raw.push("_decode_util_".into());
    }
    #[cfg(windows)]
    {
        #[link(name = "kernel32")]
        extern "system" {
            fn GetConsoleProcessList(lpdwProcessList: *mut u32, dwProcessCount: u32) -> u32;
            fn GetConsoleWindow() -> *mut std::ffi::c_void;
            fn FreeConsole() -> i32;
        }
    #[cfg(windows)]
    if raw.len() <= 1 || (raw.len() == 2 && raw[1] == "--gui-window") {
        // We are a console-subsystem process: started from a terminal we share
        // the shell's console; started any other way (Explorer double-click) the
        // OS gave us our own console. Neither hiding (cannot hide a hosted
        // Windows Terminal tab) nor FreeConsole (on current Windows builds it
        // breaks window creation for the rest of the process - child windows
        // end up with a dead fallback window procedure) works. Instead, when we
        // own the console, re-launch ourselves with CREATE_NO_WINDOW and exit:
        // the new process never gets a console, so no window appears and window
        // creation is completely normal. When we share the shell's console
        // (n >= 2) we run the GUI right here, alongside the shell.
        let is_relaunch = raw.len() == 2 && raw[1] == "--gui-window";
        unsafe {
            let mut list = [0u32; 16];
            let n = GetConsoleProcessList(list.as_mut_ptr(), 16);
            if n <= 1 && !is_relaunch {
                let exe = std::env::current_exe().unwrap_or_default();
                use std::os::windows::ffi::OsStrExt;
                let mut cmdline: Vec<u16> = exe.as_os_str().encode_wide().collect();
                cmdline.push(b' '.to_ascii_uppercase() as u16 ^ 0); // no-op placeholder
                cmdline.pop();
                cmdline.extend(" --gui-window".encode_utf16());
                cmdline.push(0);
                #[repr(C)]
                struct SUI { cb: u32, r: *const u16, d: *const u16, t: *const u16,
                             x: i32, y: i32, xs: i32, ys: i32, xc: i32, yc: i32,
                             fa: u32, fl: u32, s: u16, c2: u16, r2: *mut core::ffi::c_void,
                             i: *mut core::ffi::c_void, o: *mut core::ffi::c_void, e: *mut core::ffi::c_void }
                #[repr(C)]
                struct PI { p: *mut core::ffi::c_void, t: *mut core::ffi::c_void, pid: u32, tid: u32 }
                let mut si: SUI = std::mem::zeroed();
                si.cb = std::mem::size_of::<SUI>() as u32;
                let mut pi: PI = std::mem::zeroed();
                #[link(name = "kernel32")]
                extern "system" {
                    fn CreateProcessW(lpApplicationName: *const u16, lpCommandLine: *mut u16,
                                      a: *mut core::ffi::c_void, b: *mut core::ffi::c_void,
                                      inherit: i32, flags: u32, e: *mut core::ffi::c_void,
                                      dir: *const u16, si: *const SUI, pi: *mut PI) -> i32;
                }
                let ok = CreateProcessW(
                    std::ptr::null(),
                    cmdline.as_mut_ptr(),
                    std::ptr::null_mut(), std::ptr::null_mut(),
                    // DETACHED_PROCESS: the child does not join our console at
                    // all (CREATE_NO_WINDOW still inherits it, and a console
                    // disappearing mid-startup breaks window creation).
                    0, 0x0000_0008,
                    std::ptr::null_mut(), std::ptr::null(), &si, &mut pi,
                );
                if ok != 0 {
                    std::process::exit(0);
                }
                // Fall through to running the GUI here if the relaunch failed.
            }
        }
        std::process::exit(gui::run_gui());
    }
        // Parse here (not inside run_cli) so clap's error/help exits flush
        // stdout/stderr first: clap's Error::exit() would otherwise skip the
        // flush of a block-buffered stream bound to a pipe.
        // --gui-child is an internal marker (spawned by the GUI): consume it
        // before clap sees the command line.
        let raw2: Vec<std::ffi::OsString> =
            raw.into_iter().filter(|a| a != "--gui-child").collect();
        let code = match Args::try_parse_from(raw2) {
            Err(e) => {
                let code = e.exit_code();
                let _ = e.print();
                code
            }
            Ok(mut args) => {
                // Blazor WebAssembly host: auto-safe profile (see BLAZOR_SAFE).
                // Detected from the publish-folder layout before any layer is
                // enabled so --max-protection can be shaped around it.
                if detect_blazor_host(&args.input) {
                    BLAZOR_SAFE.store(true, std::sync::atomic::Ordering::Relaxed);
                    println!("  [i] Blazor WebAssembly host detected - applying Blazor-safe profile:");
                    println!("      IL rewrite skipped (mono interpreter cannot execute transformed IL),");
                    println!("      weave composes with IL-virtualization layers, type names kept");
                    println!("      (mono/JS glue resolve components and entry types by name).");
                    println!("      Weaving and the IL-virtualization layers stay opt-in (EXEOBF_WEAVE_LAZY=1).");
                }
                // --max-protection enables every protection layer (mirrors the
                // wasm pipeline's default and the old wasm_obfuscator switch).
                if args.max_protection {
                    if !blazor_safe() || args.encrypt_strings || args.protect_strings {
                        args.protect_strings = true;
                    }
                    // Blazor host: anti-tamper/anti-debug inject module
                    // initializers whose framework MemberRefs (facade-scoped,
                    // e.g. System.Environment.Exit) mono's strict loader
                    // cannot resolve (MissingMethodException at <Module> cctor
                    // time) - skipped on Blazor unless explicitly requested.
                    // Blazor host: only the base pipeline + execution weaving
                    // are auto-enabled under max - every layer that injects a
                    // module initializer or framework MemberRefs (anti-tamper,
                    // anti-debug, resource/code/function encryption) breaks
                    // mono's strict loader (MissingMethodException at <Module>
                    // cctor). Explicitly requested layers still apply.
                    let bz = blazor_safe();
                    if !bz || args.anti_tamper { args.anti_tamper = true; }
                    if !bz || args.anti_debug { args.anti_debug = true; }
                    if !bz || args.encrypt_functions { args.encrypt_functions = true; }
                    if !bz || args.encrypt_resources { args.encrypt_resources = true; }
                    if !bz || args.encrypt_code { args.encrypt_code = true; }
                    if !bz || args.advanced_protection { args.advanced_protection = true; }
                    if !bz || args.obfuscate_imports { args.obfuscate_imports = true; }
                    // Blazor host: the mono loader resolves by name and does not
                    // follow facade references the way CoreCLR does - the IL
                    // metadata-surgery layers (lazy/vm/bundle decryptors inject
                    // module initializers whose framework MemberRefs mono fails
                    // on, e.g. MissingMethodException for System.Environment.Exit)
                    // are skipped on Blazor unless explicitly requested.
                    let blazor_host = blazor_safe();
                    let explicit_ilmeta = args.dotnet_lazy_decrypt || args.dotnet_vm
                        || args.dotnet_bundle_encrypt || args.dotnet_consts_array
                        || args.dotnet_encrypt_typeof;
                    if !blazor_host || explicit_ilmeta {
                    // proven .NET layers (no-ops on native inputs): bodies stay
                    // encrypted at rest with gated first-call decryption, plus
                    // control-flow flattening and decompiler-unreadable names
                    args.dotnet_lazy_decrypt = true;
                    args.dotnet_flatten = true;
                    args.dotnet_unicode_names = true;
                    // validated .NET additions: typeof()/methodof/fieldof
                    // token hiding (conservative same-size rewrite) and
                    // Obfuscar-style name reuse (validity-tracked pools)
                    args.dotnet_encrypt_typeof = true;
                    args.dotnet_reuse_names = true;
                    args.dotnet_consts_array = true;
                    // general-purpose metadata/call-graph obfuscation (pure IL /
                    // metadata transforms, no targeted deployment assumptions):
                    // member-row shuffle + call indirection via static proxies.
                    // Opt out with --no-member-order / --no-ref-proxy.
                    args.member_order = true;
                    args.dotnet_ref_proxy = true;
                    // IL virtualization (the custom-bytecode VM) - validated stable
                    // across the full regression + stress matrix; no-op on non-.NET
                    args.dotnet_vm = true;
                    // .NET 5+/CoreCLR: per-method body encryption is impossible
                    // (the CoreCLR loader maps assemblies read-read), so max-protection
                    // hides ALL bodies via whole-assembly bundle encryption instead.
                    // No-op on .NET Framework (which uses --encrypt-functions above).
                    args.dotnet_bundle_encrypt = true;
                    }
                    // AntiDe4dot decoy: a bare ConfusedByAttribute TypeDef (never
                    // resolved during attribute enumeration), now safe for WinForms /
                    // WPF / Blazor / ASP.NET / CoreCLR and DLLs - included here.
                    if !bz || args.decoy_checks { args.dotnet_decoy = true; }
                }
                match run_cli(args) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("Error: {e:?}");
                        1
                    }
                }
            }
        };
        use std::io::Write;
        let _ = std::io::stdout().flush();
        let _ = std::io::stderr().flush();
        std::process::exit(code);
    }
    #[cfg(not(windows))]
    {
        let code = match Args::try_parse_from(raw) {
            Err(e) => {
                let code = e.exit_code();
                let _ = e.print();
                code
            }
            Ok(mut args) => {
                // --max-protection enables every protection layer (mirrors the
                // wasm pipeline's default and the old wasm_obfuscator switch).
                if args.max_protection {
                    args.protect_strings = true;
                    args.anti_tamper = true;
                    args.anti_debug = true;
                    args.encrypt_functions = true;
                    args.encrypt_resources = true;
                    args.encrypt_code = true;
                    args.advanced_protection = true;
                    args.obfuscate_imports = true;
                    // proven .NET layers (no-ops on native inputs): bodies stay
                    // encrypted at rest with gated first-call decryption, plus
                    // control-flow flattening and decompiler-unreadable names
                    args.dotnet_lazy_decrypt = true;
                    args.dotnet_flatten = true;
                    args.dotnet_unicode_names = true;
                    // validated .NET additions: typeof()/methodof/fieldof
                    // token hiding (conservative same-size rewrite) and
                    // Obfuscar-style name reuse (validity-tracked pools)
                    args.dotnet_encrypt_typeof = true;
                    args.dotnet_reuse_names = true;
                    args.dotnet_consts_array = true;
                    // general-purpose metadata/call-graph obfuscation (pure IL /
                    // metadata transforms, no targeted deployment assumptions):
                    // member-row shuffle + call indirection via static proxies.
                    // Opt out with --no-member-order / --no-ref-proxy.
                    args.member_order = true;
                    args.dotnet_ref_proxy = true;
                    // IL virtualization (the custom-bytecode VM) - validated stable
                    // across the full regression + stress matrix; no-op on non-.NET
                    args.dotnet_vm = true;
                    // AntiDe4dot decoy: a bare ConfusedByAttribute TypeDef (never
                    // resolved during attribute enumeration), now safe for WinForms /
                    // WPF / Blazor / ASP.NET / CoreCLR and DLLs - included here.
                    args.dotnet_decoy = true;
                    // .NET 5+/CoreCLR: per-method body encryption is impossible
                    // (the CoreCLR loader maps assemblies read-only), so max-protection
                    // hides ALL bodies via whole-assembly bundle encryption instead.
                    // No-op on .NET Framework (which uses --encrypt-functions above).
                    args.dotnet_bundle_encrypt = true;
                }
                match run_cli(args) {
                    Ok(()) => 0,
                    Err(e) => {
                        eprintln!("Error: {e:?}");
                        1
                    }
                }
            }
        };
        std::process::exit(code);
    }
}

/// WASM pipeline entry (ported from wasm_obfuscator). Obfuscation applies the
/// full --max-protection layer set (all string/code/anti-debug/integrity
/// layers, max intensity, 10 bogus functions) and writes ONE .wasm file.
/// Compression (-c) uses WZ1 in --single form: a self-contained .wasm plus a
/// glue .js written next to it (two files in the output folder).
fn run_wasm(input: &std::path::Path, output: &std::path::Path, compress: bool, args: &Args) -> Result<()> {
    if compress {
        println!("[WASM] compressing {} (WZ1, self-contained + glue js)...", input.display());
        let exp_ms = args.expire_date.as_ref()
            .and_then(|ds| expiry_lock::expiry_filetime(ds).ok())
            .map(|ft| ft / 10_000 - 11_644_473_600_000);
        return wasm::compress_cmd::run(input, output, true, true, false, exp_ms, args.anti_tamper,
            args.serial_secret.as_ref().map(|s| serial_rolling_seed(s)),
            pipeline::parse_pwd_arg(args));
    }
    obfuscate_wasm_one(input, output, args)
}

/// Obfuscate ONE .wasm module with the layer switches (shared by the
/// single-file wasm route and the mixed coordinator). Export and import
/// names are NEVER renamed - JS glue in the same set binds to them.
pub fn obfuscate_wasm_one(input: &std::path::Path, output: &std::path::Path, args: &Args) -> Result<()> {
    use wasm::obfuscator::WasmObfuscator;

    // Layer switches. With NONE of the layer switches given, the wasm pipeline
    // defaults to the full --max-protection set (its original contract). When
    // any layer switch IS given (e.g. the GUI always passes its checkboxes),
    // exactly the requested layers are applied. Mapping to wasm layers:
    //   --protect-strings / --encrypt-strings -> data-segment encryption (multi-layer)
    //   --encrypt-resources                   -> data-segment encryption (wasm data
    //                                            segments hold both strings and
    //                                            resources, so the two share the layer)
    //   --encrypt-functions                   -> function-body obfuscation (code +
    //                                            advanced code layers, bogus functions)
    //   --anti-debug                          -> anti-debug function injection
    //   --anti-tamper                         -> runtime integrity check layer
    // --no-encrypt-strings is an explicit opt-out of the string layer.
    let any_layer_switch = args.encrypt_strings || args.protect_strings || args.anti_tamper
        || args.anti_debug || args.encrypt_functions || args.encrypt_resources
        || args.obfuscate_code;
    let maxp = !any_layer_switch;
    let strings    = (maxp || args.encrypt_strings || args.protect_strings) && !args.no_encrypt_strings;
    let functions  = (maxp || args.encrypt_functions || args.obfuscate_code) && !args.no_obfuscate_code;
    let resources  = maxp || args.encrypt_resources;
    let anti_debug = (maxp || args.anti_debug) && !args.no_anti_debug;
    let integrity  = (maxp || args.anti_tamper) && !args.no_anti_tamper;
    let data_crypt = strings || resources;

    // Standard strategy rules for wasm: library = module file stem. Feature
    // overrides (strings/functions/resources/antiDebug/antiTamper -> layers)
    // resolve last-rule-wins; `strings` literals keep their data segments
    // plaintext; `exports` declares keeps as a guard (exports are not renamed).
    let wasm_rules = crate::rules::load_rules(args.rules.as_deref(), input.parent())?;
    let stem = input.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let wasm_matched = crate::rules::rules_for_lib(&wasm_rules, "wasm", &stem);
    // rule-adjusted shadows (the banner below prints these, staying truthful)
    #[allow(unused_mut)]
    let (mut strings, mut functions, mut resources, mut anti_debug, mut integrity) =
        (strings, functions, resources, anti_debug, integrity);
    for (feat, val) in crate::rules::feature_overrides(&wasm_matched) {
        if val != "off" { continue; }
        match feat.as_str() {
            "strings" => strings = false,
            "functions" => functions = false,
            "resources" => resources = false,
            "antidebug" => anti_debug = false,
            "antitamper" => integrity = false,
            other => println!("  [i] strategy rules: feature '{}' not applicable to wasm - ignored", other),
        }
    }
    let keep_literals: std::collections::HashSet<String> =
        crate::rules::keep_strings(&wasm_matched).into_iter().collect();
    if !wasm_matched.is_empty() {
        println!("  [i] strategy rules: {} rule(s) match module '{}'",
            wasm_matched.len(), stem);
    }

    println!("🔒 WASM Obfuscator{}", if maxp { " (max protection)" } else { "" });
    println!("Input:  {:?}", input);
    println!("Output: {:?}", output);
    println!("  • String encryption (multi-layer): {}", if strings { "✓" } else { "✗" });
    println!("  • Resource encryption (data segs): {}", if resources { "✓" } else { "✗" });
    println!("  • Function obfuscation:            {}", if functions { "✓" } else { "✗" });
    println!("  • Variable encryption:             {}", if functions { "✓" } else { "✗" });
    println!("  • Execution weaving (VM):          {}", if (functions || args.weave) && !args.no_vm { "✓" } else { "✗" });
    println!("  • Anti-debugging:                  {}", if anti_debug { "✓" } else { "✗" });
    println!("  • Integrity check:                 {}", if integrity { "✓" } else { "✗" });
    println!("  • Call hiding (call_indirect):     {}", if args.hide_calls && functions { "✓" } else { "✗" });
    println!("  • Decoy checks:                    {}", if args.decoy_checks { "✓" } else { "✗" });

    let bytes = std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
    if bytes.len() < 8 || &bytes[0..4] != b"\x00asm" {
        anyhow::bail!("input is not a .wasm module (bad magic)");
    }
    let original = bytes.len();
    // draw the module seed from the global RNG so --seed makes wasm builds
    // reproducible too (unseeded draws stay random)
    let wasm_seed: u64 = rand::Rng::gen(&mut crate::obf_rng::rng());
    let (obfuscated, woven) = WasmObfuscator::new(Some(wasm_seed)).obfuscate_advanced(
        &bytes,
        (strings || resources) && data_crypt, // data-segment encryption
        functions,                                // function-body obfuscation
        strings,                                  // multi-layer string encryption
        anti_debug,
        integrity,
        functions,                                // advanced code obfuscation
        if functions { 10 } else { 0 },           // bogus functions: part of the code layer
        10,
        functions,                                // variable encryption (globals + locals)
        (functions || args.weave) && !args.no_vm, // weaving: --weave or the code layer; --no-vm opts out
        &keep_literals,
        args.hide_calls,                          // call -> call_indirect indirection
        if args.decoy_checks { 3 } else { 0 },    // decoy check-shaped functions
    )?;
    if args.weave {
        if woven > 0 {
            println!("  [✓] execution weaving - {woven} function(s) virtualized into interpreter bytecode");
        } else {
            println!("  [i] execution weaving - no eligible functions (all-i32 straight-line leaf bodies)");
        }
    }
    let mut obfuscated = obfuscated;
    // --watermark: a trailing custom section (id 0) is legal wasm and ignored
    // by every runtime; --extract-watermark finds the marker bytes.
    if let Some(wm) = &args.watermark {
        let marker = crate::watermark::marker(wm);
        let name = b"exeobf.wm";
        let mut payload = Vec::with_capacity(name.len() + marker.len() + 2);
        payload.push(name.len() as u8);
        payload.extend_from_slice(name);
        payload.extend_from_slice(marker.as_bytes());
        obfuscated.push(0u8); // custom section id
        let mut n = payload.len();
        loop { // LEB128 size
            let mut b = (n & 0x7F) as u8;
            n >>= 7;
            if n != 0 { b |= 0x80; }
            obfuscated.push(b);
            if n == 0 { break }
        }
        obfuscated.extend_from_slice(&payload);
        println!("  [ok] watermark embedded (custom section)");
    }
    // ---- JS runtime guards (--expire-date / --not-before / --serial-secret /
    // --password / --anti-tamper whole-file / --anti-vm / --trial-*): a bare
    // wasm module has no time source or host identity, but its JS host does.
    // The guards are prepended to the carried wasm-bindgen glue (or emitted as
    // a standalone side-effect module for glue-less wasm) and run at module
    // evaluation, before init() can complete.
    let guard_spec = {
        use wasm::glue_guards::GuardSpec;
        let to_ms = |ds: &String| expiry_lock::expiry_filetime(ds).ok()
            .map(|ft| ft / 10_000 - 11_644_473_600_000u64);
        let fnv = {
            let mut h: u32 = 0x811c_9dc5;
            for &b in &obfuscated { h ^= b as u32; h = h.wrapping_mul(0x0100_0193); }
            h
        };
        let mut op = output.to_path_buf();
        if op.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("wasm")) != Some(true) {
            op.set_extension("wasm");
        }
        let out_name = op.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        GuardSpec {
            expire_ms: args.expire_date.as_ref().and_then(to_ms),
            not_before_ms: args.not_before.as_ref().and_then(to_ms),
            serial_seed: args.serial_secret.as_ref().map(|s| serial_rolling_seed(s) as u32),
            password_digest: pipeline::parse_pwd_arg(args),
            tamper: if args.anti_tamper || args.self_defending { Some((out_name, fnv)) } else { None },
            anti_vm: args.anti_vm,
            trial_runs: args.trial_runs.filter(|&n| n > 0),
            trial_days: args.trial_days.filter(|&n| n > 0),
        }
    };
    let guards_js = guard_spec.emit();
    if !guards_js.is_empty() {
        println!("  • JS runtime guards (glue):        ✓ (expire/not-before/serial/password/tamper/anti-vm/trial as selected)");
    }
    // switches with no wasm meaning: say so instead of silently ignoring
    {
        let mut na: Vec<&str> = Vec::new();
        if args.hwid_lock.is_some() { na.push("--hwid-lock (no stable machine id in a browser/wasm host)") }
        if args.license_key.is_some() { na.push("--license-key (no license-file host in wasm; use --serial-secret)") }
        if args.anti_dump { na.push("--anti-dump (wasm memory is host-managed)") }
        if args.vm_entry { na.push("--vm-entry (wasm VM layer already covers eligible functions; use --no-vm to disable)") }
        if !na.is_empty() {
            println!("  [i] not applicable to wasm, ignored: {}", na.join(", "));
        }
    }
    let mut out = output.to_path_buf();
    if out.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("wasm")) != Some(true) {
        out.set_extension("wasm");
    }
    std::fs::write(&out, &obfuscated).with_context(|| format!("write {}", out.display()))?;
    // wasm-bindgen modules are useless without their JS glue: when the input
    // has a sibling glue file (strongdb_wasm_bg.wasm -> strongdb_wasm.js),
    // carry it next to the output and retarget its wasm-filename references
    // when the output name differs. The module's import/export names are
    // never renamed, so the verbatim glue keeps binding.
    if let Some(in_name) = input.file_name().map(|n| n.to_string_lossy().into_owned()) {
        let in_dir = input.parent().unwrap_or_else(|| std::path::Path::new("."));
        let stem = input.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let base = stem.strip_suffix("_bg").unwrap_or(&stem);
        let mut glue_src: Option<std::path::PathBuf> = None;
        for cand in [format!("{}.js", base), format!("{}.mjs", base),
                     format!("{}.js", stem), format!("{}.mjs", stem)] {
            let p = in_dir.join(&cand);
            if p.is_file() { glue_src = Some(p); break }
        }
        if let Some(gsrc) = glue_src {
            let gname = gsrc.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let gdst = out.parent().unwrap_or_else(|| std::path::Path::new(".")).join(&gname);
            // when guards are active the glue is (re)written even if the file
            // already sits beside the output, so the gates actually land
            let same = guards_js.is_empty()
                && std::fs::canonicalize(&gsrc).ok() == std::fs::canonicalize(&gdst).ok().filter(|_| gdst.exists());
            if !same {
                match std::fs::read_to_string(&gsrc) {
                    Ok(mut txt) => {
                        if !guards_js.is_empty() && !txt.contains("exe_obfuscator runtime guards") {
                            txt = format!("{}{}", guards_js, txt);
                            println!("  [✓] runtime guards embedded in glue");
                        }
                        let out_name = out.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                        if out_name != in_name && txt.contains(&in_name) {
                            txt = txt.replace(&in_name, &out_name);
                            println!("  [i] glue retargeted: '{}' -> '{}'", in_name, out_name);
                        }
                        match std::fs::write(&gdst, txt) {
                            Ok(_) => println!("  [✓] wasm-bindgen glue carried: {}", gdst.display()),
                            Err(e) => println!("  [!] glue copy failed ({}): copy {} beside the output manually", e, gsrc.display()),
                        }
                    }
                    Err(e) => println!("  [!] glue read failed ({}): copy {} beside the output manually", e, gsrc.display()),
                }
            }
        } else if !guards_js.is_empty() {
            // no wasm-bindgen glue: emit the guards as a standalone
            // side-effect module the host imports before loading the wasm
            let gdst = out.with_extension("guards.js");
            match std::fs::write(&gdst, &guards_js) {
                Ok(_) => println!("  [✓] runtime guards module: {} (import it before loading the wasm)", gdst.display()),
                Err(e) => println!("  [!] guards module write failed: {}", e),
            }
        }
    }
    println!("✓ Obfuscated wasm saved to: {:?} ({} bytes -> {} bytes, {:.1}%)",
             out, original, obfuscated.len(), 100.0 * obfuscated.len() as f64 / original as f64);
    Ok(())
}

/// Batch / PowerShell script obfuscation flow.
/// Python source/bytecode obfuscation routing.
/// Read a script source, stripping a leading UTF-8 BOM. The BOM char would
/// otherwise leak into the token stream and glue onto the first identifier,
/// corrupting the script (observed on .ps1/.py inputs). PowerShell outputs
/// get their BOM back at write time so PowerShell 5.1 keeps reading UTF-8.
/// True when the PE carries an MUI configuration resource (resource TYPE
/// named "MUI"). BeginUpdateResource rebuilds the resource section, which
/// re-enables MUI satellite redirection for the stamped copy - the satellite
/// lookup then fails on the renamed/obfuscated file and the app errors at
/// startup ("The specified resource type cannot be found in the image file",
/// observed on whoami.exe + --product-name). Plain obfuscation is unaffected
/// because the stale MUI checksum already disables the redirection there.
fn pe_has_mui_resource(data: &[u8]) -> bool {
    let Ok(pe) = advanced_obfuscator::PEFile::parse(data.to_vec()) else { return false };
    let rd = |o: usize| -> u32 {
        if o + 4 <= pe.data.len() { u32::from_le_bytes(pe.data[o..o + 4].try_into().unwrap()) } else { 0 }
    };
    let Some(rsrc) = pe.sections.iter().find(|s| s.name.starts_with(".rsrc")) else { return false };
    let base = rsrc.raw_address as usize;
    if base + 16 > pe.data.len() { return false }
    let named = u16::from_le_bytes([pe.data[base + 12], pe.data[base + 13]]) as usize;
    for i in 0..named {
        let e = base + 16 + i * 8;
        if e + 8 > pe.data.len() { return false }
        let name = rd(e);
        if name & 0x8000_0000 == 0 { continue }
        let noff = base + (name & 0x7FFF_FFFF) as usize;
        if noff + 2 > pe.data.len() { continue }
        let ln = u16::from_le_bytes([pe.data[noff], pe.data[noff + 1]]) as usize;
        if noff + 2 + ln * 2 > pe.data.len() { continue }
        let s: String = (0..ln)
            .map(|k| u16::from_le_bytes([pe.data[noff + 2 + k * 2], pe.data[noff + 3 + k * 2]]) as u8 as char)
            .collect();
        if s.eq_ignore_ascii_case("MUI") { return true }
    }
    false
}

fn read_source(p: &std::path::Path) -> Result<String> {
    let s = std::fs::read_to_string(p).map_err(|e| {
        if e.to_string().contains("valid UTF-8") {
            anyhow::anyhow!("read {}: not valid UTF-8 - save the script as UTF-8 (a BOM is fine) before obfuscating; ANSI/legacy-encoded sources would be corrupted", p.display())
        } else {
            anyhow::anyhow!("read {}: {e}", p.display())
        }
    })?;
    Ok(s.trim_start_matches(char::from_u32(0xFEFF).unwrap()).to_string())
}

fn input_had_utf8_bom(p: &std::path::Path) -> bool {
    std::fs::read(p).map(|d| d.starts_with(&[0xEF, 0xBB, 0xBF])).unwrap_or(false)
}

/// Locks that need a native/managed process or a machine identity: say so
/// where they cannot apply (markup keeps all three; python/JS/batch/ps now
/// implement the locks, so only --anti-dump warns there).
fn warn_locks_unsupported(args: &Args, kind: &str) {
    let mut na: Vec<&str> = Vec::new();
    if kind == "markup" {
        if args.hwid_lock.is_some() { na.push("--hwid-lock (no machine identity in the browser)") }
        if args.license_key.is_some() { na.push("--license-key (no machine identity in the browser)") }
    }
    if args.anti_dump { na.push("--anti-dump") }
    if !na.is_empty() {
        println!("  [i] not applicable to {}, ignored: {}", kind, na.join(", "));
    }
}

fn run_python(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    let r = run_python_inner(inputs, output, args);
    // Python rename map (same "orig -> renamed" format as the .NET maps), so
    // --translate-stack decodes python tracebacks too.
    if r.is_ok() {
        let map = py_obf::last_rename_map();
        if !map.is_empty() {
            let mut body = format!("rename map ({} identifiers)\n", map.len());
            for (orig, new) in &map {
                body.push_str(&format!("{} -> {}\n", orig, new));
            }
            let mpath = if output.is_dir() {
                output.join("rename-map.txt")
            } else {
                output.with_file_name(format!(
                    "{}.rename-map.txt",
                    output.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "out".into())))
            };
            match std::fs::write(&mpath, body) {
                Ok(()) => println!("  [✓] python rename map: {}", mpath.display()),
                Err(e) => println!("  [!] python rename map write failed: {e}"),
            }
        }
    }
    r
}

fn run_python_inner(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    warn_locks_unsupported(args, "python scripts");
    let input = &inputs[0];
    let ext = input.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();

    let stem = input.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let rules = crate::rules::load_rules(args.rules.as_deref(), input.parent())?;
    let matched = crate::rules::rules_for_lib(&rules, "python", &stem);
    let feats = crate::rules::feature_overrides(&matched);
    let keep: std::collections::HashSet<String> = crate::rules::keep_strings(&matched).into_iter().collect();

    // multiple .py without -c: folder obfuscation with ONE cross-file rename
    // plan - names map identically in every file so imports between them work
    if inputs.len() > 1 && !args.compress {
        anyhow::ensure!(ext == "py", "multi-file python obfuscation needs .py sources (got .pyc)");
        let mut sources = Vec::with_capacity(inputs.len());
        let mut total = 0usize;
        for p in inputs {
            let s = read_source(p).with_context(|| format!("read {}", p.display()))?;
            total += s.len();
            sources.push(s);
        }
        let str_off2 = feats.get("strings").map(|v| v == "off").unwrap_or(false);
        let mut opts = pipeline::py_opts(args, keep.clone());
        opts.obfuscate_strings = opts.obfuscate_strings && !str_off2 && !args.no_encrypt_strings;
        let outs = py_obf::obfuscate_python_multi(&sources, &opts)?;
        std::fs::create_dir_all(output).with_context(|| format!("mkdir {}", output.display()))?;
        for (p, o) in inputs.iter().zip(outs.iter()) {
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, o).with_context(|| format!("write {}", dest.display()))?;
            let _ = py_obf::obfuscate_python_lex_check(o)?;
        }
        println!("Python folder obfuscation ({} files, cross-file-consistent renames)", inputs.len());
        println!("Input:  {:?}", inputs);
        println!("Output: {:?} ({} source bytes)", output, total);
        return Ok(());
    }

    if args.compress {
        // -c on python = minify/bundle (like JS/TS). With layer switches the
        // files are obfuscated FIRST (one cross-file rename plan), then
        // concatenated and minified into a single obfuscated bundle.
        let layer_flags = args.encrypt_strings || args.protect_strings
            || args.anti_debug || args.encrypt_functions || args.max_protection || args.stealth;
        // concatenation cannot satisfy imports BETWEEN the bundled files;
        // refuse instead of emitting a bundle that dies at runtime (use
        // folder mode for multi-module packages)
        if inputs.len() > 1 {
            let stems: std::collections::HashSet<String> = inputs.iter()
                .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
                .collect();
            for p in inputs {
                let data = read_source(p).with_context(|| format!("read {}", p.display()))?;
                let own = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                for stem in &stems {
                    if stem == &own { continue; }
                    if data.contains(&format!("from {stem} import"))
                        || data.contains(&format!("import {stem}
"))
                        || data.contains(&format!("import {stem}."))
                        || data.trim_end().ends_with(&format!("import {stem}"))
                    {
                        anyhow::bail!(
                            "cannot bundle {}: it imports '{stem}', which is also being bundled. Concatenation cannot resolve cross-file imports - obfuscate the set into a folder instead (drop -c, give -o a directory).",
                            p.display());
                    }
                }
            }
        }
        let mut combined = String::new();
        let mut total = 0usize;
        if layer_flags && ext == "py" {
            let mut sources = Vec::with_capacity(inputs.len());
            for p in inputs {
                let s = read_source(p).with_context(|| format!("read {}", p.display()))?;
                total += s.len();
                sources.push(s);
            }

            // this branch only runs with layer switches: the string layer is
            // on unless explicitly opted out
            let mut opts = pipeline::py_opts(args, keep.clone());
            opts.obfuscate_strings = !args.no_encrypt_strings;
            for o in py_obf::obfuscate_python_multi(&sources, &opts)? {
                combined.push_str(&o);
                combined.push_str("\n");            }
        } else {
            for p in inputs {
                let data = std::fs::read(p).with_context(|| format!("read {}", p.display()))?;
                total += data.len();
                if p.extension().map(|e| e.to_string_lossy().to_lowercase()).map(|e| e == "pyc").unwrap_or(false) {
                    let r = pyc_obf::obfuscate_pyc(&data)?;
                    combined.push_str(&r.wrapper);
                } else {
                    combined.push_str(&String::from_utf8_lossy(&data));
                }
                combined.push_str("\n");
            }
        }
        let out = py_obf::minify_python(&combined)?;
        let out_path = py_out_path(output, "py");
        std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
        println!("🐍 Python minify (compression switch)");
        println!("Input:  {:?}", inputs);
        println!("Output: {:?} ({} bytes -> {} bytes, {:.1}%)",
                 out_path, total, out.len(), 100.0 * out.len() as f64 / total.max(1) as f64);
        return Ok(());
    }
    let stem = input.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();

    if ext == "pyc" {
        let data = std::fs::read(input).with_context(|| format!("read {}", input.display()))?;
        let r = pyc_obf::obfuscate_pyc(&data)?;
        let out_path = py_out_path(output, "py");
        std::fs::write(&out_path, &r.wrapper).with_context(|| format!("write {}", out_path.display()))?;
        println!("🐍 Python bytecode obfuscation (marshal string-const encryption)");
        println!("Input:  {:?}", input);
        println!("Output: {:?} (self-decrypting wrapper; run with the SAME python version)", out_path);
        println!("  • Encrypted string consts: {} ({} bytes)", r.encrypted_strings, r.encrypted_bytes);
        println!("  • Scrubbed co_filename paths: {}, zeroed line tables (anti-decompiler): {}", r.scrubbed_paths, r.zeroed_linetables);
        return Ok(());
    }

    // .py source
    let src = read_source(input).with_context(|| format!("read {}", input.display()))?;
    let str_off = feats.get("strings").map(|v| v == "off").unwrap_or(false);
    let mut opts = pipeline::py_opts(args, keep);
    opts.obfuscate_strings = opts.obfuscate_strings && !str_off && !args.no_encrypt_strings;
    let out = py_obf::obfuscate_python(&src, &opts)?;
    // self-check: the obfuscated output must still tokenize
    let _ = py_obf::obfuscate_python_lex_check(&out)?;
    let out_path = py_out_path(output, "py");
    std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
    println!("🐍 Python source obfuscation (token transforms)");
    println!("Input:  {:?}", input);
    println!("Output: {:?} ({} bytes -> {} bytes)", out_path, src.len(), out.len());
    println!("  • String literals: {}", if opts.obfuscate_strings { "✓" } else { "✗" });
    println!("  • Numbers -> expressions: ✓");
    println!("  • Identifier renaming: {}", if opts.rename_identifiers { "✓" } else { "✗" });
    println!("  • Anti-debug snippet: {}", if opts.anti_debug { "✓" } else { "✗" });
    Ok(())
}

fn py_out_path(output: &std::path::Path, ext: &str) -> std::path::PathBuf {
    let mut p = output.to_path_buf();
    if p.extension().and_then(|e| e.to_str()).map(|e| !e.eq_ignore_ascii_case(ext)).unwrap_or(true) {
        p.set_extension(ext);
    }
    p
}

/// Mixed entry: batch + powershell + python files in one invocation.
/// Without -c: obfuscates everything into an output FOLDER (batch files share
/// one rename plan, python files share one plan, powershell per-file).
/// With -c: minifies each file into the output folder (a single bundle across
/// different runtimes would not be runnable).
fn run_mixed_scripts_py(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    use script_obf::ScriptKind;
    std::fs::create_dir_all(output).with_context(|| format!("mkdir {}", output.display()))?;

    let kind_of = |p: &std::path::PathBuf| -> Option<ScriptKind> {
        ScriptKind::from_name(&p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
    };

    if args.compress {
        if inputs.iter().any(|p| crate::pipeline::classify(p) == Some(crate::pipeline::FileKind::Wasm)) {
            anyhow::bail!("cannot minify a mixed set containing .wasm - compress the .wasm alone (-c on the single module)");
        }
        let mut total = 0usize;
        for p in inputs {
            let src = read_source(p).with_context(|| format!("read {}", p.display()))?;
            total += src.len();
            let is_js = p.extension().map(|e| e.to_string_lossy().to_lowercase())
                .map(|e| matches!(e.as_str(), "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx")).unwrap_or(false);
            let is_css = p.extension().map(|e| e.to_string_lossy().to_lowercase()).map(|e| e == "css").unwrap_or(false);
            let is_html = p.extension().map(|e| e.to_string_lossy().to_lowercase())
                .map(|e| matches!(e.as_str(), "html" | "htm")).unwrap_or(false);
            let mini = if is_css {
                markup_obf::minify_css(&src)
            } else if is_html {
                markup_obf::minify_html(&src)
            } else if let Some(k) = kind_of(p) {
                script_obf::minify_script(&src, k)?
            } else if is_js {
                let is_ts = p.extension().map(|e| e.to_string_lossy().to_lowercase())
                    .map(|e| matches!(e.as_str(), "ts" | "mts" | "cts" | "tsx")).unwrap_or(false);
                let mf = js_minify::MinifyFile {
                    name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "input.js".into()),
                    source: src.clone(),
                    is_ts,
                };
                let mini = js_minify::minify_files(&[mf], false)?;
                if args.anti_tamper || args.max_protection {
                    js_obfuscator::apply_js_anti_tamper(mini)
                } else {
                    mini
                }
            } else {
                py_obf::minify_python(&src)?
            };
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, &mini).with_context(|| format!("write {}", dest.display()))?;
        }
        println!("Mixed minify: {} files -> {:?} ({} source bytes)", inputs.len(), output, total);
        return Ok(());
    }

    // group: batch (shared plan), powershell (per-file), python (shared plan)
    let bats: Vec<&std::path::PathBuf> = inputs.iter().filter(|p| kind_of(p) == Some(ScriptKind::Batch)).collect();
    if !bats.is_empty() {
        let bopts = pipeline::batps_opts(args);
        let sources: Vec<String> = bats.iter()
            .map(|p| read_source(p).with_context(|| format!("read {}", p.display())))
            .collect::<Result<_>>()?;
        let outs = script_obf::obfuscate_batch_multi(&sources, &bopts)?;
        for (p, o) in bats.iter().zip(outs.iter()) {
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, o).with_context(|| format!("write {}", dest.display()))?;
        }
    }
    for p in inputs {
        match kind_of(p) {
            Some(ScriptKind::Batch) => continue, // shared plan above
            Some(_) => {
                let dest = output.join(p.file_name().unwrap());
                run_script(p, &dest, args)?;
            }
            None => continue, // python group handled below with one shared plan
        }
    }
    // markup group (html/css): ONE shared class/id rename plan across the
    // whole set; the JS group below rewrites its DOM strings against it
    let markups: Vec<&std::path::PathBuf> = inputs.iter().filter(|p| {
        matches!(crate::pipeline::classify(p),
            Some(crate::pipeline::FileKind::Html) | Some(crate::pipeline::FileKind::Css))
    }).collect();
    let dom_plan = if markups.is_empty() {
        None
    } else {
        let mut css_srcs = Vec::new();
        let mut html_srcs = Vec::new();
        let mut pairs: Vec<(&std::path::PathBuf, String, bool)> = Vec::new();
        for p in &markups {
            let s = read_source(p).with_context(|| format!("read {}", p.display()))?;
            let is_css = p.extension().map(|e| e.to_string_lossy().to_lowercase()).map(|e| e == "css").unwrap_or(false);
            if is_css {
                css_srcs.push(s.clone());
            } else {
                html_srcs.push(s.clone());
            }
            pairs.push((p, s, is_css));
        }
        // js sources decide plan membership: only statically-referenced
        // names rename (dynamically-built classes like 'syn-'+cls stay)
        let js_srcs: Vec<String> = inputs.iter().filter(|p| {
            p.extension().map(|e| e.to_string_lossy().to_lowercase())
                .map(|e| matches!(e.as_str(), "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx"))
                .unwrap_or(false)
        }).filter_map(|p| read_source(p).ok()).collect();
        let page_names: Vec<String> = inputs.iter().filter_map(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned()).collect();
        let plan = markup_obf::build_plan_with_js(&css_srcs, &html_srcs, &js_srcs, &page_names);
        for (p, src, is_css) in pairs {
            let out = if is_css {
                markup_obf::obfuscate_css(&src, &plan, false)
            } else {
                markup_obf::obfuscate_html(&src, &plan, false)
            };
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, &out).with_context(|| format!("write {}", dest.display()))?;
        }
        println!("  [✓] markup: {} html/css files obfuscated ({} classes, {} ids renamed consistently)",
            markups.len(), plan.classes.len(), plan.ids.len());
        Some(plan)
    };
    // wasm group: per-file obfuscation. Export/import names are NEVER
    // renamed (both here and in the JS engine's rename policy), so JS/TS
    // glue in the same set keeps binding after obfuscation.
    let wasms: Vec<&std::path::PathBuf> = inputs.iter().filter(|p| {
        crate::pipeline::classify(p) == Some(crate::pipeline::FileKind::Wasm)
    }).collect();
    for p in wasms {
        let dest = output.join(p.file_name().unwrap());
        obfuscate_wasm_one(p, &dest, args)?;
    }
    // JS/TS group: per-file obfuscation is safe for modules (only locals are
    // renamed; file-level bindings/exports are never touched)
    for p in inputs {
        let is_js = p.extension().map(|e| e.to_string_lossy().to_lowercase())
            .map(|e| matches!(e.as_str(), "js" | "mjs" | "cjs" | "ts" | "mts" | "cts" | "jsx" | "tsx")).unwrap_or(false);
        if is_js {
            let (o, _) = js_obfuscate_one(p, args, dom_plan.as_ref().filter(|m| !m.classes.is_empty() || !m.ids.is_empty()))?;
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, &o).with_context(|| format!("write {}", dest.display()))?;
        }
    }
    // python group: ONE shared rename plan across all .py files (imports) -
    // positive match (classify == Python) so nothing else can fall in
    let pys: Vec<&std::path::PathBuf> = inputs.iter().filter(|p| {
        crate::pipeline::classify(p) == Some(crate::pipeline::FileKind::Python)
    }).collect();
    if !pys.is_empty() {
        let mut keep: std::collections::HashSet<String> = Default::default();
        for p in &pys {
            let stem = p.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            let rules = crate::rules::load_rules(args.rules.as_deref(), p.parent())?;
            let matched = crate::rules::rules_for_lib(&rules, "python", &stem);
            keep.extend(crate::rules::keep_strings(&matched));
        }
        let opts = pipeline::py_opts(args, keep);
        let sources: Vec<String> = pys.iter()
            .map(|p| read_source(p).with_context(|| format!("read {}", p.display())))
            .collect::<Result<_>>()?;
        let outs = py_obf::obfuscate_python_multi(&sources, &opts)?;
        for (p, o) in pys.iter().zip(outs.iter()) {
            let _ = py_obf::obfuscate_python_lex_check(o)?;
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, o).with_context(|| format!("write {}", dest.display()))?;
        }
    }
    println!("Mixed obfuscation complete: {} files -> {:?}", inputs.len(), output);
    Ok(())
}

/// Markup entry: one or more .html/.htm/.css files.
/// Without -c: every file obfuscates with ONE shared class/id rename plan
/// (single file -> single output; several -> output folder). With -c: each
/// file minifies (into the output folder).
fn run_markup(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    warn_locks_unsupported(args, "markup");
    let is_css = |p: &std::path::PathBuf| {
        p.extension().map(|e| e.to_string_lossy().to_lowercase()).map(|e| e == "css").unwrap_or(false)
    };
    if args.compress {
        std::fs::create_dir_all(output).with_context(|| format!("mkdir {}", output.display()))?;
        let mut total = 0usize;
        for p in inputs {
            let src = read_source(p).with_context(|| format!("read {}", p.display()))?;
            total += src.len();
            let mini = if is_css(p) { markup_obf::minify_css(&src) } else { markup_obf::minify_html(&src) };
            let dest = output.join(p.file_name().unwrap());
            std::fs::write(&dest, &mini).with_context(|| format!("write {}", dest.display()))?;
        }
        println!("Markup minify: {} files -> {:?} ({} source bytes)", inputs.len(), output, total);
        return Ok(());
    }
    let mut css_srcs = Vec::new();
    let mut html_srcs = Vec::new();
    let mut pairs: Vec<(&std::path::PathBuf, String)> = Vec::new();
    for p in inputs {
        let s = read_source(p).with_context(|| format!("read {}", p.display()))?;
        if is_css(p) { css_srcs.push(s.clone()); } else { html_srcs.push(s.clone()); }
        pairs.push((p, s));
    }
    // same static-reference restriction as the mixed path: names referenced
    // only from data blocks / style definitions alone do not rename
    let page_names: Vec<String> = inputs.iter().filter_map(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned()).collect();
    let mut plan = markup_obf::build_plan_with_js(&css_srcs, &html_srcs, &[], &page_names);
    {
        // strategy rules: strings keeps apply to class/id names for markup
        let rules = crate::rules::load_rules(args.rules.as_deref(), inputs.first().and_then(|p| p.parent()))?;
        let matched = crate::rules::rules_for_lib(&rules, "html", "markup");
        let keeps = crate::rules::keep_strings(&matched);
        if !keeps.is_empty() {
            let before = plan.classes.len() + plan.ids.len();
            plan.classes.retain(|k, _| !keeps.iter().any(|k2| k2 == k));
            plan.ids.retain(|k, _| !keeps.iter().any(|k2| k2 == k));
            let dropped = before - (plan.classes.len() + plan.ids.len());
            if dropped > 0 {
                println!("  [i] strategy rules: {} markup name(s) kept from renaming", dropped);
            }
        }
    }
    let obf_one = |p: &std::path::PathBuf, src: &str| -> String {
        if is_css(p) {
            markup_obf::obfuscate_css(src, &plan, false)
        } else {
            let html = markup_obf::obfuscate_html(src, &plan, false);
            obfuscate_html_scripts(&html, args, p.parent())
        }
    };
    if inputs.len() == 1 {
        let mut out = obf_one(pairs[0].0, &pairs[0].1);
        if let Some(wm) = &args.watermark {
            // HTML comment carries the marker; --extract-watermark scans bytes
            out.push_str(&format!("\n<!-- {} -->\n", crate::watermark::marker(wm)));
        }
        let dest = if output.extension().is_some() { output.to_path_buf() } else { output.join(pairs[0].0.file_name().unwrap()) };
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("mkdir {}", parent.display()))?;
        }
        std::fs::write(&dest, &out).with_context(|| format!("write {}", dest.display()))?;
        println!("🔶 Markup obfuscation ({} classes, {} ids renamed):", plan.classes.len(), plan.ids.len());
        println!("Input:  {:?}", inputs[0]);
        println!("Output: {:?} ({} bytes -> {} bytes)", dest, pairs[0].1.len(), out.len());
        return Ok(());
    }
    std::fs::create_dir_all(output).with_context(|| format!("mkdir {}", output.display()))?;
    for (p, src) in &pairs {
        let out = obf_one(p, src);
        let dest = output.join(p.file_name().unwrap());
        std::fs::write(&dest, &out).with_context(|| format!("write {}", dest.display()))?;
    }
    println!("🔶 Markup obfuscation: {} files -> {:?} ({} classes, {} ids renamed consistently)",
        inputs.len(), output, plan.classes.len(), plan.ids.len());
    Ok(())
}

/// Script bulk entry: one or more .bat/.cmd/.ps1/.psm1 files.
/// -c minifies (several same-kind inputs concatenate into one bundle, run
/// sequentially in a single session); without -c several inputs obfuscate
/// into an output FOLDER; a single input keeps the classic one-file flow.
fn run_scripts(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    warn_locks_unsupported(args, "batch/PowerShell scripts");
    use script_obf::ScriptKind;
    if args.compress {
        let kind = ScriptKind::from_name(&inputs[0].file_name()
            .map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).unwrap();
        let mut combined = String::new();
        let mut total = 0usize;
        for p in inputs {
            let k2 = ScriptKind::from_name(&p.file_name()
                .map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()).unwrap();
            anyhow::ensure!(k2 == kind, "cannot bundle mixed script kinds ({} + {}) - bundle batch and powershell files separately",
                if kind == ScriptKind::Batch { "batch" } else { "powershell" },
                if k2 == ScriptKind::Batch { "batch" } else { "powershell" });
            combined.push_str(&read_source(p).with_context(|| format!("read {}", p.display()))?);
            combined.push('\n');
            total += p.metadata().map(|m| m.len() as usize).unwrap_or(0);
        }
        let out = script_obf::minify_script(&combined, kind)?;
        let mut out_path = output.to_path_buf();
        if out_path.extension().is_none() {
            out_path.set_extension(if kind == ScriptKind::Batch { "bat" } else { "ps1" });
        }
        // PS 5.1 reads BOM-less files as ANSI - keep the UTF-8 BOM when the
        // first input had one (same contract as the single-file path)
        let out = if kind == ScriptKind::PowerShell && input_had_utf8_bom(&inputs[0]) {
            format!("{}{}", char::from_u32(0xFEFF).unwrap(), out)
        } else {
            out
        };
        std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
        println!("Script minify{} (compression switch)", if inputs.len() > 1 { " + bundle" } else { "" });
        println!("Input:  {:?}", inputs);
        println!("Output: {:?} ({} bytes -> {} bytes, {:.1}%)",
                 out_path, total, out.len(), 100.0 * out.len() as f64 / total.max(1) as f64);
        return Ok(());
    }
    if inputs.len() > 1 {
        // folder mode: obfuscate each script into the output directory.
        // Batch files share ONE rename plan - variables are session-global
        // when scripts call each other. PowerShell files obfuscate per-file
        // (separate runspaces share nothing).
        std::fs::create_dir_all(output).with_context(|| format!("mkdir {}", output.display()))?;
        let bats: Vec<&std::path::PathBuf> = inputs.iter().filter(|p| {
            script_obf::ScriptKind::from_name(&p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
                == Some(script_obf::ScriptKind::Batch)
        }).collect();
        if !bats.is_empty() {
            let bopts = pipeline::batps_opts(args);
            let sources: Vec<String> = bats.iter()
                .map(|p| read_source(p).with_context(|| format!("read {}", p.display())))
                .collect::<Result<_>>()?;
            let outs = script_obf::obfuscate_batch_multi(&sources, &bopts)?;
            for (p, o) in bats.iter().zip(outs.iter()) {
                let dest = output.join(p.file_name().unwrap());
                std::fs::write(&dest, o).with_context(|| format!("write {}", dest.display()))?;
            }
        }
        for p in inputs {
            let is_bat = script_obf::ScriptKind::from_name(&p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
                == Some(script_obf::ScriptKind::Batch);
            if is_bat { continue; } // handled by the shared plan above
            let dest = output.join(p.file_name().unwrap());
            run_script(p, &dest, args)?;
        }
        println!("Script folder obfuscation complete: {} files -> {:?}", inputs.len(), output);
        return Ok(());
    }
    run_script(&inputs[0], output, args)
}

fn run_script(input: &std::path::Path, output: &std::path::Path, args: &Args) -> Result<()> {
    use script_obf::{ScriptKind, ScriptOptions};
    let kind = ScriptKind::from_name(&input.file_name()
        .map(|n| n.to_string_lossy().into_owned()).unwrap_or_default())
        .ok_or_else(|| anyhow::anyhow!("not a script file"))?;
    let any_layer = args.encrypt_strings || args.protect_strings || args.anti_tamper
        || args.anti_debug || args.encrypt_functions || args.encrypt_resources;
    let mut opts = ScriptOptions::default();
    // value flag (not a layer): applies whenever given, mirroring batps_opts
    opts.expire = args.expire_date.clone();
    if args.not_before.is_some() {
        println!("  [i] --not-before is not supported for script targets (no pre-entry clock guard); ignored");
    }
    opts.lock_hwid = pipeline::parse_hwid_arg(args);
    opts.lock_lic = pipeline::parse_lic_arg(args);
    opts.serial_seed = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
    opts.password_digest = pipeline::parse_pwd_arg(args);
    opts.host_lock = args.js_domain_lock.clone();
    // --steal-oep on scripts: the wrap layers are the entry protection
    if args.steal_oep && opts.wrap_layers == 0 {
        println!("  [i] --steal-oep maps to the script wrap layers (whole body behind the self-decoding launcher)");
        opts.wrap_layers = 2;
    }
    if args.protect_strings || args.encrypt_strings {
        opts.obfuscate_strings = true;   // PS: [char] chains; batch: safe set-splitting
    }
    if args.encrypt_functions || args.max_protection {
        opts.case_mangle = true;
        opts.junk = true;
    }
    if args.anti_debug || args.max_protection {
        opts.anti_debug = true;
    }
    if args.anti_tamper || args.max_protection {
        opts.anti_tamper = true;
    }
    // script analogue of JS selfDefending: rolled base64 behind a launcher
    if args.self_defending || args.max_protection {
        opts.wrap_layers = 2;
    }
    if args.encrypt_resources || args.max_protection {
        // scripts have no separate resource segment - the layer folds into
        // the string layer (same contract as wasm data segments)
        opts.obfuscate_strings = true;
        println!("  [i] encrypt-resources: no separate resource layer in scripts - applying the string layer");
    }
    let _ = any_layer;
    // strategy rules (programType bat/ps via library = file stem)
    let prog = if kind == ScriptKind::Batch { "bat" } else { "ps" };
    let srules = crate::rules::load_rules(args.rules.as_deref(), input.parent())?;
    let stem = input.file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
    let sm = crate::rules::rules_for_lib(&srules, prog, &stem);
    for (feat, val) in crate::rules::feature_overrides(&sm) {
        let off = val == "off";
        match feat.as_str() {
            "rename" => opts.rename_vars = !off,
            "strings" => opts.obfuscate_strings = !off,
            "controlflow" | "debuginfo" => {} // n/a for scripts
            other => println!("  [i] strategy rules: feature '{}' not applicable to {} - ignored", other, prog),
        }
    }
    for lit in crate::rules::keep_strings(&sm) {
        // rules strings are member/literal keeps; script literal keeps are
        // honored by skipping matching literals (PS string layer only).
        let _ = lit;
    }
    // explicit CLI opt-out wins over switches AND strategy rules (same
    // precedence as the JS/python/.NET string layers)
    if args.no_encrypt_strings && opts.obfuscate_strings {
        opts.obfuscate_strings = false;
        println!("  [i] --no-encrypt-strings: string layer disabled");
    }
    let source = read_source(input)
        .with_context(|| format!("read {}", input.display()))?;
    let mut out = script_obf::obfuscate_script(&source, kind, &opts)?;
    if let Some(wm) = &args.watermark {
        crate::watermark::embed_script(&mut out, wm, kind);
    }
    let mut out_path = output.to_path_buf();
    if out_path.extension().is_none() {
        out_path.set_extension(match kind {
            ScriptKind::Batch => "bat",
            ScriptKind::PowerShell => "ps1",
        });
    }
    if kind == ScriptKind::PowerShell && input_had_utf8_bom(input) {
        out = format!("{}{}", char::from_u32(0xFEFF).unwrap(), out);
    }
    std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
    println!("\u{1F4C4} Script obfuscation ({}):", if kind == ScriptKind::Batch { "batch" } else { "powershell" });
    println!("Input:  {:?}", input);
    println!("Output: {:?} ({} bytes -> {} bytes)", out_path, source.len(), out.len());
    println!("  \u{2022} Variable renaming:     {}", if opts.rename_vars { "\u{2713}" } else { "\u{2717}" });
    println!("  \u{2022} String obfuscation:  {}", if opts.obfuscate_strings { "\u{2713}" } else { "\u{2717}" });
    println!("  \u{2022} Case randomization:  {}", if opts.case_mangle { "\u{2713}" } else { "\u{2717}" });
    println!("  \u{2022} Junk insertion:      {}", if opts.junk { "\u{2713}" } else { "\u{2717}" });
    Ok(())
}

/// JS/TS obfuscation flow (javascript-obfuscator logic, ported to Rust on SWC).
/// Layer switches map onto the JS transforms; with none given, the javascript-
/// obfuscator `default` preset applies (string array + local renaming + compact).
/// JS/TS output path: ".mjs"/".cjs" must be preserved (the extension
/// decides how node loads the file - ESM vs CJS); everything else
/// normalizes to ".js".
fn js_out_path(output: &std::path::Path) -> std::path::PathBuf {
    let mut out_path = output.to_path_buf();
    let ext = out_path.extension().and_then(|e| e.to_str())
        .map(|e| e.to_lowercase()).unwrap_or_default();
    // JSX-bearing output is not valid .js - .tsx inputs become .jsx
    if ext == "tsx" {
        out_path.set_extension("jsx");
        return out_path;
    }
    let keep = matches!(ext.as_str(), "mjs" | "cjs" | "jsx");
    let is_js = ext.eq_ignore_ascii_case("js");
    if !keep && !is_js {
        out_path.set_extension("js");
    }
    out_path
}

fn run_js(inputs: &[std::path::PathBuf], output: &std::path::Path, args: &Args) -> Result<()> {
    warn_locks_unsupported(args, "JS/TS");
    use js_obfuscator::JsOptions;

    // -c on JS/TS: terser-compatible minification. Multiple inputs are
    // bundled in order into one program before minifying.
    if args.compress {
        anyhow::ensure!(!inputs.is_empty(), "no JS/TS inputs");
        let mut files = Vec::with_capacity(inputs.len());
        let mut total = 0usize;
        for p in inputs {
            let src = read_source(p)
                .with_context(|| format!("read {}", p.display()))?;
            total += src.len();
            let is_ts = p.extension().map(|e| {
                let e = e.to_string_lossy().to_lowercase();
                matches!(e.as_str(), "ts" | "mts" | "cts" | "tsx")
            }).unwrap_or(false);
            files.push(js_minify::MinifyFile {
                name: p.file_name().map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "input.js".into()),
                source: src,
                is_ts,
            });
        }
        let bundle = files.len() > 1;
        let out = js_minify::minify_files(&files, bundle)?;
        // JSX-bearing bundles emit JSX - never name them .js
        let has_jsx = files.iter().any(|f| {
            f.name.ends_with(".tsx") || f.name.ends_with(".jsx")
        });
        // -c --anti-tamper: the minified bundle carries the same runtime
        // SHA-256 body check as the obfuscation path (node-only, inert in
        // browsers) - a byte-level edit exits instead of running edited code.
        let mut out = out;
        // watermark BEFORE the integrity wrap so the runtime body hash covers it
        if let Some(wm) = &args.watermark {
            out.push_str(&format!("
// {}
", crate::watermark::marker(wm)));
        }
        let out = if args.anti_tamper || args.max_protection {
            js_obfuscator::apply_js_anti_tamper(out)
        } else {
            out
        };
        let mut out_path = js_out_path(output);
        if has_jsx && out_path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("js")).unwrap_or(false) {
            out_path.set_extension("jsx");
        }
        std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
        println!("\u{1F4E6} JS minify (terser-compatible, swc_ecma_minifier){}", if bundle {
            format!(" - bundle of {} files", files.len())
        } else { String::new() });
        println!("Input:  {:?}", inputs);
        println!("Output: {:?} ({} bytes -> {} bytes, {:.1}%)",
                 out_path, total, out.len(), 100.0 * out.len() as f64 / total.max(1) as f64);
        return Ok(());
    }

    anyhow::ensure!(inputs.len() == 1,
        "obfuscating multiple JS/TS files needs -c (bundles + minifies them into one output)");
    let (out, src_len) = js_obfuscate_one(&inputs[0], args, None)?;
    let out_path = js_out_path(output);
    std::fs::write(&out_path, &out).with_context(|| format!("write {}", out_path.display()))?;
    println!("\u{1F512} JS/TS obfuscation (javascript-obfuscator logic, Rust/SWC)");
    println!("Input:  {:?}", inputs[0]);
    println!("Output: {:?} ({} bytes -> {} bytes)", out_path, src_len, out.len());
    return Ok(());
}


/// Build the JS resource-decoder IIFE expression (XOR+base64 -> TextDecoder).
pub fn js_resource_expr(b64: &str, key: u8) -> Option<swc_ecma_ast::Expr> {
    use swc_common::{FileName, SourceMap as SMap};
    use swc_common::sync::Lrc;
    use swc_ecma_parser::{lexer::Lexer, EsSyntax, Parser, StringInput, Syntax};
    let src = format!(
        "(()=>{{const t=atob({b64:?});const u=new Uint8Array(t.length);for(let i=0;i<t.length;i++)u[i]=t.charCodeAt(i)^{key};return new TextDecoder().decode(u);}})()"
    );
    let cm: Lrc<SMap> = Default::default();
    let fm = cm.new_source_file(FileName::Custom("res.js".into()).into(), src.into());
    let lexer = Lexer::new(Syntax::Es(EsSyntax::default()), Default::default(), StringInput::from(&*fm), None);
    let mut prog = Parser::new_from(lexer).parse_program().ok()?;
    if let swc_ecma_ast::Program::Script(s) = &mut prog {
        if s.body.len() == 1 {
            if let swc_ecma_ast::Stmt::Expr(se) = s.body.remove(0) {
                return Some(*se.expr);
            }
        }
    }
    None
}

fn js_obfuscate_one(input: &std::path::Path, args: &Args, dom_plan: Option<&crate::markup_obf::MarkupPlan>) -> Result<(String, usize)> {
    let source = read_source(input)
        .with_context(|| format!("read {}", input.display()))?;
    let src_len = source.len();
    let is_ts = input.extension().map(|e| {
        let e = e.to_string_lossy().to_lowercase();
        matches!(e.as_str(), "ts" | "mts" | "cts" | "tsx")
    }).unwrap_or(false);
    let filename = input.file_name()
        .map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "input.js".into());
    let out = js_obfuscate_source(&source, &filename, is_ts, args, input.parent(), dom_plan,
        args.watermark.as_deref())?;
    Ok((out, src_len))
}

/// Source-level JS/TS obfuscation shared by the .js pipeline and embedded
/// HTML <script> blocks. `rules_dir` selects the strategy-rules lookup dir.
fn js_obfuscate_source(source: &str, filename: &str, is_ts: bool, args: &Args,
                       rules_dir: Option<&std::path::Path>,
                       dom_plan: Option<&crate::markup_obf::MarkupPlan>,
                       watermark: Option<&str>) -> Result<String> {
    use js_obfuscator::JsOptions;
    let _ = is_ts;
    let any_layer_switch = args.encrypt_strings || args.protect_strings || args.anti_tamper
        || args.anti_debug || args.encrypt_functions || args.encrypt_resources
        || args.obfuscate_code || args.self_defending;
    let maxp = !any_layer_switch && args.max_protection;

    let mut opts = JsOptions::default();
    opts.watermark = watermark.map(|w| w.to_string());
    // strings layer (default preset already has the array on; switches select
    // an encoding on top)
    if args.protect_strings || args.encrypt_strings || maxp {
        opts.string_array = true;
        opts.string_array_encoding = if maxp { "rc4".into() } else { "base64".into() };
    }
    // --low-entropy-strings: rotated printable storage (text-like, evades
    // entropy-based AV heuristics) - wins over the default encoding
    if args.low_entropy_strings {
        opts.string_array = true;
        opts.string_array_encoding = "rot".into();
    }
    if args.no_encrypt_strings {
        opts.string_array_encoding.clear();
    }
    // functions layer: control-flow flattening + dead code + number expressions
    // (--obfuscate-code maps here too: control-flow flattening is the JS
    // engine's code-obfuscation transform)
    if args.encrypt_functions || args.obfuscate_code || maxp {
        opts.control_flow_flattening = true;
        opts.dead_code = true;
        opts.numbers_to_expressions = true;
        // function virtualization (bytecode VM) - pure-arithmetic leaf
        // functions; the --no-vm opt-out drops it like the .NET/wasm VMs
        opts.fn_vm = !args.no_vm;
        // property-name hiding: obj.prop -> obj['prop'] into the string array
        opts.member_to_computed = true;
    }
    // resources share the string-array layer in the JS world (embedded data is
    // string literals); nothing extra to enable.
    let _ = args.encrypt_resources;
    // anti layer
    if (args.anti_debug || maxp) && !args.no_anti_debug {
        opts.debug_protection = true;
    }
    if args.encrypt_resources || maxp {
        opts.encrypt_resources = true;
    }
    if (args.anti_tamper || maxp) && !args.no_anti_tamper {
        opts.anti_tamper = true;
    }
    if !args.js_domain_lock.is_empty() {
        opts.domain_lock = args.js_domain_lock.clone();
    }
    if let Some(ds) = &args.expire_date {
        // FILETIME (100ns since 1601) -> unix ms; the stub/JS guards share the
        // UTC day boundary so every output type expires at the same instant
        if let Ok(ft) = expiry_lock::expiry_filetime(ds) {
            opts.expire_ms = Some(ft / 10_000 - 11_644_473_600_000);
        }
    }
    if args.not_before.is_some() {
        println!("  [i] --not-before is not supported for JS/HTML targets; ignored");
    }
    opts.lock_hwid = pipeline::parse_hwid_arg(args);
    opts.lock_lic = pipeline::parse_lic_arg(args);
    opts.serial_seed = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
    opts.password_digest = pipeline::parse_pwd_arg(args);
    if args.self_defending || maxp {
        opts.self_defend = true;
    }

    // shared markup plan (html/css in the same set): rename DOM-referencing
    // string literals BEFORE the obfuscator runs, so the new names ride
    // through the string-array encryption like any other literal
    let source = if let Some(plan) = dom_plan {
        crate::markup_obf::js_apply_dom_plan(source, is_ts, plan).unwrap_or_else(|| source.to_string())
    } else {
        source.to_string()
    };
    let js_rules = crate::rules::load_rules(args.rules.as_deref(), rules_dir)?;
    let stem = filename.rsplit_once('.').map(|(s, _)| s).unwrap_or(filename);
    let matched = crate::rules::rules_for_lib(&js_rules, if is_ts { "ts" } else { "js" },
        Some(stem).as_deref().unwrap_or("*"));
    for r in &matched {
        opts.keep_class_patterns.extend(r.classes.iter().cloned());
    }
    // Standard strategy rules: feature overrides (last matching rule wins).
    for (feat, val) in crate::rules::feature_overrides(&matched) {
        let off = val == "off";
        match feat.as_str() {
            "rename" => opts.rename_locals = !off,
            "strings" => opts.string_array = !off,
            "controlflow" => opts.control_flow_flattening = !off,
            "deadcode" => opts.dead_code = !off,
            "numbers" => opts.numbers_to_expressions = !off,
            "debugprotection" => opts.debug_protection = !off,
            "selfdefending" => opts.self_defend = !off,
            other => println!("  [i] strategy rules: feature '{}' not applicable to js/ts - ignored", other),
        }
    }
    if !matched.is_empty() {
        println!("  [i] strategy rules: {} rule(s) match library '{}'",
            matched.len(), stem);
    }
    js_obfuscator::obfuscate_js(&source, filename, is_ts, &opts, &js_rules)
}

/// Original command-line flow.

/// Obfuscate the inline `<script>` blocks of an HTML document (used by the
/// markup pipeline). Blocks with a `src=` attribute or a non-JavaScript
/// `type=` are left untouched, as are blocks whose obfuscated form would
/// contain `</script` (reverted to the original text so the document cannot
/// be broken by a string literal).
fn obfuscate_html_scripts(html: &str, args: &Args, rules_dir: Option<&std::path::Path>) -> String {
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut cursor = 0usize;
    let mut obfuscated = 0usize;
    while let Some(rel) = lower[cursor..].find("<script") {
        let start = cursor + rel;
        let Some(gt_rel) = lower[start..].find('>') else { break; };
        let open_end = start + gt_rel + 1;
        // only treat as a script block when the tag actually closes with '>'
        // here (a '<script' occurrence inside JS string data has no guarantee;
        // the document structure is authoritative)
        let Some(close_rel) = lower[open_end..].find("</script") else {
            out.push_str(&html[cursor..open_end]);
            cursor = open_end;
            continue;
        };
        let close_start = open_end + close_rel;
        let Some(close_gt) = lower[close_start..].find('>') else { break; };
        let close_end = close_start + close_gt + 1;
        out.push_str(&html[cursor..start]);

        let open_tag = &lower[start..open_end];
        let type_ok = match open_tag.find("type") {
            None => true,
            Some(tp) => {
                // type = "..." — accept only JS-flavoured values
                let rest = &open_tag[tp..];
                match rest.find('=').and_then(|eq| {
                    let v = rest[eq + 1..].trim_start();
                    let q = v.chars().next()?;
                    let endq = v[1..].find(q)? + 1;
                    Some(v[1..endq].to_string())
                }) {
                    Some(t) => {
                        let t = t.to_ascii_lowercase();
                        t.contains("javascript") || t.contains("ecmascript")
                            || t == "module" || t.contains("babel") || t.contains("jscript")
                    }
                    None => true,
                }
            }
        };
        let body = &html[open_end..close_start];
        let mut block = html[start..close_end].to_string();
        if type_ok && !open_tag.contains("src=") && !body.trim().is_empty() {
            if let Ok(js) = js_obfuscate_source(body, "inline.js", false, args, rules_dir, None, None) {
                if !js.to_ascii_lowercase().contains("</script") {
                    block = format!("{}{}{}", &html[start..open_end], js, &html[close_start..close_end]);
                    obfuscated += 1;
                }
            }
        }
        out.push_str(&block);
        cursor = close_end;
    }
    out.push_str(&html[cursor..]);
    if obfuscated > 0 {
        println!("  [✓] {} inline <script> block(s) obfuscated", obfuscated);
    }
    out
}

/// True when the image can host the hand-written x86-64 protection stubs:/// True when the image can host the hand-written x86-64 protection stubs:
/// PE32+ magic AND Machine == AMD64. PE32+ covers ARM64 images too, and an x64
/// stub injected into ARM64 code would crash on load, so both are required.
fn native_is_64bit(pe_file: &advanced_obfuscator::PEFile) -> bool {
    let opt = pe_file.pe_header_offset + 4 + 20;
    if opt + 2 > pe_file.data.len()
        || u16::from_le_bytes([pe_file.data[opt], pe_file.data[opt + 1]]) != 0x20B {
        return false;
    }
    let coff = pe_file.pe_header_offset + 4;
    coff + 4 <= pe_file.data.len()
        && u16::from_le_bytes([pe_file.data[coff], pe_file.data[coff + 1]]) == 0x8664
}


/// Zero the base-relocation directory and wipe the .reloc section so the
/// image cannot be rebased, and clear DYNAMIC_BASE so the loader honours the
/// fixed base instead of randomising it (--strip-relocs).
fn strip_relocations(data: &mut Vec<u8>) {
    let Ok(pe) = (|| -> anyhow::Result<usize> {
        if data.len() < 64 || &data[0..2] != b"MZ" { anyhow::bail!("mz") }
        let pe = u32::from_le_bytes([data[0x3C], data[0x3D], data[0x3E], data[0x3F]]) as usize;
        if pe + 24 > data.len() || &data[pe..pe + 4] != b"PE\x00\x00" { anyhow::bail!("pe") }
        Ok(pe)
    })() else { return; };
    let opt = pe + 24;
    if opt + 2 > data.len() { return; }
    let magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    let dd_base = opt + if magic == 0x20B { 112 } else { 96 };
    if dd_base + 6 * 8 > data.len() { return; }
    // clear DllCharacteristics DYNAMIC_BASE (and HIGH_ENTROPY_VA, which needs ASLR)
    if opt + 72 <= data.len() {
        let dc = u16::from_le_bytes([data[opt + 70], data[opt + 71]]);
        let nd = dc & !0x40 & !0x20;
        data[opt + 70..opt + 72].copy_from_slice(&nd.to_le_bytes());
    }
    // zero the base-reloc directory entry
    data[dd_base + 5 * 8..dd_base + 5 * 8 + 8].fill(0);
    // wipe every DISCARDABLE relocation section's file bytes
    let nsec = u16::from_le_bytes([data[pe + 6], data[pe + 7]]) as usize;
    let optsz = u16::from_le_bytes([data[pe + 20], data[pe + 21]]) as usize;
    let soff = pe + 24 + optsz;
    for i in 0..nsec {
        let b = soff + i * 40;
        if b + 40 > data.len() { break; }
        let chars = u32::from_le_bytes(data[b + 36..b + 40].try_into().unwrap());
        if chars & 0x0200_0000 == 0 { continue; } // DISCARDABLE only
        let rs = u32::from_le_bytes(data[b + 16..b + 20].try_into().unwrap()) as usize;
        let rp = u32::from_le_bytes(data[b + 20..b + 24].try_into().unwrap()) as usize;
        if rs > 0 && rp + rs <= data.len() {
            data[rp..rp + rs].fill(0);
        }
    }
    println!("  [✓] Relocations stripped (fixed-base image)");
}

/// Some(reason) when the PE subsystem cannot run user-mode protection
/// stubs: kernel drivers (NATIVE) have no kernel32/LoadLibraryA to resolve
/// hashed imports through, and EFI images have no Win32 subsystem at all.
/// Only the classic user subsystems are supported.
fn unsupported_subsystem_reason(pe_file: &advanced_obfuscator::PEFile) -> Option<String> {
    let opt = pe_file.pe_header_offset + 24;
    if opt + 70 > pe_file.data.len() { return None; }
    let sub = u16::from_le_bytes([pe_file.data[opt + 68], pe_file.data[opt + 69]]);
    match sub {
        2 | 3 | 7 | 9 => None, // CUI, GUI, POSIX CUI, Windows CE
        1 => Some(format!("subsystem NATIVE ({sub}): kernel drivers cannot host user-mode protection stubs (hashed imports resolve via kernel32, which does not exist in session 0)")),
        10..=13 => Some(format!("subsystem EFI ({sub}): UEFI images have no Win32 subsystem; obfuscation stubs cannot run")),
        0 => Some("subsystem UNKNOWN (0): refusing to guess".to_string()),
        other => Some(format!("unsupported PE subsystem ({other})")),
    }
}

/// True when the file already has meaningful data appended past the last
/// section (PyInstaller PKG archives, self-extracting stubs, existing
/// overlays). Appending MORE data on top breaks EOF-relative lookups, so the
/// overlay step must leave such files alone.
fn has_trailing_overlay(data: &[u8], pe_offset: usize) -> bool {
    let nsec = match data.get(pe_offset + 6..pe_offset + 8) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]) as usize,
        None => return false,
    };
    let optsz = match data.get(pe_offset + 20..pe_offset + 22) {
        Some(b) => u16::from_le_bytes([b[0], b[1]]) as usize,
        None => return false,
    };
    let so = pe_offset + 24 + optsz;
    let mut end = 0usize;
    for k in 0..nsec {
        let o = so + k * 40;
        let Some(raw) = data.get(o + 20..o + 24) else { break };
        let rawoff = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        let Some(sz) = data.get(o + 16..o + 20) else { break };
        let rawsz = u32::from_le_bytes([sz[0], sz[1], sz[2], sz[3]]) as usize;
        end = end.max(rawoff + rawsz);
    }
    // more than a few bytes past the section data = somebody's appended payload
    data.len() > end + 64
}


/// Footer marking exe_obfuscator-processed output. Re-processing our own
/// output corrupts it: padding rewrites land inside still-encrypted function
/// ranges (the decryptor of the first pass restores bytes the second pass
/// scrambled). Detected at input-read time; layers refuse to run.
const OBF_FOOTER_MAGIC: &[u8; 8] = b"EXEOBFv1";

fn append_obf_footer(data: &mut Vec<u8>) {
    data.extend_from_slice(OBF_FOOTER_MAGIC);
    data.extend_from_slice(&[0u8; 8]);
}

fn has_obf_footer(data: &[u8]) -> bool {
    data.len() >= 16 && &data[data.len() - 16..data.len() - 8] == OBF_FOOTER_MAGIC
}

/// Content sniffing for inputs whose extension `pipeline::classify` does not
/// know: a JS/TS source saved with a wrong extension (or none) is routed to
/// the JS pipeline, an HTML document to the markup pipeline. Only high-
/// confidence signals are used; anything else keeps the (None) PE fallthrough.
fn sniff_kind(p: &std::path::Path) -> Option<pipeline::FileKind> {
    let data = std::fs::read(p).ok()?;
    if data.is_empty() { return None; }
    // strip BOM + leading whitespace
    let mut s = data.as_slice();
    if s.starts_with(&[0xEF, 0xBB, 0xBF]) { s = &s[3..]; }
    while s.first().is_some_and(|b| b.is_ascii_whitespace()) { s = &s[1..]; }
    let head = &s[..s.len().min(4096)];
    if head.is_empty() { return None; }
    // HTML: document starts with a tag
    if head.starts_with(b"<") {
        let low = String::from_utf8_lossy(&head[..head.len().min(512)]).to_ascii_lowercase();
        if low.starts_with("<!doctype html") || low.starts_with("<html") || low.contains("<html") {
            return Some(pipeline::FileKind::Html);
        }
        return None;
    }
    // JS/TS: ASCII source with several keyword hits and statement syntax
    if !head.is_ascii() { return None; }
    let txt = String::from_utf8_lossy(head);
    let mut hits = 0;
    for kw in ["function", "var ", "let ", "const ", "return", "console.", "document.",
               "window.", "require(", "import ", "export ", "module.exports", "=>", "async "] {
        if txt.contains(kw) { hits += 1; }
    }
    if hits >= 3 && (txt.contains(';') || txt.contains('{')) {
        return Some(pipeline::FileKind::JavaScript);
    }
    None
}

fn classify_dispatch(p: &std::path::Path) -> Option<pipeline::FileKind> {
    match pipeline::classify(p) {
        Some(k) => Some(k),
        None => {
            let k = sniff_kind(p);
            if let Some(k) = k {
                println!("  [i] {}: content looks like {} - routing accordingly",
                    p.display(), if k == pipeline::FileKind::Html { "HTML" } else { "JavaScript" });
            }
            k
        }
    }
}

/// Locks on a compressed single-file output: the PZ1 loader is a normal exe,
/// so the entry-chain guard stubs (expire/embargo/hwid/trial/anti-debug/
/// anti-vm/anti-dump) chain in front of it exactly like on any binary - but
/// they must be applied to the LOADER BEFORE the payload overlay is appended
/// (the PZ1 footer is EOF-relative; a section appended after it hides the
/// payload). compress_cmd::run invokes this hook at exactly that point.
fn make_compress_lock_hook(args: &Args) -> Result<Option<impl FnMut(Vec<u8>) -> Result<Vec<u8>>>> {
    let wants_lock = args.expire_date.is_some() || args.not_before.is_some()
        || args.hwid_lock.is_some() || args.trial_runs.unwrap_or(0) > 0
        || args.trial_days.unwrap_or(0) > 0 || args.anti_debug || args.anti_vm
        || args.anti_dump;
    let wants_payload_layer = args.protect_strings || args.encrypt_functions
        || args.encrypt_resources || args.encrypt_code || args.decoy_checks
        || args.obfuscate_imports || args.vm_entry;
    if wants_payload_layer {
        println!("  [i] ignored in compress mode (the loader holds no plaintext payload to protect):");
        println!("      --protect-strings/--encrypt-*/--decoy-checks/--obfuscate-imports/--vm-entry");
    }
    if !wants_lock {
        return Ok(None);
    }
    if !args.single {
        println!("  [i] lock/guard switches need the self-contained loader: re-run with --single");
        println!("      (the two-file PZ1 payload has no entry point to chain them onto)");
        return Ok(None);
    }
    let exp_ft = match &args.expire_date {
        Some(ds) => expiry_lock::expiry_filetime(ds)?,
        None => u64::MAX - 1,
    };
    let nb_ft = match &args.not_before {
        Some(ds) => expiry_lock::expiry_filetime(ds)?,
        None => 0,
    };
    let has_exp = args.expire_date.is_some() || args.not_before.is_some();
    let hwid = pipeline::parse_hwid_arg(args);
    let tr = args.trial_runs.unwrap_or(0);
    let td = args.trial_days.unwrap_or(0);
    let adbg = args.anti_debug;
    let avm = args.anti_vm;
    let adump = args.anti_dump;
    Ok(Some(move |data: Vec<u8>| -> Result<Vec<u8>> {
        let mut pe = advanced_obfuscator::PEFile::parse(data)
            .with_context(|| "parse loader for lock application")?;
        if adbg {
            if native_is_64bit(&pe) {
                advanced_protection::AntiDebugProtection::apply(&mut pe)?;
                native_locks::NativeLocks::apply_adbg_premium(&mut pe)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antidebug(&mut pe)?;
            }
        }
        if avm {
            if native_is_64bit(&pe) {
                native_locks::NativeLocks::apply_antivm(&mut pe)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antivm(&mut pe)?;
            }
        }
        if adump {
            if native_is_64bit(&pe) {
                anti_dump::AntiDumpProtection::apply(&mut pe)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antidump(&mut pe)?;
            }
        }
        if has_exp {
            if native_is_64bit(&pe) {
                expiry_lock::ExpiryLock::apply(&mut pe, exp_ft, nb_ft)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_expire(&mut pe, exp_ft, nb_ft)?;
            }
        }
        if let Some(h) = hwid {
            if native_is_64bit(&pe) {
                native_locks::NativeLocks::apply_hwid(&mut pe, h)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_hwid(&mut pe, h)?;
            }
        }
        if tr > 0 || td > 0 {
            let (subkey, vr, vd) = {
                let mut g = crate::obf_rng::rng();
                use rand::Rng;
                let hx = |g: &mut crate::obf_rng::ObfRng| -> String {
                    format!("{:08x}{:04x}", g.gen::<u32>(), g.gen::<u16>())
                };
                (format!("SOFTWARE\\{}", hx(&mut g)), hx(&mut g), hx(&mut g))
            };
            if native_is_64bit(&pe) {
                native_locks::NativeLocks::apply_trial(&mut pe, tr, td, &subkey, &vr, &vd)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_trial(&mut pe, tr, td, &subkey, &vr, &vd)?;
            }
        }
        Ok(pe.write())
    }))
}

/// EXPERIMENTAL `--av-safe`: trade high-risk runtime/anti-analysis layers for
/// low-heuristic in-place and metadata obfuscation so antivirus engines do not
/// flag the output as a packed crypter/loader.
fn apply_av_safe_profile(args: &mut Args) {
    if !args.av_safe { return }
    args.max_protection = false;
    args.preset = None;
    args.compress = false;
    args.bundle = false;

    // Low-heuristic layers: RX in-place native rewrites, standard headers,
    // and pure IL/metadata transforms on .NET (no runtime decryptor stubs).
    // Explicit --no-* opt-outs still win (every consumer checks !no_*), so a
    // single static layer can be dropped to isolate an ML heuristic trigger.
    args.obfuscate_code = true;
    args.modify_timestamps = true;
    args.randomize_sections = true;
    args.dotnet_flatten = true;
    args.dotnet_encrypt_typeof = true;
    args.dotnet_consts_array = true;
    args.member_order = true;
    args.dotnet_ref_proxy = true;

    // High-heuristic triggers disabled: runtime decryption (RWX / VirtualProtect
    // stubs, in-place .text writes), API hashing, anti-analysis, entry weaving,
    // decoy/lock stubs, non-standard headers, and appended overlay/packing.
    args.protect_strings = false;
    args.encrypt_strings = false;
    args.no_encrypt_strings = true;
    args.low_entropy_strings = false;
    args.entry_stub_decrypt = false;
    args.tls_callback_decrypt = false;
    args.self_defending = false;
    args.embed_dependencies = false;
    args.anti_debug = false;
    args.anti_dump = false;
    args.anti_vm = false;
    args.anti_tamper = false;
    args.stealth = false;
    args.encrypt_functions = false;
    args.encrypt_resources = false;
    args.encrypt_code = false;
    args.advanced_protection = false;
    args.obfuscate_imports = false;
    args.obfuscate_exports = false;
    args.lazy_imports = false;
    args.hide_calls = false;
    args.steal_oep = false;
    args.vm_entry = false;
    args.weave = false;
    args.dotnet_vm = false;
    args.dotnet_lazy_decrypt = false;
    args.dotnet_bundle_encrypt = false;
    args.add_overlay = false;
    args.randomize_dos_stub = false;
    args.scramble_rich_header = false;
    args.garbage_section_names = false;
    args.dotnet_decoy = false;
    args.dotnet_decoy_code = false;
    args.decoy_checks = false;
    args.hwid_lock = None;
    args.license_key = None;
    args.serial_secret = None;
    args.password = None;
    args.expire_date = None;
    args.not_before = None;
    args.trial_runs = None;
    args.trial_days = None;

    println!("  [i] --av-safe (experimental) profile active:");
    println!("      KEPT: in-place RX code/IL mutation, control-flow/metadata obfuscation, standard headers");
    println!("      OFF:  runtime decryption stubs, string/code encryption, API hashing, anti-debug/tamper/dump,");
    println!("            entry weaving/VM, decoy/lock stubs, garbage headers, overlay padding, bundle/compress");
    println!("      Note: code-sign the output with signtool to further reduce SmartScreen/AV false positives.");
}

fn run_cli(mut args: Args) -> Result<()> {
    apply_av_safe_profile(&mut args);
    // standalone informational/keygen ops produce no build - --variants is
    // meaningless for them (it would run the op N times and claim builds)
    let standalone_op = args.print_hwid || args.make_license.is_some()
        || args.make_serial.is_some() || args.decode_name.is_some()
        || args.translate_stack.is_some() || args.extract_watermark;
    if args.variants > 1 && !standalone_op {
        return run_variants(args);
    }
    run_cli_dispatch(args)
}

/// --variants N: N byte-distinct builds, each with a derived seed and a
/// per-variant watermark (leak tracing: a leaked copy names its build).
fn run_variants(args: Args) -> Result<()> {
    anyhow::ensure!(!args.output.as_os_str().is_empty(),
        "--variants requires an explicit -o output path");
    let n = args.variants.clamp(2, 64);
    let base_out = args.output.clone();
    let dir_mode = base_out.extension().is_none()
        && (base_out.is_dir() || args.input.len() != 1 || args.input[0].is_dir());
    for i in 1..=n {
        let mut a = args.clone();
        a.variants = 0;
        a.seed = Some(match &args.seed {
            Some(sd) => format!("{}#v{}", sd, i),
            None => {
                use rand::Rng;
                format!("v{}-{:016x}", i, rand::Rng::gen::<u64>(&mut crate::obf_rng::rng()))
            }
        });
        a.watermark = Some(match &args.watermark {
            Some(w) => format!("{} [variant {}/{}]", w, i, n),
            None => format!("variant {}/{}", i, n),
        });
        a.output = if dir_mode {
            let mut name = base_out.file_name().map(|x| x.to_os_string())
                .unwrap_or_else(|| "out".into());
            name.push(format!("_v{}", i));
            base_out.with_file_name(name)
        } else {
            let stem = base_out.file_stem().map(|x| x.to_string_lossy().into_owned())
                .unwrap_or_else(|| "out".into());
            let ext = base_out.extension().map(|e| format!(".{}", e.to_string_lossy()))
                .unwrap_or_default();
            base_out.with_file_name(format!("{}_v{}{}", stem, i, ext))
        };
        println!("=== variant {}/{} -> {} ===", i, n, a.output.display());
        run_cli_dispatch(a)?;
    }
    println!("✓ {} variant builds written (each watermarked for leak tracing)", n);
    Ok(())
}

fn run_cli_dispatch(args: Args) -> Result<()> {
    let mut args = args;
    // --seed: deterministic RNG for every obfuscation choice (names, keys,
    // salts). Set before ANY pass runs; unseeded builds keep thread_rng.
    if let Some(s) = &args.seed {
        obf_rng::set_seed(obf_rng::parse_seed(s));
        println!("  [i] --seed: reproducible mode (seed {:?})", s);
    }
    // --self-defending = "the output hashes itself; any edit breaks it" -
    // exactly the anti-tamper self-hash on PE targets (native and .NET).
    // Applied FIRST, before every gate/snapshot: with the alias any later a
    // whoami build's baked self-hash mismatched its shipped bytes 100% of the
    // time (0x80000003 at startup) while parse-time --anti-tamper passed.
    if args.self_defending && !args.anti_tamper {
        println!("  [i] --self-defending maps to --anti-tamper on PE targets (self-hash integrity check)");
        args.anti_tamper = true;
    }
    // Legacy string-decryption stubs: both crash modern MSVC binaries (the
    // entry-stub variant segfaults even a hello-world; the TLS-callback
    // variant likewise - verified on VS2022 /MT output). Their documented
    // intent is exactly what --protect-strings implements (referenced-string
    // encryption with a pre-entry decryptor), so route them there instead of
    // producing a broken executable.
    // sanity: an empty validity window means the protected app can never run
    if let (Some(nb), Some(ex)) = (&args.not_before, &args.expire_date) {
        if let (Ok(nbf), Ok(expf)) = (expiry_lock::expiry_filetime(nb), expiry_lock::expiry_filetime(ex)) {
            if nbf >= expf {
                println!("  [!] --not-before ({}) is not earlier than --expire-date ({}): the validity window is EMPTY - the protected app will never run", nb, ex);
            }
        }
    }
    if args.entry_stub_decrypt || args.tls_callback_decrypt {
        println!("  [i] --entry-stub-decrypt / --tls-callback-decrypt are legacy aliases of --protect-strings; applying --protect-strings");
        args.protect_strings = true;
        args.entry_stub_decrypt = false;
        args.tls_callback_decrypt = false;
    }
    apply_preset(&mut args)?;
    // Call hiding routes direct calls through a thunk table; function/resource
    // encryption (fcrypt) leaves ciphertext at rest until the entry
    // decryptor runs - a thunk reached before that (TLS-time init on binaries
    // with a TLS directory, e.g. Tauri) executes encrypted bytes
    // (STATUS_ILLEGAL_INSTRUCTION / access violation). Gate the combination.
    // The stealth string-decryptor hooks the entry point in place; the
    // anti-debug stub owns the entry chain too - together the chain
    // mis-orders and the anti-debug stub's deliberate-crash path fires on a
    // legitimate launch (observed: apphost-style GUI exes die with
    // STATUS_BREAKPOINT for ps+ad+stealth). Gate the combination.
    if args.stealth && (args.anti_debug || args.advanced_protection || args.max_protection) {
        eprintln!("  [i] --stealth is not combined with anti-debug (both own the entry chain); running the string layer in standard mode instead");
        args.stealth = false;
    }
    // note: --max-protection implies call hiding at the call site
    // (`hide_calls || max_protection`), so it must gate even when the
    // explicit flag is unset
    if !crate::blazor_safe()
        && (args.hide_calls || args.max_protection) && (args.encrypt_functions || args.encrypt_resources || args.encrypt_code || args.advanced_protection || args.max_protection) {
        eprintln!("  [i] call hiding is not combined with function/resource encryption (thunks can run before the entry decryptor); skipping --hide-calls");
        args.hide_calls = false;
        args.max_protection = false;
        // max normalization already ran in main(); re-apply the remaining
        // layers so nothing is lost by dropping the max umbrella
        args.protect_strings = true;
        args.anti_tamper = true;
        args.anti_debug = true;
        args.encrypt_functions = true;
        args.encrypt_resources = true;
        args.encrypt_code = true;
        args.advanced_protection = true;
        args.obfuscate_imports = true;
        args.dotnet_lazy_decrypt = true;
        args.dotnet_flatten = true;
        args.dotnet_unicode_names = true;
        args.dotnet_encrypt_typeof = true;
        args.dotnet_reuse_names = true;
        args.dotnet_consts_array = true;
        args.dotnet_vm = true;
        args.dotnet_bundle_encrypt = true;
    }
    // anti-decompile's metadata relocation breaks the injected module
    // INITIALIZER (cctor-based managed anti-debug / method-body / resource
    // decryption -> BadImageFormat in the helper P/Invoke). The entry-wrapper
    // path (managed anti-tamper on exes) composes fine. Gate with a notice.
    if args.anti_decompile && (args.anti_debug || args.encrypt_functions || args.encrypt_resources || args.max_protection || args.expire_date.is_some() || args.hwid_lock.is_some() || args.license_key.is_some()) {
        eprintln!("  [i] --anti-decompile is not combined with cctor-based managed protection (--anti-debug/--encrypt-functions/--encrypt-resources/--max-protection); use it with --anti-tamper/--protect-strings or alone");
        args.anti_decompile = false;
    }
    let report_path = args.report.clone();
    let inputs = args.input.clone();
    let output = args.output.clone();
    let layers = ReportLayers {
        protect_strings: args.protect_strings,
        anti_tamper: args.anti_tamper,
        anti_debug: args.anti_debug,
        encrypt_functions: args.encrypt_functions,
        encrypt_resources: args.encrypt_resources,
        encrypt_code: args.encrypt_code,
        advanced_protection: args.advanced_protection,
        obfuscate_imports: args.obfuscate_imports,
        obfuscate_exports: args.obfuscate_exports,
        obfuscate_code: args.obfuscate_code && !args.no_obfuscate_code,
        hide_calls: args.hide_calls,
        self_defending: args.self_defending,
        max_protection: args.max_protection,
        watermark: args.watermark.clone(),
    };
    // opt-OUT switches win over everything above (incl. --max-protection and
    // the call-hiding re-apply), so a single misbehaving layer can be dropped
    // without giving up the rest of the profile.
    if args.no_vm { args.dotnet_vm = false; }
    if args.no_lazy_decrypt { args.dotnet_lazy_decrypt = false; }
    if args.no_flatten { args.dotnet_flatten = false; }
    if args.no_ref_proxy { args.dotnet_ref_proxy = false; }
    if args.no_member_order { args.member_order = false; }
    if args.no_encrypt_functions { args.encrypt_functions = false; }
    if args.no_encrypt_resources { args.encrypt_resources = false; }
    if args.no_anti_tamper { args.anti_tamper = false; }
    if args.no_anti_decompile { args.anti_decompile = false; }
    if args.no_unicode_names { args.dotnet_unicode_names = false; }
    if args.no_encrypt_typeof { args.dotnet_encrypt_typeof = false; }
    if args.no_consts_array { args.dotnet_consts_array = false; }
    if args.no_reuse_names { args.dotnet_reuse_names = false; }
    // low-entropy strings is a codec MODE of string encryption: imply it
    if args.low_entropy_strings { args.protect_strings = true; }
    if args.no_decoy { args.dotnet_decoy = false; }
    if args.no_bundle_encrypt { args.dotnet_bundle_encrypt = false; }
    if args.no_anti_debug { args.anti_debug = false; }
    if args.no_encrypt_code { args.encrypt_code = false; }
    if args.no_advanced_protection { args.advanced_protection = false; }
    if args.no_obfuscate_imports { args.obfuscate_imports = false; }
    if args.no_protect_strings { args.protect_strings = false; args.encrypt_strings = false; args.no_encrypt_strings = true; }
    if let Some(p) = &args.password {
        if p.is_empty() || p.contains('\r') || p.contains('\n') {
            anyhow::bail!("--password must be non-empty and contain no line breaks");
        }
        if !args.encrypt_functions && !args.encrypt_resources {
            args.encrypt_functions = true; // give the password a key to protect
        }
        if args.dotnet_lazy_decrypt {
            println!("  [i] --password binds the bulk body/resource key; --dotnet-lazy-decrypt per-function gates are not password-bound");
        }
    }
    if let Some(n) = args.make_serial {
        let secret = match &args.serial_secret {
            Some(s) if !s.is_empty() => s.clone(),
            _ => anyhow::bail!("--make-serial requires a non-empty --serial-secret"),
        };
        let seed = serial_rolling_seed(&secret);
        for _ in 0..n.max(1) { println!("{}", gen_serial_key(seed)); }
        std::process::exit(0);
    }
    if let Some(s) = &args.serial_secret {
        if s.is_empty() || s.contains('\r') || s.contains('\n') {
            anyhow::bail!("--serial-secret must be non-empty and contain no line breaks");
        }
    }
    // pipelines normalize the output extension (ts/tsx -> js/jsx, pyc -> py);
    // resolve the ACTUAL written path so the post-write steps (signing,
    // self-test, report) target the real file, not the requested name
    let output = {
        let in_ext = args.input.first().and_then(|p| p.extension())
            .map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
        match in_ext.as_str() {
            "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" => js_out_path(&output),
            "pyc" => py_out_path(&output, "py"),
            _ => output,
        }
    };
    let sign_cfg = args.sign_pfx.clone().map(|p| {
        (p, args.sign_password.clone(), args.sign_timestamp.clone(), args.anti_tamper)
    });
    let st_cfg = if args.self_test {
        if args.serial_secret.is_some() || args.password.is_some() {
            println!("  [i] --self-test skipped: the serial/password gate makes the obfuscated build");
            println!("      block on console input by design - a behavior diff is expected, not a defect");
            None
        } else {
            Some((args.input.clone(), output.clone(),
                  args.self_test_args.clone(), args.self_test_timeout))
        }
    } else {
        None
    };
    run_cli_inner(args)?;
    if let Some((pfx, pw, ts, at)) = sign_cfg {
        println!("  [*] Authenticode signing ({} target(s))...", if output.is_dir() { "folder" } else { "1" });
        let n = sign::sign_output(&output, &pfx, &pw, &ts)?;
        println!("  [✓] signed {n} file(s) with {}", pfx.display());
        if at {
            println!("  [i] note: the certificate is appended after the anti-tamper self-hash tail;");
            println!("      the runtime integrity check detects the foreign tail and disables itself");
            println!("      (fail-open by design) - the Authenticode signature is now the integrity layer");
        }
    }
    if let Some((inputs, output, st_args, st_timeout)) = st_cfg {
        self_test::run(&inputs, &output, &st_args, st_timeout)?;
    }
    if let Some(rp) = report_path {
        match write_report(&rp, &inputs, &output, &layers) {
            Ok(()) => println!("  [✓] protection report: {}", rp.display()),
            Err(e) => println!("  [!] report write failed: {e}"),
        }
    }
    Ok(())
}

struct ReportLayers {
    protect_strings: bool,
    anti_tamper: bool,
    anti_debug: bool,
    encrypt_functions: bool,
    encrypt_resources: bool,
    encrypt_code: bool,
    advanced_protection: bool,
    obfuscate_imports: bool,
    obfuscate_exports: bool,
    obfuscate_code: bool,
    hide_calls: bool,
    self_defending: bool,
    max_protection: bool,
    watermark: Option<String>,
}

fn sha256_hex_file(path: &std::path::Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    Some(crate::sha256::sha256_hex(&data))
}

fn pe_section_names(data: &[u8]) -> Option<Vec<String>> {
    let pe = advanced_obfuscator::PEFile::parse(data.to_vec()).ok()?;
    Some(pe.sections.iter().map(|s| s.name.trim_end_matches('\x00').to_string()).collect())
}

fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => { out.push('\\'); out.push('"'); }
            c if c == char::from(92) => { out.push('\\'); out.push('\\'); }
            c if c == char::from(10) => { out.push('\\'); out.push('n'); }
            c if c == char::from(13) => { out.push('\\'); out.push('r'); }
            c if c == char::from(9) => { out.push('\\'); out.push('t'); }
            c if (c as u32) < 0x20 => out.push_str(&format!("{}u{:04x}", char::from(92), c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Analyze one output file for the protection report (PE facts, watermarks).
fn file_report_json(p: &std::path::Path) -> String {
    let bytes = std::fs::metadata(p).map(|md| md.len()).unwrap_or(0);
    let hash = sha256_hex_file(p).map(|h| json_str(&h)).unwrap_or_else(|| "null".into());
    let data = std::fs::read(p).unwrap_or_default();
    let (managed, sections, wms) = match advanced_obfuscator::PEFile::parse(data.clone()) {
        Ok(pe) => {
            let managed = dotnet::is_dotnet(&pe);
            let secs: Vec<String> = pe.sections.iter()
                .map(|s| json_str(s.name.trim_end_matches('\0'))).collect();
            (managed, format!("[{}]", secs.join(", ")), watermark::extract(&data))
        }
        Err(_) => (false, "null".to_string(), watermark::extract(&data)),
    };
    let wm_json = if wms.is_empty() { "[]".to_string() } else {
        let items: Vec<String> = wms.iter().map(|w| json_str(w)).collect();
        format!("[{}]", items.join(", "))
    };
    format!("{{\"path\": {}, \"bytes\": {}, \"sha256\": {}, \"managed_pe\": {}, \"sections\": {}, \"watermarks\": {}}}",
        json_str(&p.display().to_string()), bytes, hash, managed, sections, wm_json)
}

/// Post-run protection report: hashes + sizes for input/output, PE facts
/// (managed image, section list so injected stub sections are visible), and
/// the layers that were requested. Written as JSON.
fn write_report(path: &std::path::Path, inputs: &[std::path::PathBuf],
                output: &std::path::Path, layers: &ReportLayers) -> Result<()> {
    let mut j = String::new();
    j.push_str("{
  \"tool\": \"exe_obfuscator\",
");
    // input block
    j.push_str("  \"input\": ");
    if inputs.len() == 1 {
        let p = &inputs[0];
        let (bytes, hash) = std::fs::metadata(p).map(|md| (md.len(), sha256_hex_file(p))).unwrap_or((0, None));
        j.push_str(&format!("{{\"path\": {}, \"bytes\": {}, \"sha256\": {}}}",
            json_str(&p.display().to_string()), bytes,
            hash.map(|h| json_str(&h)).unwrap_or_else(|| "null".into())));
    } else {
        j.push('[');
        for (i, p) in inputs.iter().enumerate() {
            if i > 0 { j.push_str(", "); }
            j.push_str(&json_str(&p.display().to_string()));
        }
        j.push(']');
    }
    j.push_str(",
");
    // output block
    j.push_str("  \"output\": ");
    if output.is_file() {
        let (bytes, hash) = std::fs::metadata(output).map(|md| (md.len(), sha256_hex_file(output))).unwrap_or((0, None));
        let data = std::fs::read(output).unwrap_or_default();
        let managed = dotnet::is_dotnet(&advanced_obfuscator::PEFile::parse(data.clone()).unwrap_or(
            advanced_obfuscator::PEFile { data: Vec::new(), dos_header_offset: 0, pe_header_offset: 0,
                sections: Vec::new(), import_table_rva: 0, string_locations: Vec::new(), pin_md_root: false, md_root_len_at_orig: 0, imp_pkg: None}));
        let sections = pe_section_names(&data);
        let wms = watermark::extract(&data);
        let sec_json = sections.map(|ss| {
            let items: Vec<String> = ss.iter().map(|s| json_str(s)).collect();
            format!("[{}]", items.join(", "))
        }).unwrap_or_else(|| "null".into());
        let wm_json = if wms.is_empty() { "[]".to_string() } else {
            let items: Vec<String> = wms.iter().map(|w| json_str(w)).collect();
            format!("[{}]", items.join(", "))
        };
        // object left OPEN here; the PZ1 loader companion (below) and the
        // final "}" complete it
        j.push_str(&format!("{{\"path\": {}, \"bytes\": {}, \"sha256\": {}, \"managed_pe\": {}, \"sections\": {}, \"watermarks\": {}",
            json_str(&output.display().to_string()), bytes,
            hash.map(|h| json_str(&h)).unwrap_or_else(|| "null".into()), managed, sec_json, wm_json));
        // PZ1 two-file compression: the runnable half (<output>.loader.exe)
        // carries the metadata/watermark - report it alongside the payload
        let loader = output.with_file_name(format!("{}.loader.exe",
            output.file_name().and_then(|s| s.to_str()).unwrap_or("out")));
        if loader.is_file() {
            j.push_str(&format!(", \"loader\": {}", file_report_json(&loader)));
        }
        j.push_str("}");
        } else {
        // directory output (folder/multi-file mode): report every produced file
        let mut entries: Vec<String> = Vec::new();
        if let Ok(rd) = std::fs::read_dir(output) {
            for e in rd.flatten() {
                let p = e.path();
                if !p.is_file() { continue; }
                entries.push(file_report_json(&p));
            }
        }
        entries.sort();
        j.push_str(&format!("{{\"dir\": {}, \"files\": [{}]}}",
            json_str(&output.display().to_string()), entries.join(", ")));
    }
    j.push_str(",\n");
    // layers block
    j.push_str("  \"requested_layers\": {");
    let ls = [
        ("protect_strings", layers.protect_strings), ("anti_tamper", layers.anti_tamper),
        ("anti_debug", layers.anti_debug), ("encrypt_functions", layers.encrypt_functions),
        ("encrypt_resources", layers.encrypt_resources), ("encrypt_code", layers.encrypt_code),
        ("advanced_protection", layers.advanced_protection), ("obfuscate_imports", layers.obfuscate_imports),
        ("obfuscate_exports", layers.obfuscate_exports), ("obfuscate_code", layers.obfuscate_code),
        ("hide_calls", layers.hide_calls), ("self_defending", layers.self_defending),
        ("max_protection", layers.max_protection),
    ];
    for (i, (k, v)) in ls.iter().enumerate() {
        if i > 0 { j.push_str(", "); }
        j.push_str(&format!("\"{}\": {}", k, v));
    }
    j.push('}');
    if let Some(wm) = &layers.watermark {
        j.push_str(&format!(",
  \"watermark_requested\": {}", json_str(wm)));
    }
    j.push_str("
}
");
    std::fs::write(path, j).with_context(|| format!("write report {}", path.display()))?;
    Ok(())
}

/// True when the folder is a published ASP.NET Core app: it carries a
/// *.runtimeconfig.json that references the Microsoft.AspNetCore.App shared
/// framework. These apps resolve controllers, Razor views, tag helpers and
/// JSON/DI models BY NAME and JIT IL dynamically, so the aggressive IL
/// transforms break them (renamed view/controller types -> TypeLoadException;
/// typeof-hiding / the IL VM / whole-assembly bundle-encryption ->
/// BadImageFormat / InvalidProgram).
fn aspnet_core_dir(dir: &std::path::Path) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { stack.push(p); continue; }
            if p.extension().map(|x| x == "json").unwrap_or(false)
                && p.file_name().map(|n| n.to_string_lossy().ends_with(".runtimeconfig.json")).unwrap_or(false)
            {
                if let Ok(txt) = std::fs::read_to_string(&p) {
                    if txt.contains("Microsoft.AspNetCore.App") { return true; }
                }
            }
            seen += 1;
            if seen > 4000 { return false; }
        }
    }
    false
}

/// True when the folder contains a WPF app (a managed DLL referencing
/// PresentationFramework). WPF resolves its compiled XAML (BAML) resources by
/// pack-URI (`/Asm;component/view.xaml`); whole-assembly bundle encryption
/// loads the assembly via Assembly.Load(bytes), outside the load context the
/// pack-URI scheme resolves against, so the BAML lookup fails with
/// XamlParseException. Rename / IL-VM / typeof-hiding are fine for WPF - only
/// bundle-encryption must be skipped.
fn dir_has_wpf(dir: &std::path::Path) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    let mut seen = 0;
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() { stack.push(p); continue; }
            if p.extension().map(|x| x == "dll").unwrap_or(false) {
                if let Ok(bytes) = std::fs::read(&p) {
                    if bytes.windows(b"PresentationFramework".len()).any(|w| w == b"PresentationFramework") { return true; }
                }
            }
            seen += 1;
            if seen > 4000 { return false; }
        }
    }
    false
}

fn run_cli_inner(mut args: Args) -> Result<()> {
    // --decode-name is a pure utility: recover the original identifier and exit
    // --make-license: sign a license file with the --license-key private key.
    if let Some(out) = &args.make_license {
        let kp = args.license_key.clone()
            .context("--make-license requires --license-key <snk>")?;
        let bytes = std::fs::read(&kp)
            .with_context(|| format!("read license key {}", kp.display()))?;
        let key = sn_sign::parse_snk(&bytes)
            .map_err(|e| anyhow::anyhow!("--license-key {}: {e}", kp.display()))?;
        let mach: u64 = match &args.license_hwid {
            Some(s) if s.eq_ignore_ascii_case("any") => 0,
            Some(s) => {
                let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
                u64::from_str_radix(t, 16).with_context(|| format!("bad --license-hwid hex '{s}'"))?
            }
            None => 0,
        };
        let exp: i64 = match &args.license_expire {
            Some(s) => parse_expire_ticks(s)?,
            None => 0,
        };
        let mut payload = Vec::with_capacity(20);
        payload.extend_from_slice(&0x3143494Cu32.to_le_bytes()); // 'LIC1'
        payload.extend_from_slice(&mach.to_le_bytes());
        payload.extend_from_slice(&exp.to_le_bytes());
        let digest = sn_sign::sha1(&payload);
        let sig = sn_sign::sign_digest_user_key(&key, &digest);
        let mut outb = payload;
        outb.extend_from_slice(&sig);
        std::fs::write(out, &outb)
            .with_context(|| format!("write license {}", out.display()))?;
        println!("license written: {} ({} bytes; machine: {}; expires: {})",
            out.display(), outb.len(),
            if mach == 0 { "any".to_string() } else { format!("{mach:016x}") },
            args.license_expire.clone().unwrap_or_else(|| "never".to_string()));
        return Ok(());
    }
    // --print-hwid: machine hash for --hwid-lock, then exit.
    if args.print_hwid {
        #[cfg(windows)]
        {
            match machine_guid() {
                Some(g) => {
                    println!("{:016x}", hwid_hash_of(&g));
                    return Ok(());
                }
                None => anyhow::bail!("could not read the machine guid"),
            }
        }
        #[cfg(not(windows))]
        anyhow::bail!("--print-hwid is only supported on Windows");
    }
    // --snk: sign with a user-supplied strong-name key (JIEJIE.NET parity).
    if let Some(snk_path) = &args.snk {
        let bytes = std::fs::read(snk_path)
            .with_context(|| format!("read snk {}", snk_path.display()))?;
        match sn_sign::parse_snk(&bytes) {
            Ok(k) => {
                println!("  [i] strong-name signing with user key ({}-bit) from {}",
                    k.bits, snk_path.display());
                sn_sign::set_user_key(k);
            }
            Err(e) => anyhow::bail!("--snk {}: {e}", snk_path.display()),
        }
    }
    // --translate-stack (JIEJIE.NET translate= parity): decode an
    // obfuscated stack trace with one or more rename maps, print to stdout.
    if let Some(trace_path) = &args.translate_stack {
        let mut pairs: Vec<(String, String)> = Vec::new(); // new -> old
        for mp in &args.translate_map {
            let body = std::fs::read_to_string(mp)
                .with_context(|| format!("read rename map {}", mp.display()))?;
            for line in body.lines() {
                let Some((a, b)) = line.split_once(" -> ") else { continue };
                pairs.push((dotnet::unescape_ident(b.trim()), dotnet::unescape_ident(a.trim())));
            }
        }
        if pairs.is_empty() {
            anyhow::bail!("--translate-stack needs at least one --translate-map with entries");
        }
        // longest first so nested/prefixed names resolve deterministically
        pairs.sort_by_key(|(n, _)| std::cmp::Reverse(n.len()));
        let text = if trace_path == "-" {
            let mut s = String::new();
            use std::io::Read as _;
            std::io::stdin().read_to_string(&mut s).context("read stdin")?;
            s
        } else {
            std::fs::read_to_string(trace_path)
                .with_context(|| format!("read stack trace {trace_path}"))?
        };
        let mut out = text;
        for (new, old) in &pairs {
            if !new.is_empty() && out.contains(new.as_str()) {
                out = out.replace(new.as_str(), old.as_str());
            }
        }
        print!("{out}");
        return Ok(());
    }
    if let (Some(name), Some(pw)) = (&args.decode_name, &args.rename_password) {
        println!("{}", dotnet::decode_reversible_name(name, pw));
        return Ok(());
    }
    if let Some(pw) = &args.rename_password {
        dotnet::set_reversible_password(pw);
    }
    if let Some(chars) = &args.rename_chars {
        dotnet::set_custom_rename_chars(chars);
    }
    if args.extract_watermark {
        let f = &args.input[0];
        let data = std::fs::read(f).with_context(|| format!("read {f:?}"))?;
        let found = watermark::extract(&data);
        if found.is_empty() {
            println!("no watermark found in {}", f.display());
        } else {
            for id in &found { println!("watermark: {id}"); }
        }
        return Ok(());
    }


    // Version-info / manifest metadata to stamp onto the OUTPUT (both paths). Post-processing only —
    // it edits the finished file's resources and never touches the obfuscation/compression pipeline.
    let vinfo = version_info::VersionFields {
        product_name: args.product_name.clone(),
        company_name: args.company_name.clone(),
        file_description: args.file_description.clone(),
        product_version: args.product_version.clone(),
        file_version: args.file_version.clone(),
        copyright: args.copyright.clone(),
    };

    // ---- file-type pipelines (see pipeline.rs) ----
    // WASM is a strict single-file route (obfuscation = full layer set, -c =
    // WZ1 self-contained compression); PE-only switches are ignored there.
    if args.input.len() == 1 && pipeline::classify(&args.input[0]) == Some(pipeline::FileKind::Wasm) {
        return pipeline::Pipeline::run(&pipeline::WasmPipeline, &args.input, &args.output, &args);
    }

    // Script-family inputs (.py/.pyc/.js/.ts/.bat/.ps1...): when EVERY input
    // classifies into a mixable family, route by distinct family group - one
    // group means that pipeline's own single/multi/`-c` semantics; several
    // groups mean the mixed coordinator (shared per-language rename plans).
    // `.pyc` only ever routes alone (its pipeline handles the single-file
    // wrapper, but concatenation cannot apply). Sets containing anything
    // else (exes, wasm mixes, ...) fall through to the PE paths below.
    // Explicit `--bundle` under -c means the PZ1 self-extracting exe: it
    // takes priority over script-family routing (which would minify-bundle
    // the sources instead and silently ignore --bundle/--main-entry).
    if !args.input.is_empty() && !args.bundle {
        let kinds: Vec<Option<pipeline::FileKind>> =
            args.input.iter().map(|p| classify_dispatch(p)).collect();
        if let Some(groups) = kinds
            .iter()
            .map(|k| k.and_then(|k| pipeline::mix_group(k)))
            .collect::<Option<std::collections::HashSet<_>>>()
        {
            match groups.len() {
                1 => {
                    let k = kinds[0].unwrap();
                    if pipeline::run_single_kind(k, &args.input, &args.output, &args)? {
                        return Ok(());
                    }
                }
                // a set containing .pyc alongside other kinds is not mixable
                _ if groups.contains("pbc") => {}
                _ => return run_mixed_scripts_py(&args.input, &args.output, &args),
            }
        }
    }

    // SCRIPT FOLDER MODE: -i points at a directory holding script sources
    // (.bat/.cmd/.ps1/.js/.ts/.py/...) and NO PE executables. The collected
    // files run through the multi-file script pipelines (shared rename plans
    // per language group; single-kind sets keep their specialised bundling).
    // A folder containing any PE executable keeps the .NET folder path below.
    if args.input.len() == 1 && args.input[0].is_dir() {
        if let Some(files) = collect_script_folder_inputs(&args.input[0])? {
            use pipeline::FileKind as K;
            let all_py = files.iter().all(|p| pipeline::classify(p) == Some(K::Python));
            let all_markup = files.iter().all(|p| {
                matches!(pipeline::classify(p), Some(K::Html) | Some(K::Css))
            });
            let all_bs = files.iter().all(|p| {
                matches!(pipeline::classify(p), Some(K::Batch) | Some(K::PowerShell))
            });
            let all_js = files.iter().all(|p| pipeline::classify(p) == Some(K::JavaScript));
            if all_py {
                return run_python(&files, &args.output, &args);
            }
            if all_markup {
                return run_markup(&files, &args.output, &args);
            }
            if all_bs {
                return run_scripts(&files, &args.output, &args);
            }
            if all_js && args.compress {
                return run_js(&files, &args.output, &args);
            }
            // mixed kinds, or several JS/TS files to obfuscate (per-file):
            // the mixed pipeline groups by language with shared rename plans
            return run_mixed_scripts_py(&files, &args.output, &args);
        }
    }
    if args.input.len() == 1 && args.input[0].is_dir() {
        if aspnet_core_dir(&args.input[0]) {
            let mut off: Vec<&str> = Vec::new();
            if !args.no_dotnet_rename { args.no_dotnet_rename = true; off.push("rename"); }
            if args.dotnet_vm { args.dotnet_vm = false; off.push("IL-VM"); }
            if args.dotnet_encrypt_typeof { args.dotnet_encrypt_typeof = false; off.push("typeof-encrypt"); }
            if args.dotnet_bundle_encrypt { args.dotnet_bundle_encrypt = false; off.push("bundle-encrypt"); }
            if args.dotnet_flatten { args.dotnet_flatten = false; off.push("flatten"); }
            if args.dotnet_lazy_decrypt { args.dotnet_lazy_decrypt = false; off.push("lazy-decrypt"); }
            if !off.is_empty() {
                println!("[i] ASP.NET Core app detected - applying the ASP.NET-compatible protection profile.");
                println!("    Disabled {}: these break ASP.NET's name-based controller/view/model binding", off.join(", "));
                println!("    and its dynamically-compiled IL. String/resource encryption, anti-debug and");
                println!("    anti-tamper stay fully active.");
                println!();
            }
        } else if dir_has_wpf(&args.input[0]) {
            if args.dotnet_bundle_encrypt {
                args.dotnet_bundle_encrypt = false;
                println!("[i] WPF app detected - disabling whole-assembly bundle-encryption: its");
                println!("    Assembly.Load-based loader breaks WPF's pack-URI BAML resource resolution");
                println!("    (XamlParseException). Rename, IL-VM, typeof-hiding, string/resource");
                println!("    encryption, anti-debug and anti-tamper stay fully active.");
                println!();
            }
        }
        return run_folder_mode(&args);
    }
    // -c / --compress: PZ1 structural compress + runnable loader. Bypasses the obfuscation
    // pipeline entirely (same contract as wasm_obfuscator's -c).
    if args.compress {
        // An exe_obfuscator-marked input carries self-check protections
        // An exe_obfuscator-marked input carries self-check protections
        // (anti-tamper self-hash / anti-debug / encryption stubs). Under the
        // compression loader those payloads now run TEMP-EXTRACTED as a real
        // process (the loader keys off the "EXEOBFv1" footer, same treatment
        // as managed payloads), so the file-based self-hash and the OS
        // loader's TLS/bootstrap semantics hold. Compress freely in either
        // order; note the tradeoff (a temp file exists on disk at runtime).
        for p in &args.input {
            if let Ok(data) = std::fs::read(p) {
                if has_obf_footer(&data) {
                    println!("  [i] {}: obfuscated input - compressing (self-check protections run via temp extraction at launch)", p.display());
                }
            }
        }
        let algo = pz1::Algo::from_name(&args.algo).unwrap_or(pz1::Algo::Brotli);
        if args.input.len() > 1 {
            let main = args.main_entry.clone().ok_or_else(|| anyhow::anyhow!(
                "compressing multiple files requires --bundle --main-entry <file> (one of the -i inputs)"))?;
            return compress_cmd::run_bundle(&args.input, &main, &args.output, !args.no_dedup, args.level,
                                            algo, &vinfo, args.manifest, args.require_admin, args.stealth,
                                            args.watermark.as_deref());
        }
        let mut lock_hook = make_compress_lock_hook(&args)?;
        compress_cmd::run(&args.input[0], &args.output, args.single, !args.no_dedup, args.level,
                          algo, &vinfo, args.manifest, args.require_admin, args.stealth,
                          args.watermark.as_deref(),
                          lock_hook.as_mut().map(|h| h as &mut dyn FnMut(Vec<u8>) -> Result<Vec<u8>>))?;
        return Ok(());
    }

    // FOLDER MODE: -i points at a .NET application directory (main EXE's
    // alongside its dependency DLLs, e.g. a published net8.0 folder). The whole
    // set of managed assemblies is obfuscated with cross-assembly-consistent
    // renaming; the output directory receives a full copy with the managed
    // assemblies replaced by their obfuscated versions. Native apphosts are
    // left untouched (they only locate and launch the managed entry assembly).

    if args.input.len() > 1 || args.output.is_dir() {
        return run_multi_mode(&args);
    }

    // Known script/document formats this tool does not (yet) transform: fail
    // with a useful message instead of the confusing "not a PE file" that the
    // certificate stripper raises deep in the PE path.
    if args.input.len() == 1 && !args.input[0].is_dir() {
        let ext = args.input[0].extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase()).unwrap_or_default();
        match ext.as_str() {
            "vbs" | "vbe" | "wsf" | "wsc" | "sct" | "jse" | "jsf" =>
                anyhow::bail!("unsupported script type '.{ext}' (VBScript/JScript/Windows Script File). Supported: exe, dll, wasm, js, mjs, cjs, ts, jsx, tsx, py, pyc, bat, cmd, ps1, psm1, psd1, html, htm, hta, css"),
            "sh" | "bash" | "php" | "rb" | "pl" | "ahk" | "au3" | "lua" =>
                anyhow::bail!("unsupported script type '.{ext}'. Supported: exe, dll, wasm, js, mjs, cjs, ts, jsx, tsx, py, pyc, bat, cmd, ps1, psm1, psd1, html, htm, hta, css"),
            "msi" | "msp" | "msm" =>
                anyhow::bail!("Windows Installer packages ('.{ext}') are not executables and cannot be obfuscated"),
            _ => {}
        }
    }

    println!("🔒 Advanced Windows PE Executable Obfuscator");
    println!("============================================");
    println!();
    println!("Input:  {:?}", args.input[0]);
    println!("Output: {:?}", args.output);
    println!();

    // Version-info / manifest is embedded into the input BEFORE obfuscation — NOT into the finished
    // output. Post-processing the obfuscated exe with BeginUpdateResource relayouts the PE and breaks
    // the layout-/address-sensitive protection stubs (--encrypt-code / --advanced-protection), which
    // SEGFAULTS the result (and a subsequent -c compression then faithfully packs the corrupted
    // binary). The obfuscation pipeline preserves resources, so a metadata'd input carries its
    // version/manifest through to the output cleanly. We obfuscate a temp copy and delete it at the end.
    let mut effective_input = args.input[0].clone();
    let mut premeta_tmp: Option<PathBuf> = None;
    let mui_input = fs::read(&args.input[0]).map(|d| pe_has_mui_resource(&d)).unwrap_or(false);
    if mui_input && (vinfo.any() || args.manifest || args.require_admin) {
        println!("  [!] version/manifest stamping skipped: the input uses MUI resources - rebuilding its resource section breaks satellite loading at runtime");
    }
    if (vinfo.any() || args.manifest || args.require_admin) && !mui_input {
        let tmp = args.output.with_file_name(format!(
            ".{}.premeta.tmp",
            args.output.file_name().and_then(|s| s.to_str()).unwrap_or("out")
        ));
        let res = fs::copy(&args.input[0], &tmp)
            .map_err(anyhow::Error::from)
            .and_then(|_| version_info::embed(&tmp, &vinfo, args.manifest, args.require_admin));
        match res {
            Ok(kinds) if !kinds.is_empty() => {
                println!("  [✓] Metadata embedded into input pre-obfuscation: {}", kinds.join(" + "));
                effective_input = tmp.clone();
                premeta_tmp = Some(tmp);
            }
            Ok(_) => { let _ = fs::remove_file(&tmp); }
            Err(e) => { println!("  ⚠ metadata pre-embed failed: {e}"); let _ = fs::remove_file(&tmp); }
        }
    }

    // SPECIAL MODE: Rust hook brute-force
    // Managed assemblies can't take this path (it searches native Rust runtime
    // call sites) — detect that here, warn, and fall through to the standard
    // .NET pipeline instead of generating broken variants.
    let mut rust_hook_skipped_for_dotnet = false;
    if args.rust_hook_bruteforce {
        if let Ok(data) = fs::read(&effective_input) {
            if let Ok(pe) = advanced_obfuscator::PEFile::parse(data) {
                if dotnet::is_dotnet(&pe) {
                    println!("  [!] .NET: --rust-hook-bruteforce not supported for managed assemblies —");
                    println!("      it searches native Rust runtime call sites; running the standard .NET obfuscation instead");
                    println!();
                    rust_hook_skipped_for_dotnet = true;
                }
            }
        }
    }
    if args.rust_hook_bruteforce && !rust_hook_skipped_for_dotnet {
        use rust_hook_bruteforce::RustHookBruteforce;

        // Output must be a directory
        let output_dir = &args.output;
        if !output_dir.exists() {
            std::fs::create_dir_all(output_dir)?;
        }

        // Check mode: early hooks or standard
        if args.early_hooks {
            // Early hook mode - test first N calls from entry point
            if let Some(test_html) = &args.auto_test {
                println!("  [*] Early hook mode: Testing first {} bytes from entry", args.early_distance);
                println!("  [*] Max variants: {}", args.max_variants);
                println!("  [*] Test file: {}", test_html.display());

                let result = RustHookBruteforce::test_early_hooks(
                    &effective_input,
                    output_dir,
                    test_html,
                    args.early_distance,
                    args.max_variants,
                )?;

                match result {
                    Some((num, path, _candidate)) => {
                        println!("\n  [✓] SUCCESS! Early call #{} works!", num);
                        println!("  [✓] Saved to: {}", path.display());
                    }
                    None => {
                        println!("\n  [!] No working early hook found");
                    }
                }
            } else {
                println!("  [!] Early hooks require --auto-test flag");
            }
        } else if let Some(test_html) = &args.auto_test {
            // Standard mode with auto-test
            println!("  [*] Auto-test mode: Testing up to {} variants", args.max_variants);
            println!("  [*] Test file: {}", test_html.display());

            let result = RustHookBruteforce::generate_and_test_variants(
                &effective_input,
                output_dir,
                test_html,
                args.max_variants,
            )?;

            match result {
                Some((num, path, _candidate)) => {
                    println!("\n  [✓] SUCCESS! Variant #{} works!", num);
                    println!("  [✓] Saved to: {}", path.display());
                }
                None => {
                    println!("\n  [!] No working variant found after {} attempts", args.max_variants);
                    println!("  [!] Rust runtime hooking confirmed non-viable");
                }
            }
        } else {
            // Standard mode without auto-test
            println!("  [*] Brute-force mode: Generating {} variants", args.max_variants);
            let variants = RustHookBruteforce::generate_all_variants(
                &effective_input,
                output_dir,
                args.max_variants,
            )?;

            println!("\n  [✓] Generated {} variants successfully!", variants.len());
        }

        return Ok(());
    }

    // Read and parse the PE file (effective_input = the metadata-embedded temp copy when version
    // info/manifest was requested, else the original input).
    let mut exe_data = fs::read(&effective_input)
        .with_context(|| format!("Failed to read input file: {:?}", effective_input))?;

    // Strip any Authenticode certificate BEFORE parsing: layers append stub
    // sections past the old EOF, and a late strip would zero its bytes over
    // the fresh section (cert offsets are file offsets, not RVAs).
    let _ = av_hardening::strip_certificate(&mut exe_data)?;
    // Portable-PDB regeneration keeps the debug directory for row-preserving
    // builds so the remapped .pdb stays attached (same RSDS GUID).
    if !pdb_remap_eligible(&args) {
        let _ = av_hardening::strip_debug_directory(&mut exe_data);
    }

    anyhow::ensure!(!has_obf_footer(&exe_data),
        "this file was already obfuscated by exe_obfuscator - re-processing corrupts encrypted ranges; start from the original binary");

    println!("✓ Read {} bytes", exe_data.len());

    // Parse PE structure
    let mut pe_file = PEFile::parse(exe_data)?;

    println!("✓ Valid PE executable detected");

    if let Some(reason) = unsupported_subsystem_reason(&pe_file) {
        anyhow::bail!("unsupported image: {reason}");
    }

    // UPX-packed images carry the real code compressed; encryption layers
    // would encrypt the packer stub and its compressed payload ranges
    // (observed: function encryption corrupts the UPX unpacker -> crash).
    // Base (metadata-only) obfuscation remains allowed.
    let is_upx = pe_file.sections.iter()
        .any(|s| s.name.trim_end_matches('\x00').starts_with("UPX"));

    // Dart AOT executables (dart compile exe): the embedded AOT snapshot is
    // located via EOF-relative file offsets, so ANY size change - overlay
    // padding or appended stub sections - breaks the runtime. Detect the
    // runtime's diagnostic string and refuse. The needle is XOR-encoded and
    // decoded at runtime: storing it as a literal OR a plain byte array would
    // land the contiguous bytes in this binary's own .rdata, and the detector
    // would then refuse to obfuscate exe_obfuscator itself (observed).
    const DART_ENC: [u8; 22] = [0xcc, 0xd6, 0x85, 0xcb, 0xca, 0xd1, 0x85, 0xc4,
                               0xcb, 0x85, 0xe4, 0xea, 0xf1, 0x85, 0xd6, 0xcb,
                               0xc4, 0xd5, 0xd6, 0xcd, 0xca, 0xd1];
    let dart_needle: Vec<u8> = DART_ENC.iter().map(|b| b ^ 0xa5).collect();
    let is_dart_aot = pe_file.data.windows(dart_needle.len()).any(|w| w == dart_needle.as_slice());
    if is_dart_aot && (args.protect_strings || args.encrypt_strings || args.no_encrypt_strings
        || args.encrypt_functions || args.encrypt_resources || args.encrypt_code
        || args.anti_debug || args.anti_tamper || args.advanced_protection || args.stealth)
    {
        anyhow::bail!("Dart AOT executable detected (dart compile exe) - its embedded snapshot is located by file offset, so protection layers would break it; restructure the app to load the snapshot from a separate file first");
    }
    if is_upx && (args.protect_strings || args.encrypt_strings || args.no_encrypt_strings
        || args.encrypt_functions || args.encrypt_resources || args.encrypt_code
        || args.anti_debug || args.anti_tamper || args.advanced_protection || args.stealth)
    {
        anyhow::bail!("UPX-packed input detected - decompress it first (upx -d) before applying protection layers; metadata-only obfuscation is safe");
    }

    // .NET single-file self-contained bundles (dotnet publish
    // -p:PublishSingleFile --self-contained): the apphost embeds the entire
    // runtime + app as a bundle whose header offset + SHA-256 are baked into
    // the apphost. ANY PE modification (native transforms, appended stub
    // sections, overlay) shifts bytes and breaks the bundle - the app dies at
    // startup with "Bundle header version compatibility check failed". Unlike a
    // framework-dependent apphost (hostfxr.dll), a self-contained bundle has no
    // external host to detect, so match the bundle signature (SHA-256 of
    // ".net core bundle") and refuse.
    // SHA-256 of ".net core bundle", XOR-encoded: stored verbatim it lands in
    // this binary's .rdata and the detector matches exe_obfuscator itself.
    const BUNDLE_ENC: [u8; 32] = [
        0x2e, 0xb7, 0xa7, 0x1c, 0xcf, 0xc4, 0x85, 0x9d, 0xd7, 0xde, 0x36,
        0xa7, 0xb1, 0x72, 0x05, 0x97, 0xb6, 0x50, 0x1c, 0x43, 0x4a, 0x0b,
        0x96, 0xbd, 0x4b, 0x9e, 0x88, 0x6b, 0x81, 0x16, 0xcf, 0x0b];
    let dotnet_bundle_sig: Vec<u8> = BUNDLE_ENC.iter().map(|b| b ^ 0xa5).collect();
    let is_dotnet = dotnet::is_dotnet(&pe_file);
    if !is_dotnet && pe_file.data.windows(dotnet_bundle_sig.len()).any(|w| w == dotnet_bundle_sig.as_slice()) {
        anyhow::bail!(".NET single-file bundle detected (self-contained publish) - the embedded runtime+app bundle is located by a header offset/hash that any PE change breaks; obfuscate the app as a framework-dependent folder instead, or re-publish without PublishSingleFile");
    }
    // PZ1 self-extracting archives (-c --single output). The loaders locate
    // their payload footer by a backward tail scan (see c_loader), so they
    // TOLERATE appended stub sections / overlay / certs - obfuscating the
    // outer loader is allowed with a safety subset: import virtualization
    // (api hashing) and entry virtualization would break the stub's own
    // startup, so they are forced off; everything that appends or rewrites
    // in place composes (verified: strongdb bundles obfuscated with the
    // full remaining mega combo still extract and run).
    let is_pz1 = crate::compress_cmd::is_pz1_packed(&pe_file.data)
        || crate::compress_cmd::is_pz1_bundle(&pe_file.data);
    if is_pz1 {
        let mut notes = Vec::new();
        if args.obfuscate_imports || args.max_protection { notes.push("--obfuscate-imports (the loader's own IAT must stay intact; forced off)"); }
        if args.lazy_imports { notes.push("--lazy-imports (same IAT constraint)"); }
        if args.vm_entry { notes.push("--vm-entry (entry virtualization)"); }
        if args.steal_oep { notes.push("--steal-oep (entry moves)"); }
        if !notes.is_empty() {
            println!("  [i] PZ1 bundle obfuscation: {}", notes.join("; "));
        }
        args.obfuscate_imports = false;
        args.lazy_imports = false;
        args.vm_entry = false;
        args.steal_oep = false;
    }
    if !is_dotnet && crate::pe_injector::has_startpe_footer(&pe_file.data) {
        if args.av_safe {
            println!("  [i] startpe-wrapped executable detected (PE3DATA footer): applying size-preserving in-place transforms only so the wrapper's EOF footer stays valid");
        } else {
            anyhow::bail!("startpe-wrapped executable detected (PE3DATA footer): the wrapper locates its signature at a fixed offset from EOF, so appending sections or overlays fails with 'file signature is invalid'. Obfuscate the inner binary BEFORE wrapping it with startpe, or use --av-safe for size-preserving in-place obfuscation");
        }
    }
    println!("  Sections: {}", pe_file.sections.len());

    // Managed (.NET) assemblies run on the CLR and resolve everything inside the
    // assembly by metadata token, not by native code layout. The native transforms
    // below (padding-region code transforms, string encryption, entry-stub hooks,
    // import obfuscation) either do nothing useful for them or actively break the
    // loader stub / IL. .NET inputs therefore take a dedicated metadata-level path.
    if args.weave {
        if is_dotnet {
            let intensity = weave::planner::Intensity::parse(&args.weave_intensity)
                .unwrap_or(weave::planner::Intensity::Medium);
            // isolated RNG: the dry-run must not consume the shared seeded
            // stream, or --weave would shift every later pass's draws
            let secret: u64 = match &args.seed {
                Some(sv) => weave::schedule::mix64(obf_rng::parse_seed(sv) ^ 0x0EB1_0000_0000_0001),
                None => rand::Rng::gen(&mut rand::thread_rng()),
            };
            match weave::dotnet_report::dry_run_report(&pe_file, secret, intensity) {
                Ok(rep) => print!("{}", rep),
                Err(e) => println!("  [!] weave planner failed: {}", e),
            }
        } else {
            match weave::native::native_report(&pe_file) {
                Ok(rep) => print!("{}", rep),
                Err(weave::native::NExclude::NoExports) =>
                    println!("  [i] --weave: native engine (Phase 2 analysis) found no exported code functions to report on"),
                Err(e) => println!("  [!] weave native analysis failed: {:?}", e),
            }
        }
    }
    // --hide-calls is the native call-graph hider; its managed analogue is
    // the reference-proxy indirection. Alias it so the switch means "hide the
    // call graph" across both worlds.
    if is_dotnet && args.hide_calls && !args.dotnet_ref_proxy {
        println!("  [i] .NET: --hide-calls maps to --dotnet-ref-proxy (managed call-graph indirection)");
        args.dotnet_ref_proxy = true;
    }
    // --steal-oep encrypts the native entry bytes; the managed analogue is
    // method-body encryption (the entry method's IL is ciphertext at rest).
    if is_dotnet && args.steal_oep && !args.encrypt_functions {
        println!("  [i] .NET: --steal-oep maps to --encrypt-functions (entry method body encrypted at rest)");
        args.encrypt_functions = true;
    }
    // --encrypt-code encrypts native code regions; the managed analogue is
    // method-body encryption.
    if is_dotnet && args.encrypt_code && !args.encrypt_functions {
        println!("  [i] .NET: --encrypt-code maps to --encrypt-functions (IL bodies encrypted at rest)");
        args.encrypt_functions = true;
    }
    // --advanced-protection bundles native anti-debug + code encryption +
    // control flow; the managed bundle is anti-debug + body encryption (IL
    // control-flow obfuscation is already on by default).
    if is_dotnet && args.advanced_protection {
        let mut mapped: Vec<&str> = Vec::new();
        if !args.anti_debug { args.anti_debug = true; mapped.push("anti-debug"); }
        if !args.encrypt_functions { args.encrypt_functions = true; mapped.push("encrypt-functions"); }
        if !mapped.is_empty() {
            println!("  [i] .NET: --advanced-protection maps to {}", mapped.join(" + "));
        }
    }
    // --obfuscate-code rewrites native INT3 padding; managed IL control-flow
    // obfuscation (default-on) is the equivalent - note instead of warning.
    if is_dotnet && args.obfuscate_code && !args.no_obfuscate_code && !args.no_dotnet_cflow {
        println!("  [i] .NET: --obfuscate-code is covered by the IL control-flow obfuscation (active by default)");
    }
    let md_rva_orig = if is_dotnet { dotnet::cli_md_rva(&pe_file) } else { None };
    if is_dotnet && dotnet::is_mixed_mode(&pe_file) {
        println!("  [i] mixed-mode C++/CLI assembly detected: native code is present; metadata renaming may break native interop (IJW thunks, exported wrappers) - review the output carefully");
    }
    if is_dotnet {
        println!("✓ .NET (managed) assembly detected — metadata-level obfuscation path");
    }
    // Control Flow Guard: any native code mutation (padding rewrites,
    // instruction mutation, encryption) invalidates the Guard CF metadata
    // (the GFIDS table lists every valid indirect-call target). A modified
    // CFG image faults (0xC0000409) the moment enforcement checks a target
    // we added. Neutralize it for any run that will touch native code.
    if !is_dotnet {
        let opt0 = pe_file.pe_header_offset + 24;
        if opt0 + 72 <= pe_file.data.len() {
            let dc = u16::from_le_bytes([pe_file.data[opt0 + 70], pe_file.data[opt0 + 71]]);
            if dc & 0x4000 != 0 {
                let will_modify = (args.obfuscate_code && !args.no_obfuscate_code)
                    || args.protect_strings || args.anti_debug || args.anti_tamper
                    || args.encrypt_functions || args.encrypt_resources || args.encrypt_code
                    || args.advanced_protection || args.obfuscate_imports || args.hide_calls
                    || args.vm_entry || args.steal_oep || args.max_protection;
                if will_modify {
                    let nd = dc & !0x4000;
                    pe_file.data[opt0 + 70..opt0 + 72].copy_from_slice(&nd.to_le_bytes());
                    // also clear the Guard CF entries inside the load
                    // config (x64: check @ +0x48, dispatch @ +0x50, function
                    // table @ +0x58, count @ +0x60)
                    let magic = u16::from_le_bytes([pe_file.data[opt0], pe_file.data[opt0 + 1]]);
                    let dd_base = opt0 + if magic == 0x20B { 112 } else { 96 };
                    if dd_base + 11 * 8 <= pe_file.data.len() {
                        let lc_rva = u32::from_le_bytes(pe_file.data[dd_base + 10 * 8..dd_base + 10 * 8 + 4].try_into().unwrap());
                        if lc_rva != 0 {
                            let lc_off = pe_file.sections.iter().find_map(|s| {
                                let span = s.virtual_size.max(s.raw_size);
                                if lc_rva >= s.virtual_address && lc_rva < s.virtual_address + span {
                                    Some(s.raw_address as usize + (lc_rva - s.virtual_address) as usize)
                                } else { None }
                            });
                            if let Some(lc_off) = lc_off {
                                let (zero_from, zero_to) = if magic == 0x20B { (lc_off + 0x70, lc_off + 0x90) } else { (lc_off + 0x48, lc_off + 0x58) }; // PE32+ GuardCF fields are at +0x70..+0x90: +0x48..+0x68 is ProcessHeapFlags/EditList/SECURITY COOKIE there - zeroing it blanks the /GS cookie and kills the process (hostname.exe regression)
                                if zero_to <= pe_file.data.len() {
                                    for b in &mut pe_file.data[zero_from..zero_to] { *b = 0; }
                                }
                            }
                        }
                    }
                    println!("  [i] Control Flow Guard detected: GUARD_CF neutralized (code modification invalidates the Guard CF metadata; without this the image faults under CFG enforcement)");
                }
            }
        }
    }
    let mut sn_rekey = false;
    if is_dotnet {
        // strong-named inputs are re-keyed to the tool key and re-signed at
        // write-out, so protections can run instead of being skipped
        if dotnet::strong_named_unrekeyable_pe(&pe_file) {
            println!("  [i] strong-named with a non-reusable key - copied through untouched (modifying it would invalidate its signature)");
            std::fs::copy(&args.input[0], &args.output)?;
            return Ok(());
        }

        sn_rekey = dotnet::rekey_single(&mut pe_file);
        if sn_rekey {
            println!("  [i] strong-named input: re-keyed to the tool key (re-signed at write-out)");
        }
    }
    println!();

    // The x64-stub features only exist as hand-written x86-64 assembly; for a
    // native non-x86-64 image (PE32 or ARM64) they will be refused/skipped, so
    // reflect that in the plan instead of advertising protections that cannot
    // run.
    let x64_stub_ok = native_is_64bit(&pe_file);
    let stub_ok = is_dotnet || x64_stub_ok;

    // 32-bit (or non-AMD64) NATIVE images cannot host the x86-64 protection
    // stubs. Instead of refusing outright, DEGRADE: every x64-assembly layer
    // is dropped with a note and the arch-neutral transforms (padding-region
    // code obfuscation, timestamp/section/DOS-stub/rich-header randomization,
    // overlay, watermark, compression) still run. The per-feature ensure!
    // guards further down remain as backstops. (Managed 32-bit .NET exes are
    // pure IL and always got the full protection set.)
    if !is_dotnet && !native_is_64bit(&pe_file) {
        let mut skipped: Vec<&str> = Vec::new();
        macro_rules! dropf { ($f:ident, $n:literal) => { if args.$f { args.$f = false; skipped.push($n); } } }

        // --obfuscate-imports has an x86 resolver (api_hash::build_section_x86)
        // --vm-entry has an x86 interpreter (vm_entry::virtualize_entry_x86)

        // --entry-stub-decrypt / --tls-callback-decrypt are legacy aliases of
        // --protect-strings (converted before this point) and need no drop;
        // --self-defending has no native implementation on either arch
        dropf!(writable_rdata_decrypt, "--writable-rdata-decrypt");
        dropf!(lazy_imports, "--lazy-imports");
        // --anti-debug / --expire-date / --hwid-lock / --license-key have
        // native x86 ports (native_locks_x86) and are NOT dropped; the
        // remaining lock kinds (serial, password prompts) are x64-only.

        // --trial-runs / --trial-days now have a native x86 stub
        // (native_locks_x86::apply_trial) and are NOT dropped.
        if !skipped.is_empty() {
            println!("  [!] 32-bit (non-x86-64) native image: x86-64 assembly layers skipped: {}", skipped.join(" "));
            println!("      Still applied: --protect-strings / --anti-debug / --anti-dump / --anti-tamper /");
            println!("      --expire-date / --hwid-lock (native x86 stubs),");
            println!("      padding-region code obfuscation, timestamp / section / DOS-stub / rich-header");
            println!("      randomization, overlay, watermark, compression. (32-bit MANAGED .NET exes");
            println!("      are pure IL and always receive the full protection set.)");
        }
    }

    // Display what protections will be applied
    println!("🛡️  Protection Features:");
    println!("  • DOS stub randomization: {}", if args.randomize_dos_stub { "✓ (AGGRESSIVE)" } else { "✗ (safe default)" });
    println!("  • Timestamp modification: {}", if args.modify_timestamps { "✓" } else { "✗" });
    println!("  • Overlay data: {}", if args.add_overlay { "✓" } else { "✗" });
    println!("  • Code obfuscation: {}", if args.obfuscate_code && !args.no_obfuscate_code && !is_dotnet { "✓" } else { "✗" });
    println!("  • Section renaming: {}", if args.randomize_sections && !args.no_section_randomization { if args.garbage_section_names { "✓ (GARBAGE names)" } else { "✓ (plausible names)" } } else { "✗" });
    println!("  • Rich header scrambling: {}", if args.scramble_rich_header { "✓ (AGGRESSIVE)" } else { "✗ (safe default)" });
    println!("  • String encryption: {}", if args.encrypt_strings && !args.no_encrypt_strings { if is_dotnet { "✓ (#US heap)" } else { "✓" } } else { "✗" });
    println!("  • Anti-debug: {}", if (args.anti_debug || args.advanced_protection) && !args.no_anti_debug && stub_ok { "✓" } else { "✗" });
    println!("  • Anti-tamper (self-hash): {}", if args.anti_tamper && stub_ok { "✓" } else { "✗" });
    println!("  • Runtime string protection: {}", if args.protect_strings && stub_ok { "✓" } else { "✗" });
    println!("  • Function encryption: {}", if args.encrypt_functions && stub_ok { "✓" } else { "✗" });
    println!("  • Resource encryption: {}", if args.encrypt_resources && stub_ok { "✓" } else { "✗" });
    println!("  • Code encryption (native padding/regions): {}", if !is_dotnet && x64_stub_ok && (args.encrypt_code || args.advanced_protection) && !args.no_encrypt_code && !args.no_advanced_protection { "✓" } else { "✗" });
    if is_dotnet {
        println!("  • .NET identifier renaming: {}", if args.no_dotnet_rename { "✗" } else { "✓" });
        println!("  • .NET control-flow obfuscation: {}", if args.no_dotnet_cflow { "✗" } else { "✓" });
        println!("  • .NET constant encoding: {}", if args.no_dotnet_consts { "✗" } else { "✓" });
    }
    if !is_dotnet && !x64_stub_ok
        && (args.anti_debug || args.anti_tamper || args.protect_strings
            || args.encrypt_functions || args.encrypt_resources || args.encrypt_code) {
        println!("  [i] image is not x86-64 (PE32 or non-AMD64 machine): 64-bit-stub features above will be refused or skipped");
    }
    // (--self-defending -> --anti-tamper for PE targets is applied earlier,
    // next to the other cross-type aliases, so every consumer sees it)
    println!();

    if is_dotnet {
        warn_unsupported_for_dotnet(&args);
    }
    // .NET IL rewriting runs FIRST among the managed layers: control-flow
    // obfuscation (branch inversion, opaque dead branches, junk) and constant
    // encoding relocate/rewrite every method body BEFORE any encryption layer
    // (user strings below, method-body/resource encryption + module init last)
    // so the flow is obfuscated first and the encryption lands on top.
    // .NET IL rewriting: control-flow obfuscation (branch inversion with no-op
    // trampolines, opaque dead branches, unreachable junk) and integer-constant
    // encoding. Method bodies are relocated wholesale; bodies that cannot be
    // rewritten safely are left untouched. Runs before user-string encryption
    // and the module-initializer injection (both re-read bodies via MethodDef RVAs).
    // assembly merge runs FIRST: the library's types become locals, so the
    // rename/il-obf/string stages obfuscate them together with the app code
    if is_dotnet && !args.merge_assemblies.is_empty() {
        for lib in &args.merge_assemblies {
            let name = lib.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| lib.display().to_string());
            match fs::read(lib) {
                Ok(bytes) => match dotnet::merge_library(&mut pe_file, &bytes) {
                    Ok(n) => println!("  [✓] Merged {name} ({n} types) - the output is self-contained"),
                    Err(e) => println!("  [!] merge of {name} skipped: {e:#}"),
                },
                Err(e) => println!("  [!] cannot read {name}: {e}"),
            }
        }
    }
    let pdb_remap_on = pdb_remap_eligible(&args);
    let mut dbg_maps: Vec<dotnet::IlDebugMap> = Vec::new();
    // hide array initializers BEFORE il-obf: cflow/consts encoding would
    // dissolve the literal ldc forms the pattern matcher needs


    if is_dotnet && args.hide_arrays {
        match dotnet::hide_array_initializers(&mut pe_file) {
            Ok(n) if n > 0 => println!("  [✓] Hid array initializers in {n} method body(ies)"),
            Ok(_) => {}
            Err(e) => println!("  [!] array hiding failed: {e}"),
        }
    }
    // Execution Weaving (--weave): split integer statement-runs into
    // interpreter-executed fragments with a keyed channel. Runs BEFORE the
    // IL rewriters so the planner sees pristine statement runs; the
    // interpreter and woven bodies register in VM_INTERP_RVAS, which keeps
    // every later rewriter (cflow/consts/junk) off them.
    if is_dotnet && args.weave {
        // Composition with lazy per-method decryption / IL-VM layers is
        // opt-in (EXEOBF_WEAVE_LAZY=1) while under validation: the lazy pass
        // relocates every body (woven ones included) and bakes gates into
        // any caller of a lazy method - woven stitches calling lazy splices
        // are the risky case under test.
        let lazy_on = args.dotnet_lazy_decrypt
            || (args.max_protection && !args.no_lazy_decrypt)
            || args.dotnet_vm || args.vm_entry;
        // Blazor: the weave channel init is not mono-safe either (facade MemberRefs
        // in the injected initializer) - on Blazor hosts compose stays opt-in
        // via EXEOBF_WEAVE_LAZY=1 exactly as before; the profile only lifts
        // the gate for the proven-safe paths.
        let compose = std::env::var_os("EXEOBF_WEAVE_LAZY").is_some();
        if lazy_on && !compose {
            println!("  [i] execution weaving disabled: an IL-virtualization layer (--dotnet-lazy-decrypt/--dotnet-vm/--vm-entry/--max-protection) is active - set EXEOBF_WEAVE_LAZY=1 to compose (experimental)");
        } else {
        let secret: u64 = crate::obf_rng::rng().gen();
        match weave::pass::weave_assembly(&mut pe_file, secret) {
            Ok(s) if s.methods_woven > 0 => println!(
                "  [\u{2713}] execution weaving - {} method(s), {} region(s), {} bytecode cells",
                s.methods_woven, s.regions_woven, s.cells),
            Ok(_) => println!("  [i] execution weaving - no weaveable regions (v1 whitelist: integer statement runs without calls/strings/fields)"),
            Err(e) => println!("  [!] execution weaving failed: {e:#}"),
        }
        }
    }
    if is_dotnet && (!args.no_dotnet_cflow || !args.no_dotnet_consts || args.dotnet_flatten) {
        println!("  [*] .NET: rewriting IL (control flow + constants)...");
        let pass: Option<&mut Vec<dotnet::IlDebugMap>> = if pdb_remap_on { Some(&mut dbg_maps) } else { None };
        if args.dotnet_encrypt_typeof {
            match dotnet::encrypt_typeof(&mut pe_file) {
                Ok(n) if n > 0 => println!("  [\u{2713}] typeof() hidden at {n} call site(s)"),
                Ok(_) => {}
                Err(e) => println!("  [!] typeof encryption skipped: {e:#}"),
            }
        }
        if args.dotnet_consts_array && !args.no_consts_array {
            match dotnet::protect_constants(&mut pe_file) {
                Ok(n) if n > 0 => println!("  [\u{2713}] constants/strings moved to getters at {n} site(s)"),
                Ok(_) => {}
                Err(e) => println!("  [!] constants protection skipped: {e:#}"),
            }
        }
        match dotnet::obfuscate_il(
            &mut pe_file,
            !args.no_dotnet_cflow,
            !args.no_dotnet_consts,
            !args.no_dotnet_cflow,
            args.dotnet_flatten,
            args.dotnet_junk_scale,
            args.dotnet_poison,
            pass,
        ) {
            Ok(s) if s.rewritten > 0 => println!(
                "  [✓] Rewrote {} method bodies ({} flattened, {} branches inverted, {} constants encoded, {} junk blocks, {} mutations, {} junk instrs, {} poison runs)",
                s.rewritten, s.flattened, s.inverted, s.consts, s.junk, s.mutated, s.nops, s.poisoned
            ),
            Ok(_) => println!("  [~] No eligible method bodies for IL rewriting"),
            Err(e) => println!("  [!] .NET IL rewriting failed: {e}"),
        }
        println!();
    }


    // DEBUG: VirtualProtect-only test
    if is_dotnet {
        // Managed assemblies: no native code/stub transforms (see note above).
        // --encrypt-strings/--protect-strings share the metadata-level #US
        // implementation (every user string is encrypted; the injected helper
        // decrypts each one at the ldstr site at runtime).
        if (args.encrypt_strings || args.protect_strings || args.hide_alloc_callstack || args.low_entropy_strings) && !args.no_encrypt_strings {
            println!("  [*] .NET: encrypting user strings (runtime-decrypted via injected helper)...");
            let stem_rules = crate::rules::load_rules(args.rules.as_deref(), None)?;
            let stem_lib = args.input[0].file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            let stem_keep: std::collections::HashSet<String> = crate::rules::keep_strings(
                &crate::rules::rules_for_lib(&stem_rules, "dotnet", &stem_lib)).into_iter().collect();
            // KNOWN-OPEN: in this SINGLE-FILE position, protect-strings +
            // --encrypt-resources breaks ResourceManager lookups at runtime
            // ("Could not find any resources..." - WsatConfig/ComSvcConfig
            // deterministic, x86 framework exes). The resource blob itself
            // encrypts/decrypts correctly (sim-verified); the ResourceManager
            // baseName string decryption is the suspected corruption. The
            // FOLDER pipeline with identical flags works - use it until this
            // is root-caused (needs an instrumented string-decrypt trace).
            match dotnet::encrypt_user_strings(&mut pe_file, &stem_keep, args.hide_alloc_callstack, args.low_entropy_strings) {
                Ok(0) => println!("  [~] No .NET user strings found to encrypt"),
                Ok(n) => println!("  [✓] Encrypted {n} .NET user strings in the #US heap (all strings now decrypt at runtime)"),
                Err(e) => println!("  [!] .NET user-string encryption failed: {e}"),
            }
            println!();
        }
        if args.hide_alloc_callstack {
            if let Ok(st) = dotnet::locate_streams_pub(&pe_file) {
                if let Some((_, sz)) = st.blob { eprintln!("[dbg] after-strings blob size = {}", sz); }
            }
        }
    } else if args.debug_vp_only {
        println!("  [DEBUG] VirtualProtect-only test mode");
        DebugVirtualProtect::test_vp_only(&mut pe_file)?;
    }
    // DEBUG: VirtualProtect + one string
    else if args.debug_vp_one_string {
        println!("  [DEBUG] VirtualProtect + one string test mode");
        DebugVirtualProtect::test_vp_one_string(&mut pe_file)?;
    }
    // EXPERIMENTAL: Post-CRT hooking (NEW - Recommended for string encryption)
    else if args.post_crt_hook {
        println!("  [*] Using EXPERIMENTAL post-CRT hooking...");
        println!("  [*] This runs AFTER runtime initialization (safer than pre-init methods)");
        println!();

        // Detect or override compiler type
        use crate::advanced_obfuscator::CompilerType;
        let compiler_type = if args.c_toolchain {
            println!("  [*] --c-toolchain specified: Forcing C/MinGW detection");
            CompilerType::MSVC  // Treat as MSVC-style C/MinGW
        } else {
            pe_file.detect_compiler()
        };

        match compiler_type {
            CompilerType::MSVC => {
                if args.c_toolchain {
                    println!("  [✓] Applying: C/MinGW executable obfuscation");
                } else {
                    println!("  [✓] Detected: MSVC C++ executable");
                }
                println!("  [*] Attempting MSVC/MinGW CRT hook...");
                println!();

                match PostCRTHook::implement(&mut pe_file) {
                    Ok(_) => {
                        println!("  [✓] MSVC CRT hook succeeded!");
                        println!("  [✓] String encryption will be active at runtime");
                    }
                    Err(e) => {
                        let error_msg = e.to_string();

                        // Check if error is due to missing VirtualProtect
                        if error_msg.contains("VirtualProtect") {
                            println!("  [!] VirtualProtect not found in import table");
                            println!("  [!] This executable doesn't import VirtualProtect (common in old executables)");
                            println!("  [*] AUTOMATIC FALLBACK: Using section-based decryption");
                            println!("  [*] This approach doesn't require VirtualProtect");
                            println!();

                            match VirtualProtectDecrypt::implement(&mut pe_file) {
                                Ok(_) => {
                                    println!("  [✓] Section-based decryption implemented!");
                                    println!("  [✓] String encryption active (.rdata marked writable)");
                                    println!();
                                    println!("  [ℹ] Note: .rdata section is writable in PE headers");
                                    println!("      This is required for decryption without VirtualProtect");
                                }
                                Err(e2) => {
                                    println!("  [!] Section-based decryption also failed: {}", e2);
                                    println!("  [!] Continuing with baseline obfuscation only");
                                }
                            }
                        } else {
                            println!("  [!] Post-CRT hook failed: {}", error_msg);
                            println!("  [!] FALLBACK: Continuing with baseline obfuscation (safe)");
                            println!("  [!] String encryption will NOT be active");
                        }
                    }
                }
            }

            CompilerType::Rust => {
                println!("  [✓] Detected: RUST executable");
                println!("  [!] Post-CRT hooking NOT viable for Rust (0/123 success rate in testing)");
                if args.protect_strings {
                    // --protect-strings (applied later in the pipeline) encrypts
                    // the same strings with a chained entry stub; running the
                    // section-based fallback too would encrypt the strings twice
                    // and leave a stale stub in the entry chain (anti-tamper
                    // mismatch crash). Skip it and let --protect-strings cover
                    // string encryption.
                    println!("  [*] --protect-strings is active: skipping redundant section-based fallback");
                    println!("      (protect-strings supersedes post-CRT hooking on Rust binaries)");
                } else {
                println!("  [*] AUTOMATIC: Using section-based string encryption instead");
                println!("  [i] Alternative: Use compile-time tools (obfstr/litcrypt crates)");
                println!();

                match VirtualProtectDecrypt::implement(&mut pe_file) {
                    Ok(_) => {
                        println!("  [✓] Section-based string encryption implemented!");
                        println!("  [✓] Strings encrypted with entry stub decryption");
                        println!("  [i] Note: .rdata section marked as writable in PE headers");
                    }
                    Err(e) => {
                        println!("  [!] Section-based encryption failed: {}", e);
                        println!("  [!] Continuing with baseline obfuscation only");
                    }
                }
                }
            }

            CompilerType::MinGW => {
                println!("  [✓] Detected: MinGW/GCC executable");
                println!("  [*] Using section-based string encryption (MinGW-compatible)");
                println!("  [i] Note: Post-CRT hook not available (MSVC-only feature)");
                println!();

                match VirtualProtectDecrypt::implement(&mut pe_file) {
                    Ok(_) => {
                        println!("  [✓] Section-based string encryption implemented!");
                        println!("  [✓] Strings encrypted with entry stub decryption");
                        println!("  [✓] No MSVC runtime required (PE-level approach)");
                        println!("  [i] Note: .rdata section marked as writable in PE headers");
                    }
                    Err(e) => {
                        println!("  [!] Section-based encryption failed: {}", e);
                        println!("  [!] Continuing with baseline obfuscation only");
                    }
                }
            }

            CompilerType::Unknown => {
                println!("  [!] Detected: Unknown compiler type");
                println!("  [!] Cannot determine if post-CRT hook is compatible");
                println!("  [!] RECOMMENDATION: Use baseline obfuscation only");
                println!();
                println!("  [*] Applying baseline obfuscation without string encryption...");
            }
        }
    }
    // TEST: Minimal PEB stub (debugging)
    else if args.test_minimal_stub {
        println!("  [TEST] Using minimal PEB-based stub...");
        MinimalStubTest::test_minimal_redirect(&mut pe_file)?;
    }
    // TEST: Absolute jump stub (debugging)
    else if args.test_absolute_stub {
        println!("  [TEST] Using absolute jump stub...");
        MinimalStubTest::test_absolute_redirect(&mut pe_file)?;
    }
    // FULL VirtualProtect implementation (COMPLETE SOLUTION)
    else if args.full_virtualprotect {
        println!("  [*] Using FULL VirtualProtect with import resolution...");
        println!("  [*] This is the COMPLETE solution with runtime API calls");
        FullVirtualProtect::implement(&mut pe_file)?;
    }
    // Writable .rdata decryption (WORKING METHOD - makes .rdata writable)
    else if args.writable_rdata_decrypt {
        println!("  [*] Using writable .rdata method (PE modification)...");
        println!("  [!] WARNING: May still crash - Windows may override PE characteristics");
        println!("  [!] Use --post-crt-hook for better results");
        VirtualProtectDecrypt::implement(&mut pe_file)?;
    }
    // Entry Point Stub Decryption (May crash - .rdata read-only issue)
    else if args.entry_stub_decrypt {
        println!("  [*] Using Entry Point Stub decryption...");
        println!("  [!] WARNING: May crash due to .rdata write protection");
        println!("  [!] Use --post-crt-hook instead (recommended)");
        EntryStubDecryption::implement(&mut pe_file)?;
    }
    // TLS Callback Decryption (May crash - .rdata read-only issue)
    else if args.tls_callback_decrypt {
        println!("  [*] Using TLS Callback decryption...");
        println!("  [!] WARNING: May crash due to .rdata write protection");
        println!("  [!] Use --post-crt-hook instead (recommended)");
        TLSCallbackDecryption::implement(&mut pe_file)?;
    }
    // String encryption (enabled by default, use --no-encrypt-strings to disable)
    // This runs AFTER the special methods above (post-crt-hook, etc.) if none were used
    else if args.encrypt_strings && !args.no_encrypt_strings {
        if args.protect_strings {
            // --protect-strings covers everything --encrypt-strings hides (and more):
            // it encrypts referenced AND unreferenced strings, and its entry stub
            // decrypts them all before the entry point — so it cannot produce the
            // "encrypted string that is actually live" breakage this legacy mode
            // is known for. Combining is therefore reduced to --protect-strings.
            println!("  [~] --encrypt-strings skipped: --protect-strings supersedes it");
            println!("      (encrypts referenced + unreferenced strings with guaranteed");
            println!("       runtime decryption; the legacy unreferenced-only mode is redundant)");
        } else {
            println!("  [*] Starting intelligent string encryption...");
            println!("  [*] Using disassembler to identify safe strings...");

            // Use the smart encryption that only encrypts unreferenced strings
            let encrypted_count = encrypt_unreferenced_strings(&mut pe_file)?;

            if encrypted_count > 0 {
                println!("  [✓] Successfully encrypted {} strings", encrypted_count);
            } else {
                println!("  [~] No safe strings found to encrypt");
            }
        }
    }

    // API hashing (native only): strip every non-core DLL from the import
    // directory and re-resolve the functions at startup through a stub that
    // carries the names encrypted. Runs BEFORE every hand-written stub
    // (anti-debug, anti-dump, OEP steal, code/string decryptors): those bind
    // their kernel32 imports to the IAT by RVA, so the IAT must be in its
    // FINAL layout first - running this after the stubs left them calling
    // scrubbed slots (silent exit, e.g. --anti-debug + --encrypt-functions +
    // --obfuscate-imports). Still before anti-tamper so the self-hash covers
    // the final image (incl. the .aphx stub section).
    // (Managed assemblies are skipped: scrambling the mscoree import would
    // stop the CLR from starting the assembly.)
    let mut aphx_scrub: Vec<(u32, u32)> = Vec::new();
    if args.lazy_imports && !is_dotnet {
        api_hash::apply_lazy(&mut pe_file)?;
        aphx_scrub = api_hash::take_scrub_ranges();
        if std::env::var_os("APHX_DEBUG").is_some() {
            eprintln!("[main] post-lazy: pe_file {} sections, len={:#x}", pe_file.sections.len(), pe_file.data.len());
        }
    } else if args.obfuscate_imports && !is_dotnet {
        api_hash::apply(&mut pe_file)?;
        aphx_scrub = api_hash::take_scrub_ranges();
    }

    // ADVANCED PROTECTION: Apply anti-debugging, code encryption, and control flow obfuscation
    // These protections significantly increase reverse engineering difficulty
    if args.advanced_protection && !is_dotnet && !native_is_64bit(&pe_file) {
        println!("  [i] --advanced-protection on a 32-bit image: applying the x86 anti-debug guard; the x64-only control-flow layer is skipped");
        native_locks_x86::NativeLocksX86::apply_antidebug(&mut pe_file)?;
    } else if args.advanced_protection && !is_dotnet {
        use advanced_protection::AdvancedProtection;
        AdvancedProtection::apply_all(&mut pe_file)?;
    } else if !is_dotnet {
        // Individual advanced protection options
        if args.anti_debug {
            if native_is_64bit(&pe_file) {
                use advanced_protection::AntiDebugProtection;
                AntiDebugProtection::apply(&mut pe_file)?;
                native_locks::NativeLocks::apply_adbg_premium(&mut pe_file)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antidebug(&mut pe_file)?;
            }
        }

        if args.anti_vm {
            if native_is_64bit(&pe_file) {
                native_locks::NativeLocks::apply_antivm(&mut pe_file)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antivm(&mut pe_file)?;
            }
        }
        if args.anti_dump {
            if native_is_64bit(&pe_file) {
                anti_dump::AntiDumpProtection::apply(&mut pe_file)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_antidump(&mut pe_file)?;
            }
        }

        // --expire-date (native): the same distribution lock the .NET path
        // implements via LockSpec, here as a pre-entry stub reading the
        // kernel SystemTime out of KUSER_SHARED_DATA (no imports; EXE and
        // DLL alike; UTC day boundary).
        {
            let exp_ft = match &args.expire_date {
                Some(ds) => expiry_lock::expiry_filetime(ds)?,
                None => u64::MAX, // no expiry: the expire compare never fires
            };
            let nb_ft = match &args.not_before {
                Some(ds) => expiry_lock::expiry_filetime(ds)?,
                None => 0,
            };
            if args.expire_date.is_some() || args.not_before.is_some() {
                let exp_ft = if exp_ft == u64::MAX { u64::MAX - 1 } else { exp_ft };
                if native_is_64bit(&pe_file) {
                    expiry_lock::ExpiryLock::apply(&mut pe_file, exp_ft, nb_ft)?;
                } else {
                    native_locks_x86::NativeLocksX86::apply_expire(&mut pe_file, exp_ft, nb_ft)?;
                }
            }
        }

        // --hwid-lock / --license-key (native): the same distribution locks
        // the .NET path injects as IL, here as pre-entry stubs (asm SHA-1 for
        // the machine hash, CryptoAPI RSA-SHA1 for the license signature).
        if args.hwid_lock.is_some() || args.license_key.is_some() || args.serial_secret.is_some() || args.password.is_some() {
            // --license-key now has a native x86 stub (lic32) as well
            if let Some(hs) = &args.hwid_lock {
                let t = hs.trim().trim_start_matches("0x").trim_start_matches("0X");
                let h = u64::from_str_radix(t, 16)
                    .with_context(|| format!("bad --hwid-lock hex '{hs}' (want the 16-hex value from --print-hwid)"))?;
                if native_is_64bit(&pe_file) {
                    native_locks::NativeLocks::apply_hwid(&mut pe_file, h)?;
                } else {
                    native_locks_x86::NativeLocksX86::apply_hwid(&mut pe_file, h)?;
                }
            }
            if args.serial_secret.is_some() || args.password.is_some() {
                let coff = pe_file.pe_header_offset + 4;
                let ch = u16::from_le_bytes([pe_file.data[coff + 18], pe_file.data[coff + 19]]);
                let opt = pe_file.pe_header_offset + 24;
                let subsystem = u16::from_le_bytes([pe_file.data[opt + 92], pe_file.data[opt + 93]]);
                if ch & 0x2000 != 0 {
                    println!("  [i] --serial-secret/--password skipped for DLL input (console prompts belong to the process entry)");
                } else if subsystem == 2 {
                    println!("  [i] --serial-secret/--password skipped: GUI-subsystem executable has no console to prompt on (managed parity)");
                } else if native_is_64bit(&pe_file) {
                    if let Some(sec) = &args.serial_secret {
                        native_locks::NativeLocks::apply_serial(&mut pe_file, serial_rolling_seed(sec))?;
                    }
                    if let Some(pw) = &args.password {
                        let d = sn_sign::sha1(pw.as_bytes());
                        let mut digest = [0u8; 20];
                        digest.copy_from_slice(&d);
                        native_locks::NativeLocks::apply_password(&mut pe_file, &digest)?;
                    }
                } else {
                    if let Some(sec) = &args.serial_secret {
                        native_locks_x86::NativeLocksX86::apply_serial(&mut pe_file, serial_rolling_seed(sec))?;
                    }
                    if let Some(pw) = &args.password {
                        let d = sn_sign::sha1(pw.as_bytes());
                        let mut digest = [0u8; 20];
                        digest.copy_from_slice(&d);
                        native_locks_x86::NativeLocksX86::apply_password(&mut pe_file, &digest)?;
                    }
                }
            }
            if let Some(kp) = &args.license_key {
                let is_dll = {
                    let coff = pe_file.pe_header_offset + 4;
                    let ch = u16::from_le_bytes([pe_file.data[coff + 18], pe_file.data[coff + 19]]);
                    ch & 0x2000 != 0
                };
                if is_dll {
                    println!("  [i] --license-key skipped for DLL input (licenses bind to the process entry, matching the managed behavior)");
                } else {
                    let bytes = fs::read(kp)
                        .with_context(|| format!("read license key {}", kp.display()))?;
                    let k = sn_sign::parse_snk(&bytes)
                        .map_err(|e| anyhow::anyhow!("--license-key {}: {e}", kp.display()))?;
                    anyhow::ensure!(k.blob.len() > 12, "license key blob too short");
                    if native_is_64bit(&pe_file) {
                        native_locks::NativeLocks::apply_license(&mut pe_file, &k.blob[12..], k.bits / 8)?;
                    } else {
                        native_locks_x86::NativeLocksX86::apply_license(&mut pe_file, &k.blob[12..], k.bits / 8)?;
                    }
                }
            }
        }

        // --trial-runs / --trial-days (native): HKCU-registered usage
        // counter + first-run stamp, x64 and x86 stubs (managed parity).
        if args.trial_runs.unwrap_or(0) > 0 || args.trial_days.unwrap_or(0) > 0 {
            let is_dll = {
                let coff = pe_file.pe_header_offset + 4;
                let ch = u16::from_le_bytes([pe_file.data[coff + 18], pe_file.data[coff + 19]]);
                ch & 0x2000 != 0
            };
            if is_dll {
                println!("  [i] trial skipped for DLL input (trials bind to the process entry, matching the managed behavior)");
            } else {
                let (subkey, vr, vd) = {
                    let mut g = crate::obf_rng::rng();
                    use rand::Rng;
                    let hx = |g: &mut crate::obf_rng::ObfRng| -> String {
                        format!("{:08x}{:04x}", g.gen::<u32>(), g.gen::<u16>())
                    };
                    (format!("SOFTWARE\\{}", hx(&mut g)), hx(&mut g), hx(&mut g))
                };
                let mr = args.trial_runs.unwrap_or(0);
                let md = args.trial_days.unwrap_or(0);
                if native_is_64bit(&pe_file) {
                    native_locks::NativeLocks::apply_trial(&mut pe_file, mr, md, &subkey, &vr, &vd)?;
                } else {
                    native_locks_x86::NativeLocksX86::apply_trial(&mut pe_file, mr, md, &subkey, &vr, &vd)?;
                }
            }
        }

        if args.steal_oep {
            // overlap check against the whole-function encryption plan: when
            // both layers are on, the entry bytes are already ciphertext
            let covered = plan_oep_cover(&pe_file, args.encrypt_functions || args.encrypt_code || args.advanced_protection);
            oep_steal::OepSteal::apply(&mut pe_file, &covered)?;
        }

        // --encrypt-code is served by the native_shield whole-function
        // encryptor below (the old padding-region layer wrote encrypted
        // regions inconsistently and broke Go/DLL binaries).

    }

    // Code obfuscation: rewrite executable-section padding (INT3/NOP runs) with
    // fake instructions, opaque predicates, and NOP variety. Padding is never
    // executed (function alignment only), so any bytes are safe — the result is
    // dead code that defeats linear disassembly and signature scans.
    // Enabled by default; --safe-code-threshold sets the minimum INT3 run (4
    // default, 16 recommended for maximum safety).
    if args.obfuscate_code && !args.no_obfuscate_code && !is_dotnet {
        println!("  [*] Applying padding logic obfuscation ({}+ byte runs)...", args.safe_code_threshold);
        let total = native_shield::obfuscate_padding(&mut pe_file, args.safe_code_threshold);
        if total > 0 {
            println!("  [✓] Rewrote {} padding bytes with fake code / opaque predicates", total);
        } else {
            println!("  [~] No safe padding regions found to obfuscate");
        }
        // Instruction mutation: exact-size, flag-preserving rewrites of real
        // instructions (xor/sub zeroing, add/sub +-0, shl-1/add-r, mov/lea
        // reg forms). Sizes never change, so branches/relocs stay valid.
        let mutated = if std::env::var_os("EXEOBF_NO_MUTATE").is_some() { 0 } else { native_shield::mutate_instructions(&mut pe_file) };
        if mutated > 0 {
            println!("  [✓] Mutated {} instructions (equivalent encodings)", mutated);
        }
    }

    // --decoy-checks (native): an unreferenced decoy section with plausible
    // validator code bytes and fake failure strings (ASCII + UTF-16) -
    // misdirection for crackers browsing strings/disassembly; the real
    // licensing stubs are unaffected.
    if !is_dotnet && args.decoy_checks {
        native_bitmono::inject_decoy_license_checks(&mut pe_file)?;
    }

    // VM entry runs AFTER the padding/mutation passes: those sweep every
    // executable section and would rewrite the .vmx scratch NOPs and the
    // encrypted table's padding bytes (observed: 0x90 runs in the slots
    // rewritten as 'fake code', garbage scratch dispatch, crash).
    if args.vm_entry && !is_dotnet {
        let is_dll_vm = {
            let coff = pe_file.pe_header_offset + 4;
            let ch = u16::from_le_bytes([pe_file.data[coff + 18], pe_file.data[coff + 19]]);
            ch & 0x2000 != 0
        };
        if is_dll_vm {
            println!("  [i] VM entry skipped: DLL entry is DllMain (argument contract); vm-entry virtualizes EXE process entry");
        } else if args.steal_oep
            || args.protect_strings || args.encrypt_functions || args.encrypt_resources
            || args.encrypt_code || args.advanced_protection || args.stealth {
            println!("  [i] VM entry skipped: the entry bytes are moved/encrypted by steal-oep / string /");
            println!("      function-encryption layers, so there is nothing stable to virtualize");
        } else {
            // chaining guard layers (anti-debug/anti-vm/anti-dump/expire/hwid/
            // license/serial/password/trial) are fine: vm-entry runs after
            // them and virtualizes the head of the entry-stub chain, then the
            // chain continues into the program entry as usual
            vm_entry::virtualize_entry(&mut pe_file, 16)?;
        }
    }

    // Function/resource encryption (opt-in): whole-function (.pdata) and/or
    // RT_RCDATA encryption with a pre-entry TLS/entry decryptor.
    let mut fcrypt: Option<native_shield::FcryptResult> = None;
    if (args.encrypt_functions || args.encrypt_resources || args.encrypt_code || args.advanced_protection) && !is_dotnet {
        println!("  [*] Code/resource encryption (whole functions via .pdata)...");
        fcrypt = Some(native_shield::encrypt_code_and_resources(
            &mut pe_file,
            args.encrypt_functions || args.encrypt_code || args.advanced_protection,
            args.encrypt_resources)?);
    }

    // Runtime string encryption (opt-in): encrypt referenced strings, decrypt
    // at the (re-chained) entry before any code runs.
    let mut ps_ranges: Vec<(u32, u32)> = Vec::new();
    if args.protect_strings && !is_dotnet {
        println!("  [*] Runtime string encryption (referenced strings, entry-stub decryption)...");
        {
            let stem = args.input[0].file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
            let r = crate::rules::load_rules(args.rules.as_deref(), args.input[0].parent())?;
            let m = crate::rules::rules_for_lib(&r, "native", &stem);
            let feats = crate::rules::feature_overrides(&m);
            if feats.get("strings").map(|v| v == "off").unwrap_or(false) {
                println!("  [i] strategy rules: string encryption disabled for image '{}'", stem);
            } else {
                let keep: std::collections::HashSet<String> = crate::rules::keep_strings(&m).into_iter().collect();
                let ps_res = native_shield::protect_strings(&mut pe_file, args.stealth, &keep)?;
                ps_ranges = ps_res.ranges;
            }
        }
    }

    // Call hiding: route direct calls through a thunk table (native only).
    // Runs late so every code transform is done; only .text call sites are
    // touched and the thunk section is static, so hashing below covers it.
    if (args.hide_calls || args.max_protection) && !is_dotnet {
        match call_hide::apply(&mut pe_file) {
            Ok(n) if n > 0 => println!("  [✓] Call hiding: {n} call site(s) routed via thunks"),
            Ok(_) => println!("  [~] Call hiding: no eligible call sites"),
            Err(e) => println!("  [!] Call hiding skipped: {e}"),
        }
    }

    // Export obfuscation (native only): rename this file's own exports.
    // No batch here, so name-based consumers outside this run break - the
    // warning says so.
    if args.obfuscate_exports && !is_dotnet {
        if let Ok(plan) = export_obf::plan_for(&pe_file) {
            if !plan.is_empty() {
                match export_obf::apply_dll(&mut pe_file, &plan) {
                    Ok(n) => println!("  [✓] Export obfuscation: {n} export name(s) renamed (external GetProcAddress-by-name will break; use folder/multi-file mode to patch consumers)"),
                    Err(e) => println!("  [!] export obfuscation failed: {e}"),
                }
            }
        }
    }

    // Anti-tamper LAST: every feature above changes image bytes, so the
    // expected self-hash must be computed over the FINAL on-disk image.
    // Installed last, the anti-tamper stub is FIRST in the runtime entry
    // chain and hashes the freshly loaded image before any runtime decryptor
    // (string stub, function decryptor) modifies a single byte — memory and
    // constants match exactly. (Caveat: when --encrypt-functions uses a TLS-
    // callback decryptor on an image with TLS callbacks, that decryption runs
    // before the entry point and cannot be covered; such images get a warning.)
    // Native DLL + anti-tamper + code/function encryption: the self-hash stub
    // and the runtime decrypt-stub both hook the module entry, which is fine for
    // an EXE (process start) but faults when a DLL is unloaded (observed: a
    // version.dll built with anti-tamper + encrypt-functions/encrypt-code loads
    // cleanly then exits the host with code 3 on FreeLibrary). Anti-tamper alone
    // and encryption alone are both fine on DLLs; only the pair conflicts.
    let at_dll_skip = {
        let o = pe_file.pe_header_offset + 22;
        args.anti_tamper && !is_dotnet && o + 2 <= pe_file.data.len()
            && (u16::from_le_bytes([pe_file.data[o], pe_file.data[o + 1]]) & 0x2000) != 0
            && fcrypt.is_some()
    };
    if at_dll_skip {
        println!("  [i] anti-tamper skipped: native DLL with code/function encryption (the self-hash + runtime-decryptor stub pair faults on DLL unload; encryption stays active)");
    }
    // run list shared between the anti-tamper skip registration and the
    // native-junk fill below (native_junk_padding consumes it verbatim so
    // hash exclusions and fills agree byte for byte)
    let mut njunk_runs: Vec<(u32, u32)> = Vec::new();
    if args.anti_tamper && !is_dotnet && !at_dll_skip {
        // When the function/resource decryptor is a TLS callback it runs
        // BEFORE the entry chain, so those ranges are already decrypted
        // (plaintext) by the time the anti-tamper stub hashes the image.
        // Hash the preimage (ranges decrypted) so the constants match what
        // the runtime actually sees, then restore the ciphertext.
        let preimage = matches!(&fcrypt, Some(fc) if fc.tls_decryptor);
        // ranges other transforms mutate at runtime: protect-strings
        // decrypts in place, the api-hash stub zeroes kept-DLL name/ILT
        // bytes at TLS time - both must be excluded from the self-hash.
        let mut at_skips = ps_ranges.clone();
        at_skips.extend(aphx_scrub.iter().copied());
        if preimage {
            println!("  [*] Anti-tamper self-integrity check (TLS decryptor: hashing pre-entry preimage)...");
            if let Some(fc) = &fcrypt {
                native_shield::fcrypt_apply(&mut pe_file, fc);
            }
            anyhow::ensure!(native_is_64bit(&pe_file),
                "anti-tamper requires an x86-64 image (PE32+ with Machine=AMD64; its stub is x64 assembly)");
            // --native-junk mutates padding runs AFTER the self-hash is baked:
            // exclude exactly those (rva, len) ranges or every legitimate
            // launch fails the integrity check (verified on strongdb). The
            // SAME list must drive the fill later: scanning again at fill
            // time runs over the re-encrypted ciphertext, where CC runs
            // inside encrypted bodies no longer look like padding - the two
            // scans diverge on big binaries and runs not in the skip list
            // get junked (verified: sqlstudio self-crashed at TLS time).
            if args.native_junk {
                njunk_runs = native_bitmono::junk_padding_runs(&pe_file);
                at_skips.extend(njunk_runs.iter().copied());
            }
            native_shield::add_anti_tamper_skips(&mut pe_file, &at_skips)?;
            if let Some(fc) = &fcrypt {
                native_shield::fcrypt_apply(&mut pe_file, fc);
            }
        } else {
            println!("  [*] Anti-tamper self-integrity check...");
            if args.native_junk {
                njunk_runs = native_bitmono::junk_padding_runs(&pe_file);
                at_skips.extend(njunk_runs.iter().copied());
            }
            if native_is_64bit(&pe_file) {
                native_shield::add_anti_tamper_skips(&mut pe_file, &at_skips)?;
            } else {
                native_locks_x86::NativeLocksX86::apply_anti_tamper(&mut pe_file, &at_skips)?;
            }
        }
    }

    // .NET metadata-level obfuscation: rename identifiers in place. Runs after
    // the (skipped) native transforms and before the generic PE write-out below.
    if is_dotnet && !args.no_dotnet_rename && dotnet::is_already_obfuscated(&pe_file) {
        println!("  [!] already obfuscated by exe_obfuscator - re-obfuscation corrupts encrypted ranges; the original has been copied through unchanged");
        std::fs::copy(&args.input[0], &args.output)?;
        return Ok(());
    }
    if is_dotnet && !args.no_dotnet_rename {
        dotnet::set_unicode_names(args.dotnet_unicode_names);
        dotnet::set_flatten_namespaces(args.dotnet_flatten_namespaces);
        dotnet::set_reuse_names(args.dotnet_reuse_names);
        dotnet::set_rename_prefix(args.dotnet_rename_prefix.as_deref().unwrap_or(""));
        match dotnet::obfuscate_with_map(&mut pe_file) {
            Ok(dotnet::DotnetObfuscationWithMap { stats, map }) => {
                // single-file parity with folder mode: persist the old -> new
                // identifier map next to the output for stack-trace decoding
                if !map.is_empty() {
                    let stem = args.output.file_stem().map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "app".into());
                    let mut body = format!("rename map ({} identifiers)\n", map.len());
                    for (a, b) in &map {
                        body.push_str(&dotnet::escape_ident(a));
                        body.push_str(" -> ");
                        body.push_str(&dotnet::escape_ident(b));
                        body.push('\n');
                    }
                    let map_path = args.output.with_file_name(format!("{stem}.rename-map.txt"));
                    if std::fs::write(&map_path, &body).is_ok() {
                        println!("      Rename map:             {}", map_path.display());
                    }
                }
                println!();
                println!("  [✓] .NET metadata obfuscation:");
                println!("      Types renamed:          {}", stats.renamed_types);
                println!("      Methods renamed:        {}", stats.renamed_methods);
                println!("      Fields renamed:         {}", stats.renamed_fields);
                println!("      Parameters renamed:     {}", stats.renamed_params);
                println!("      Properties renamed:     {}", stats.renamed_properties);
                println!("      Events renamed:         {}", stats.renamed_events);
                println!("      Generic params renamed: {}", stats.renamed_generic_params);
                if stats.renamed_resources > 0 {
                    println!("      Manifest resources renamed: {}", stats.renamed_resources);
                }
                println!();
                println!("  [i] Note: reflection-by-name (InvokeMember, some serializers/IoC)");
                println!("      and cross-assembly name lookups can observe renamed identifiers.");
            }
            Err(e) => {
                println!("  [!] .NET metadata obfuscation failed: {e}");
                println!("  [!] Continuing with PE-level hardening only");
            }
        }
    }

    if is_dotnet && !args.no_dotnet_rename {
        match dotnet::inject_suppress_ildasm(&mut pe_file) {
            Ok(true) => println!("  [✓] .NET: SuppressIldasmAttribute injected (ildasm will refuse to decompile)"),
            Ok(false) => {}
            Err(e) => println!("  [!] SuppressIldasm injection failed: {e}"),
        }
    }

    if is_dotnet && args.dotnet_decoy {
        match dotnet::inject_decoy_markers(&mut pe_file) {
            Ok(n) if n > 0 => println!("  [✓] .NET: {n} decoy obfuscator marker(s) injected (AntiDe4dot)"),
            Ok(_) => {}
            Err(e) => println!("  [!] decoy-marker injection failed: {e}"),
        }
    }
    if is_dotnet && args.dotnet_decoy_code {
        match dotnet::inject_decoy_code(&mut pe_file, 8, 4) {
            Ok(n) if n > 0 => println!("  [✓] .NET: injected {n} decoy types ({} fake methods)", n * 4),
            Ok(_) => {}
            Err(e) => println!("  [!] decoy-code injection failed: {e}"),
        }
    }
    if is_dotnet && args.decoy_checks {
        match dotnet::inject_decoy_checks(&mut pe_file, 4) {
            Ok(n) if n > 0 => println!("  [✓] .NET: injected decoy license validator ({} fake check methods, fake failure strings)", n * 4),
            Ok(_) => {}
            Err(e) => println!("  [!] decoy-check injection failed: {e}"),
        }
    }
    if is_dotnet && args.dotnet_rename_resources {
        match dotnet::rename_resources(&mut pe_file) {
            Ok(n) if n > 0 => println!("  [✓] .NET: renamed {n} embedded resource name(s)"),
            Ok(_) => {}
            Err(e) => println!("  [!] resource-rename failed: {e}"),
        }
    }

    // Native execution weaving (x64 + x86): applied by default under the
    // same --weave flag as the .NET engine (the arch is auto-detected from

    // the Machine type). Opt out with EXEOBF_NWEAVE=0. Runs last - it
    // relocates+encrypts chosen linear regions into the carrier and patches
    // .text in place. Not compatible with the anti-tamper self-hash (the
    // runtime re-encrypts image bytes at run time, so a baked build-time hash
    // would mismatch); refuse the combination.
    // Native engine status: EXPERIMENTAL. The analysis report above runs for
    // every --weave native input; the actual stitch application stays opt-in
    // (EXEOBF_NWEAVE=1) until the remaining runtime interactions (multi-plan
    // carrier layouts) are root-caused - verified-correct buffers and patches
    // still crash at higher woven-region counts on some images.
    if !is_dotnet && args.weave && nweave_default_on(&pe_file) {
        if args.anti_tamper {
            println!("  [!] native execution weaving: skipped - incompatible with --anti-tamper self-hash (runtime re-encryption changes image bytes)");
        } else {
            let secret: u64 = match &args.seed {
                Some(sv) => weave::schedule::mix64(obf_rng::parse_seed(sv) ^ 0x0EB1_0000_0000_0003),
                None => rand::Rng::gen(&mut rand::thread_rng()),
            };
            let fc_ranges = fcrypt.as_ref().map(|f| f.ranges.as_slice()).unwrap_or(&[]);
            match weave::nstitch::apply(&mut pe_file, secret, fc_ranges) {
                Ok(s) if s.regions > 0 => println!(
                    "  [\u{2713}] native execution weaving - {} function(s), {} region(s), {} bytes in the keyed channel (vm {})",
                    s.functions, s.regions, s.bytes, s.vm_regions),
                Ok(_) => println!("  [i] native execution weaving - no regions applied"),
                Err(e) => println!("  [!] native execution weaving failed: {e:#}"),
            }
        }
    }

    // Native-PE BitMono counterparts (opt-in). Run last among the native
    // stages: they append an executable carrier section and patch call sites
    // in place, so nothing after them may move code.
    // The native code-encryption layers rewrite/decrypt code regions at
    // runtime; trampoline patches inside those regions would be invalidated.
    // The native anti-debug/string layers compose fine.
    let native_code_layers = args.encrypt_code || args.advanced_protection;
    let native_at = args.anti_tamper && !is_dotnet;
    if !is_dotnet && args.native_calli && native_code_layers {
        println!("  [i] --native-calli skipped (code-encryption layers active: --encrypt-code/--advanced-protection)");
    }
    if !is_dotnet && args.native_calli && native_at && !native_code_layers {
        println!("  [i] --native-calli skipped (--anti-tamper self-hash is already baked; the trampolines' new section cannot be excluded)");
    }
    if !is_dotnet && (args.native_calli || args.native_junk) {
        if args.native_junk {
            let fc_ranges: &[(u32, u32)] = fcrypt.as_ref().map(|f| f.ranges.as_slice()).unwrap_or(&[]);
            // anti-tamper registered a run list: fill exactly it (filtered by
            // the fcrypt decrypt window). Without anti-tamper there is no
            // skip list to stay consistent with - scan at fill time.
            let runs: Option<&[(u32, u32)]> =
                if (args.anti_tamper || args.max_protection) && !njunk_runs.is_empty() {
                    Some(&njunk_runs)
                } else { None };
            if let Err(e) = native_bitmono::native_junk_padding(&mut pe_file, fc_ranges, runs) {
                println!("  [!] native junk padding failed: {e}");
            }
        }
        if args.native_calli && !native_code_layers && !native_at {
            if let Err(e) = native_bitmono::native_call_indirect(&mut pe_file, 4096) {
                println!("  [!] native calli failed: {e}");
            }
        }
    }

    let pe_pin_md_root = pe_file.pin_md_root;
    let pe_imp_pkg = pe_file.imp_pkg; // survives the mid-pipeline re-parses
    // Get raw data for basic modifications
    let mut exe_data = pe_file.write();
    let pe_offset = pe_file.pe_header_offset;

    // Apply safe obfuscation techniques
    let mut safe_obf = SafeObfuscator::new(exe_data);

    // DOS stub randomization (opt-in: a non-standard DOS stub is a known malware marker)
    if args.randomize_dos_stub {
        safe_obf.randomize_dos_stub()?;
    }

    // Rich header scrambling (opt-in: Rich-header tampering is itself flagged by some engines)
    if args.scramble_rich_header {
        safe_obf.scramble_rich_header()?;
    }

    let mut exe_data = safe_obf.write();

    // Modify timestamps
    if args.modify_timestamps {
        modify_timestamp(&mut exe_data, pe_offset)?;
    }

    // Randomize section names (plausible toolchain names by default; garbage only on request)
    if args.randomize_sections && !args.no_section_randomization {
        randomize_section_names(&mut exe_data, pe_offset, args.garbage_section_names)?;
    }

    // Add overlay data (low-entropy padding by default; high-entropy only on request).
    // Skipped when the input already has trailing appended data (PyInstaller
    // archives, self-extracting stubs): more bytes on top would shift the
    // EOF-relative structures the program reads at runtime.
    // .NET anti-tamper hashes the WHOLE file at runtime (64 evenly spaced
    // dwords, step derived from the file size); the expected hashes live in
    // the 8-byte tail appended by the module initializer, so nothing may be
    // appended after it - skip the cosmetic overlay in that combination.
    let at_tail_active = is_dotnet && args.anti_tamper;
    if args.add_overlay && !at_tail_active {
        if is_dart_aot {
            println!("  [i] Dart AOT executable - skipping overlay addition (EOF-offset snapshot)");
        } else if has_trailing_overlay(&exe_data, pe_offset) || crate::pe_injector::has_pyinstaller_archive(&exe_data) {
            println!("  [i] existing trailing data detected (appended archive/overlay) - skipping overlay addition");
        } else {
            add_overlay_data(&mut exe_data, args.overlay_size_kb, args.high_entropy_overlay)?;
        }
    }

    // AV-heuristic hardening: a modified-but-still-"signed" binary is reported as corrupted and
    // weighted heavily by engines; a stale non-zero checksum is a cheap "tampered" flag.
    let mut exe_data = exe_data;
    if let Ok(true) = av_hardening::strip_certificate(&mut exe_data) {
        // certificate stripped; re-signing guidance already printed
    }
    // NOTE: single-file MANAGED images must keep their .reloc: stripping it
    // hangs the CLR bootstrap (verified: t.exe + --strip-relocs never reaches
    // Main). Folder-mode managed images go through finalize_dotnet_image's
    // own strip path.
    if args.strip_relocs && !is_dotnet {
        strip_relocations(&mut exe_data);
    }
    let _ = av_hardening::recompute_checksum(&mut exe_data);

    // .NET managed anti-debug / anti-tamper: a module initializer is injected
    // LAST, after every other byte-modifying transform, so the anti-tamper
    // self-hash covers the final file content. Re-parse the hardened image,
    // inject, and write the result directly (the PE checksum is left zero in
    // anti-tamper outputs: a checksum over a file that embeds its own hash is
    // self-referential).
    // Mark output as processed (only when protection stubs were installed;
    // metadata-only passes stay unmarked and remain re-processable). This MUST
    // precede the module-initializer injection below: the anti-tamper hash
    // covers the exact bytes written to disk, and a footer appended after
    // injection would make every runtime self-check fail.
    if (args.protect_strings || args.encrypt_strings || args.encrypt_functions
        || args.encrypt_resources || args.encrypt_code || args.anti_debug
        || args.anti_tamper || args.advanced_protection || args.stealth
        || args.dotnet_lazy_decrypt)
        && !crate::pe_injector::has_pyinstaller_archive(&exe_data)
    {
        append_obf_footer(&mut exe_data);
    }

    if is_dotnet && !args.strip_attributes.is_empty() {
        match PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe2) => {
                match dotnet::strip_custom_attributes(&mut pe2, &args.strip_attributes) {
                    Ok(n) if n > 0 => println!("  [✓] Stripped {n} custom attribute instance(s)"),
                    Ok(_) => {}
                    Err(e) => println!("  [!] attribute stripping failed: {e}"),
                }
                exe_data = std::mem::take(&mut pe2.data);
            }
            Err(e) => println!("  [!] attribute stripping skipped (re-parse failed): {e}"),
        }
    }
    // member-order shuffle on the final plaintext image (bodies must not be
    // ciphertext yet): every rid reference is remapped in place before any
    // module-initializer rows exist.
    if is_dotnet && args.member_order {
        match PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe2) => {
                match dotnet::obfuscate_member_order(&mut pe2) {
                    Ok(n) if n > 0 => println!("  [✓] Member order obfuscated ({} members shuffled)", n),
                    Ok(_) => {}
                    Err(e) => println!("  [!] member-order skipped: {e}"),
                }
                exe_data = std::mem::take(&mut pe2.data);
            }
            Err(e) => println!("  [!] member-order skipped (re-parse failed): {e}"),
        }
    }

    let mut at_tail_done = false;
    let mut hash_tail_pending = false;
    let mut dn_encrypted: Vec<(u32, u32)> = Vec::new();
    let at_salt: u32 = crate::obf_rng::rng().gen();
    if is_dotnet && (args.anti_debug || args.anti_dump || args.anti_tamper || args.encrypt_resources || args.encrypt_functions || args.anti_decompile || args.dotnet_lazy_decrypt || args.serial_secret.is_some() || build_lock_spec(&args)?.is_some()) {
        // NOTE: the combined module initializer (method-body decryption PLUS
        // anti-debug / anti-tamper / resource decryption) is fully supported:
        // the helpers live on a dedicated NativeMethods typedef with no .cctor,
        // so calling them cannot trigger an app type initializer before the
        // ciphertext is decrypted (the old "Bad IL on ciphertext" failure).
        let ad = args.anti_debug;
        let at = args.anti_tamper;
        let dn_ff = args.encrypt_functions;
        let dn_res = args.encrypt_resources;
        println!("  [*] .NET: injecting module initializer ({} {}{}{})...",
            if ad { "anti-debug" } else { "" }, if at { "anti-tamper" } else { "" },
            if dn_res { "resource-decrypt" } else { "" }, if dn_ff { "method-decrypt" } else { "" });
        let stem = args.input[0]
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string();
        match PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe2) => {
                // CoreCLR maps assemblies so that runtime image patching is
                // impossible (only the first page of each section is readable
                // and WriteProcessMemory on the image fails), so image-level
                // method-body/resource encryption could never be decrypted at
                // runtime there. Skip it with a note instead of shipping a
                // binary that dies at startup; .NET Framework targets keep
                // the full feature.
                let dn_coreclr = dotnet::is_coreclr_image(&pe2);
                // bundle-encrypt: the payload is stream-loaded at runtime (no
                // file), so the managed self-hash could never succeed - skip
                // anti-tamper for images that will be bundle-wrapped
                let at = at && !(args.dotnet_bundle_encrypt && dn_coreclr);
                if args.anti_tamper && !at {
                    println!("  [i] managed anti-tamper skipped (bundle-encrypted payload is memory-loaded; no file to self-hash)");
                }
                if dn_coreclr && (dn_ff || dn_res || args.dotnet_lazy_decrypt) {
                    println!("  [i] .NET 5+/CoreCLR target: per-method body encryption (--encrypt-functions) is not applicable");
                    println!("      (the CoreCLR loader maps assemblies read-only, so in-place decryption cannot patch them).");
                    println!("      To hide method bodies on .NET 5+/CoreCLR use --dotnet-bundle-encrypt (whole-assembly");
                    println!("      encryption with a decrypt-and-load stub) - it is included in --max-protection.");
                    println!("      - keeping anti-debug/anti-tamper/string/metadata protection; skipping image encryption");
                }
                // Mixed-mode C++/CLI carries native code beside the IL; the
                // body walker mis-measures its EH layouts (observed: 17/113
                // DirectxDLL bodies truncated, ctor left half-ciphertext ->
                // BadImageFormat/InvalidProgram at first JIT), and runtime
                // in-place decryption cannot safely locate managed bodies in
                // a native-mapped image. Same treatment as CoreCLR: keep the
                // metadata layers, skip image encryption.
                let dn_mixed = dotnet::is_mixed_mode(&pe2);
                if dn_mixed && (dn_ff || dn_res || args.dotnet_lazy_decrypt) {
                    println!("  [i] mixed-mode C++/CLI target: method-body/resource image encryption is not applicable");
                    println!("      (native code beside IL - body encryption mis-measures mixed-mode EH layouts); skipping image encryption");
                }
                let dn_ff = dn_ff && !dn_coreclr && !dn_mixed;
                let dn_res = dn_res && !dn_coreclr && !dn_mixed;
                let dn_lazy_req = args.dotnet_lazy_decrypt && !dn_coreclr && !dn_mixed;
                if let Some(dp) = std::env::var_os("EXEOBF_DUMP_PRELAZY") {
                    let _ = std::fs::write(&dp, &pe2.data);
                }
                // One LCG key drives method-body and resource encryption; the
                // module initializer decrypts every task before any code runs.
                let dn_key: u32 = crate::obf_rng::rng().gen();
                let mut tasks: Vec<(u32, u32)> = Vec::new();
                // lazy per-function decryption: inject the gate helper and
                // patch call sites BEFORE encryption so the gates are
                // encrypted with their caller bodies (and the MethodDef
                // insert at module-init is compensated by the token bump).
                let mut lazy_skip: std::collections::HashSet<u32> = std::collections::HashSet::new();
                let mut lazy_rvas: std::collections::HashSet<u32> = std::collections::HashSet::new();
                let mut dn_lazy: Option<dotnet::LazyCrypt> = None;
                if dn_lazy_req {
                    let lz_is_exe = args.input[0].extension().and_then(|e| e.to_str())
                        .map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                    match dotnet::inject_lazy_decrypt(&mut pe2, dn_key, lz_is_exe) {
                        Ok(Some(lz)) => {
                            lazy_skip.insert(lz.helper_rva);
                            lazy_rvas = lz.lazy_rvas.clone();
                            dn_lazy = Some(lz);
                        }
                        Ok(None) => {}
                        Err(e) => println!("  [!] lazy decrypt failed: {e}"),
                    }
                }
                if let Some(lz) = &dn_lazy {
                    // remap gate rvas BEFORE bodies are encrypted: the gates'
                    // ldc.i4 operands hold PRE-relocation rvas and only decode
                    // while the bodies are still plaintext (after encryption
                    // remap finds nothing -> stale gate rva -> "Bad IL range"
                    // on the first call of every relocated method).
                    if let Ok(n) = dotnet::remap_baked_rvas(&mut pe2, &lz.rva_map, lz.dec_tok) {
                        if std::env::var_os("EXEOBF_DEBUG").is_some() {
                            eprintln!("[dbg] lazy: remapped {n} gate rva constants");
                        }
                    }
                }
                if dn_ff || dn_lazy_req {
                    println!("  [*] .NET: encrypting method bodies (IL ciphertext at rest)...");
                    let enc_extra: u32 = {
                        let lk_spec0 = build_lock_spec(&args).ok().flatten();
                        let ser0 = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
                        let exe0 = args.input[0].extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                        let mut e0 = if dotnet::pc_row_inserted(args.anti_debug, args.anti_dump) { 1u32 } else { 0 };
                        if dotnet::lock_row_inserted(&pe2, lk_spec0.as_ref(), ser0, exe0) { e0 += 1; }
                        e0
                    };
                    match dotnet::encrypt_method_bodies(&mut pe2, dn_key, &lazy_skip, enc_extra) {
                        Ok(t) if !t.is_empty() => {
                            let bytes: u64 = t.iter().map(|&(_, l)| l as u64).sum();
                            println!("  [✓] {} method-body ranges encrypted ({} bytes)", t.len(), bytes);
                            dn_encrypted = t.clone();
                            // lazy bodies stay ciphertext: the module init
                            // decrypts only the eager (bootstrap) set
                            let eager: Vec<(u32, u32)> = t.iter()
                                .filter(|(r, _)| !lazy_rvas.contains(r)).copied().collect();
                            if !lazy_rvas.is_empty() {
                                println!("  [i] lazy decrypt: {} ranges stay encrypted until first call",
                                    t.len() - eager.len());
                            }
                            tasks.extend(eager);
                        }
                        Ok(_) => println!("  [~] No method bodies eligible for encryption"),
                        Err(e) => println!("  [!] .NET method-body encryption failed: {e}"),
                    }
                }
                if dn_res {
                    match dotnet::encrypt_resources(&mut pe2, dn_key) {
                        Ok(Some((rva, len))) => {
                            println!("  [✓] .NET managed resources encrypted ({} bytes, runtime-decrypted at module init)", len);
                            tasks.push((rva, len));
                        }
                        Ok(None) => {}
                        Err(e) => println!("  [!] .NET resource encryption failed: {e}"),
                    }
                }
                let plan = if tasks.is_empty() { None } else { Some(dotnet::CryptPlan { tasks, key: dn_key }) };
                let in_is_exe = args.input[0].extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                // the anti-tamper wrapper locates itself as BaseDirectory +
                // <this name>: it MUST be the OUTPUT file name - with the
                // input name a renamed output either hashes the wrong file
                // (Exit 5 on every launch) or silently skips the self-check
                // when no file with the input name exists.
                let in_fname = args.output.file_name().and_then(|s| s.to_str())
                    .map(|s| s.to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| args.input[0].file_name().and_then(|s| s.to_str()).unwrap_or("app.exe").to_string());
                if let Err(e) = dotnet::inject_suppress_ildasm(&mut pe2) {
                    println!("  [!] SuppressIldasm injection failed for {in_fname}: {e}");
                }
                if args.dotnet_decoy {
                    if let Err(e) = dotnet::inject_decoy_markers(&mut pe2) {
                        println!("  [!] decoy-marker injection failed for {in_fname}: {e}");
                    }
                }
                if std::env::var_os("EXEOBF_SKIP_INIT").is_none() {
                let pwd_kdf: Option<(i32, i32)> = args.password.as_ref().map(|p| {
                    let salt: i32 = crate::obf_rng::rng().gen();
                    let mut acc: i32 = salt;
                    for u in p.encode_utf16() { acc = acc.wrapping_mul(31).wrapping_add(u as i32); }
                    (salt, acc)
                });
                let serial_seed: Option<i32> = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
                match dotnet::inject_module_init(&mut pe2, ad, at, &stem, &in_fname, plan.as_ref(), in_is_exe, at, at_salt, dn_lazy.as_ref().map(|l| l.img_field).unwrap_or(0), false, build_lock_spec(&args)?.as_ref(), pwd_kdf, serial_seed, args.anti_dump) {
                Ok(s) if s.injected > 0 => {
                    if args.anti_decompile {
                        if let Err(e) = dotnet::inject_anti_decompile(&mut pe2, args.anti_decompile_junk) {
                            println!("  [!] anti-decompile injection failed for {in_fname}: {e}");
                        }
                        if dotnet::shuffle_resource_rows(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: resource table row order shuffled (unpacker desync)");
                        }
                        if dotnet::inject_invalid_metadata_full(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: invalid-metadata hardening (ConfuserEx InvalidMD parity)");
                        }
                    }
                    // Gate on the REQUEST (not entry_wrapped): the self-hash
                    // tail must be appended for BOTH the entry-wrapper path
                    // and the module-initializer fallback path.
                    if args.anti_tamper {
                        if args.dotnet_ref_proxy {
                            // ref-proxy splices MORE bytes after this point;
                            // defer watermark/re-sign/self-hash tail until it
                            // has run (the tail samples the final file length)
                            hash_tail_pending = true;
                        } else {
                        // watermark and strong-name re-sign MUST precede the
                        // self-hash tail: the wrapper derives its sample
                        // window from the final file length, so anything
                        // appended after the tail invalidates the hash
                        // (observed: at+watermark Exit(5)'d every launch;
                        // folder mode silently dropped the watermark instead).
                        if let Some(wm) = &args.watermark {
                            watermark::embed_binary(&mut pe2.data, wm);
                        }
                        if sn_rekey {
                            let _ = dotnet::apply_strong_name_signature(&mut pe2.data)
                                .map_err(|e| println!("  [!] strong-name re-sign failed: {e}"));
                        }
                        at_tail_done = true;
                        if let Err(e) = dotnet::append_selfhash_tail(&mut pe2, at_salt) {
                            anyhow::bail!("anti-tamper self-hash tail failed: {e}");
                        }
                        }
                    }
                    exe_data = std::mem::take(&mut pe2.data);
                    println!("  [✓] .NET module initializer injected (runs before any app code){}", if s.entry_wrapped { " + anti-tamper entry wrapper" } else { "" });
                }
                Ok(_) => {
                    if plan.is_some() {
                        // bodies/resources are ciphertext and the decryptor was
                        // not injected - writing this file would produce an
                        // assembly that cannot run.
                        anyhow::bail!(".NET module-initializer injection skipped but method bodies are encrypted - refusing to write a broken executable");
                    }
                    if args.anti_decompile {
                        if let Err(e) = dotnet::inject_anti_decompile(&mut pe2, args.anti_decompile_junk) {
                            println!("  [!] anti-decompile injection failed for {in_fname}: {e}");
                        }
                        if dotnet::shuffle_resource_rows(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: resource table row order shuffled (unpacker desync)");
                        }
                        if dotnet::inject_invalid_metadata_full(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: invalid-metadata hardening (ConfuserEx InvalidMD parity)");
                        }
                    }
                    exe_data = pe2.write(); // restore (input was taken for re-parse)
                    println!("  [~] .NET module initializer skipped for this assembly");
                }
                Err(e) => {
                    exe_data = pe2.write();
                    println!("  [!] .NET module-initializer injection failed: {e}");
                }
                }
                }
            },
            Err(e) => println!("  [!] .NET re-parse for module initializer failed: {e}"),
        }
        println!();
    }

    if is_dotnet && args.dotnet_ref_proxy {
        // Reference proxy runs after every mid-table insertion (module init)
        // so the append-only metadata surgery never shifts under it. Bodies
        // encrypted by --encrypt-functions are ciphertext at this point: their
        // RVAs are handed over so phantom decode hits are not patched.
        let enc_rvas: Vec<(u32, u32)> = dn_encrypted.clone();
        match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe3) => {
                if let Err(e) = dotnet::inject_ref_proxies(&mut pe3, 128, &enc_rvas) {
                    println!("  [!] ref-proxy failed: {e}");
                }
                // a bail ("no call sites qualify") reserves the .obf carrier then
                // returns without using it, leaving a ZERO-SIZE trailing section
                // that Windows refuses to load ("Exec format error"). Drop it.
                let _ = dotnet::remove_empty_tail_carrier(&mut pe3);
                exe_data = std::mem::take(&mut pe3.data);
            }
            Err(e) => println!("  [!] ref-proxy re-parse failed: {e}"),
        }
        if hash_tail_pending {
            if let Some(wm) = &args.watermark {
                watermark::embed_binary(&mut exe_data, wm);
            }
            if sn_rekey {
                match dotnet::apply_strong_name_signature(&mut exe_data) {
                    Ok(()) => println!("  [✓] strong-name re-signed (assembly stays validly signed)"),
                    Err(e) => println!("  [!] strong-name re-sign failed: {e}"),
                }
            }
            match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
                Ok(mut pe4) => {
                    if let Err(e) = dotnet::append_selfhash_tail(&mut pe4, at_salt) {
                        anyhow::bail!("anti-tamper self-hash tail failed: {e}");
                    }
                    exe_data = std::mem::take(&mut pe4.data);
                }
                Err(e) => anyhow::bail!("anti-tamper self-hash tail re-parse failed: {e}"),
            }
            at_tail_done = true;
        }
    }

    // BitMono-parity IL/metadata protections. Re-parses exe_data, applies
    // append-only surgery, hands the bytes back. Runs after the module
    // initializer and ref-proxy so no mid-table insertion can shift under
    // them. Each is OFF unless requested.
    // Assembly-merged images pin the metadata root (it must stay at its
    // original RVA for the loader); the BitMono splices relocate it and the
    // re-parse below would lose the pin flag anyway. Skip the passes.
    if is_dotnet && !args.merge_assemblies.is_empty()
        && (args.dotnet_calli || args.dotnet_object_return || args.dotnet_anti_tooling
            || args.dotnet_anti_breakpoints || args.dotnet_antidnspy || args.dotnet_locals_encode) {
        println!("  [i] BitMono passes skipped: --merge-assemblies pins the metadata root");
    }
    if is_dotnet && args.merge_assemblies.is_empty()
        && (args.dotnet_calli || args.dotnet_object_return || args.dotnet_anti_tooling
        || args.dotnet_anti_breakpoints || args.dotnet_antidnspy || args.dotnet_locals_encode) {
        match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe5) => {
                if args.dotnet_anti_tooling {
                    if let Err(e) = bitmono::inject_anti_tooling(&mut pe5) {
                        println!("  [!] anti-tooling injection failed: {e}");
                    }
                }
                if args.dotnet_antidnspy {
                    if let Err(e) = bitmono::antidnspy(&mut pe5) {
                        println!("  [!] antidnspy failed: {e}");
                    }
                }
                if args.dotnet_locals_encode {
                    if let Err(e) = bitmono::local_variable_encoding(&mut pe5, 512) {
                        println!("  [!] locals-encode failed: {e}");
                    }
                }
                if args.dotnet_anti_breakpoints {
                    if let Err(e) = bitmono::inject_anti_breakpoints(&mut pe5, 512) {
                        println!("  [!] anti-breakpoints failed: {e}");
                    }
                }
                if args.dotnet_calli {
                    let enc_rvas: Vec<(u32, u32)> = dn_encrypted.clone();
                    if let Err(e) = bitmono::inject_calli(&mut pe5, 128, &enc_rvas) {
                        println!("  [!] calli failed: {e}");
                    }
                }
                if args.dotnet_object_return {
                    let enc_rvas: Vec<(u32, u32)> = dn_encrypted.clone();
                    if let Err(e) = bitmono::object_return_type(&mut pe5, 64, &enc_rvas) {
                        println!("  [!] object-return failed: {e}");
                    }
                }
                exe_data = std::mem::take(&mut pe5.data);
            }
            Err(e) => println!("  [!] bitmono pass re-parse failed: {e}"),
        }
    }

    // PE-level polish (BitDecompiler parity): applied to the final bytes.
    // Breaks Authenticode - warn when signing was requested.
    if args.overlay_junk_kb > 0 {
        if args.sign_pfx.is_some() {
            // signing runs AFTER this block (run_cli tail) and hashes the
            // final bytes - the overlay is covered by the signature.
            println!("  [i] --overlay-junk-kb: the Authenticode signature (after signing) covers the appended overlay");
        }
        match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe6) => {
                let n = bitmono::overlay_junk(&mut pe6, args.overlay_junk_kb);
                println!("  [✓] overlay junk: {n} bytes appended (BitDecompiler parity)");
                exe_data = std::mem::take(&mut pe6.data);
            }
            Err(e) => println!("  [!] PE polish re-parse failed: {e}"),
        }
    }

    // Anti-tamper: the BitMono-parity passes above grow the file AFTER the
    // self-hash tail was appended (module-init / ref-proxy time). The runtime
    // derives its sample window from the FINAL file length, so re-append the
    // tail over the post-pass file (same contract as the VM rekey path: the
    // runtime reads the LAST 8 bytes; the stale tail is covered by the new).
    if args.anti_tamper && at_tail_done && is_dotnet {
        match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe7) => {
                let _ = dotnet::vm_tamper_rekey(&mut pe7.data);
                if let Err(e) = dotnet::append_selfhash_tail(&mut pe7, at_salt) {
                    anyhow::bail!("anti-tamper self-hash re-tail after bitmono passes failed: {e}");
                }
                exe_data = std::mem::take(&mut pe7.data);
            }
            Err(e) => println!("  [!] anti-tamper re-tail re-parse failed: {e}"),
        }
    }

    if !at_tail_done {
        if let Some(wm) = &args.watermark {
            watermark::embed_binary(&mut exe_data, wm);
        }
    }

    // strong-name re-sign: LAST byte mutation, so the signature covers the
    // final image (module initializer included)
    // merged images: the framework loader requires the metadata root at its
    // original RVA - move the final root back before signing/hashing
    if pe_pin_md_root && !at_tail_done {
        if std::env::var_os("EXEOBF_DEBUG").is_some() {
            if let Ok(p) = advanced_obfuscator::PEFile::parse(exe_data.clone()) {
                let opt = p.pe_header_offset + 24;
                let imp = u32::from_le_bytes(exe_data[opt + 96 + 8..opt + 96 + 12].try_into().unwrap());
                eprintln!("[dbg main] pre-repat pin={pe_pin_md_root} pkg={pe_imp_pkg:?} imp_dd={imp:#x} orig={md_rva_orig:?}");
            }
        }
        if let Some(orig) = md_rva_orig {
            match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
                Ok(mut pe) => {
                    match dotnet::repatriate_root(&mut pe, orig, pe_imp_pkg) {
                        Ok(true) => println!("  [✓] metadata root repatriated to original RVA (merge)"),
                        Ok(false) => {}
                        Err(e) => println!("  [!] metadata root repatriation skipped: {e}"),
                    }
                    exe_data = std::mem::take(&mut pe.data);
                }
                Err(e) => println!("  [!] repatriation re-parse failed: {e}"),
            }
        }
    }

    if sn_rekey && !at_tail_done {
        match dotnet::apply_strong_name_signature(&mut exe_data) {
            Ok(()) => println!("  [✓] strong-name re-signed (assembly stays validly signed)"),
            Err(e) => println!("  [!] strong-name re-sign failed: {e}"),
        }
    }

    if std::env::var_os("APHX_DEBUG").is_some() {
        eprintln!("[main] pre-write: exe_data len={:#x}", exe_data.len());
    }
    // IL virtualization: after every row-inserting stage (see finalize note)
    if is_dotnet && (args.dotnet_vm || args.vm_entry) {
        match PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe2) => {
                match dotnet::virtualize_methods(&mut pe2, args.vm_entry, !args.dotnet_vm, args.anti_debug, args.vm_decoys, args.vm_interpreters, args.anti_tamper && !args.dotnet_bundle_encrypt) {
                    Ok(n) if n > 0 => println!("  [\u{2713}] virtualized {n} method(s) into custom bytecode"),
                    Ok(_) => {}
                    Err(e) => println!("  [!] IL virtualization skipped: {e:#}"),
                }
                exe_data = std::mem::take(&mut pe2.data);
            }
            Err(e) => println!("  [!] vm re-parse failed: {e:#}"),
        }
        // the VM mutates the file AFTER the self-hash tail was appended
        // (module-init / ref-proxy sites), invalidating the baked hash - the
        // wrapper Exit(5)'d every launch (vm+anti-tamper). The runtime check
        // reads the LAST 8 bytes, so re-appending a fresh tail over the
        // post-VM file is sufficient (the stale tail is hashed over).
        if at_tail_done {
            match advanced_obfuscator::PEFile::parse(std::mem::take(&mut exe_data)) {
                Ok(mut pe5) => {
                    // drop a possible zero-size .obf carrier BEFORE the rekey:
                    // the catch-all cleanup at the write site runs after this
                    // block, and a post-rekey removal would change the hashed
                    // domain and break the runtime key match
                    let _ = dotnet::remove_empty_tail_carrier(&mut pe5);
                    // tamper-bound VM blob: re-key to the final file contents
                    // BEFORE the (final) self-hash tail is appended - the
                    // runtime hash domain excludes exactly that 12-byte tail
                    let _ = dotnet::vm_tamper_rekey(&mut pe5.data);
                    if let Err(e) = dotnet::append_selfhash_tail(&mut pe5, at_salt) {
                        anyhow::bail!("anti-tamper self-hash tail (post-vm) failed: {e}");
                    }
                    exe_data = std::mem::take(&mut pe5.data);
                }
                Err(e) => anyhow::bail!("anti-tamper self-hash tail post-vm re-parse failed: {e}"),
            }
        }
    }

    // --dotnet-bundle-encrypt (CoreCLR single file): the output becomes a
    // decrypt-and-load stub with the real assembly appended encrypted.
    // Dependency DLLs are not part of a single-file run; the stub's
    // Resolving handler simply finds no .dll.e siblings for them.
    if is_dotnet && args.dotnet_bundle_encrypt {
        match PEFile::parse(std::mem::take(&mut exe_data)) {
            Ok(mut pe2) => {
                if dotnet::is_coreclr_image(&pe2) && !dotnet::is_mixed_mode(&pe2) {
                    match dotnet::coreclr_bundle_wrap(&mut pe2) {
                        Ok(()) => println!("  [\u{2713}] bundle-encrypted: decrypt-and-load stub ({} bytes total)", pe2.data.len()),
                        Err(e) => println!("  [!] bundle-wrap skipped: {e:#}"),
                    }
                } else if args.dotnet_bundle_encrypt {
                    println!("  [i] --dotnet-bundle-encrypt: not a CoreCLR managed assembly; skipping");
                }
                exe_data = std::mem::take(&mut pe2.data);
            }
            Err(e) => anyhow::bail!("bundle-wrap re-parse failed: {e:#}"),
        }
    }

    // JIEJIE.NET .corflags/.subsystem parity: raw PE header overrides
    if args.corflags.is_some() || args.subsystem.is_some() {
        let cf = match &args.corflags { Some(s) => Some(parse_num_u32(s)?), None => None };
        if dotnet::apply_pe_overrides(&mut exe_data, cf, args.subsystem) {
            println!("  [i] PE header overrides applied (corflags/subsystem)");
        }
    }

    // Write the obfuscated executable
    // catch-all: any bail-after-create rewriter (ref-proxy / il-obf / ...)
    // can leave a zero-size .obf carrier that makes the PE unloadable; drop it.
    if is_dotnet {
        if let Ok(mut pe) = advanced_obfuscator::PEFile::parse(exe_data.clone()) {
            if dotnet::remove_empty_tail_carrier(&mut pe) {
                exe_data = pe.data;
            }
        }
    }
    fs::write(&args.output, &exe_data)
        .with_context(|| format!("Failed to write output file: {:?}", args.output))?;

    // .NET config binding: ConfigurationManager reads "<exename>.config"
    // next to the running image. A single-file obfuscation that renames the
    // output (ICANotify.exe -> ICANotify_obf.exe) silently loses appSettings
    // at runtime (empty config values, early exit) unless the config travels
    // with the new name. Copy it when the basename changed and the
    // destination does not already have one (folder mode handles its own).
    if is_dotnet {
        let in_path = std::path::Path::new(&args.input[0]);
        let out_path = std::path::Path::new(&args.output);
        if in_path.file_name() != out_path.file_name() {
            let in_cfg = in_path.with_file_name(format!(
                "{}.config", in_path.file_name().and_then(|s| s.to_str()).unwrap_or("")));
            let out_cfg = out_path.with_file_name(format!(
                "{}.config", out_path.file_name().and_then(|s| s.to_str()).unwrap_or("")));
            if in_cfg.is_file() && !out_cfg.exists() {
                if let Err(e) = fs::copy(&in_cfg, &out_cfg) {
                    println!("  [!] could not copy {} alongside the output: {e}", in_cfg.display());
                } else {
                    println!("  [i] copied {} -> {} (.NET config binding)", in_cfg.display(), out_cfg.display());
                }
            }
        }
    }

    // The BitMono body-relocating passes move method bodies AFTER obfuscate_il
    // captured its offset maps - a regenerated PDB would map sequence points
    // to stale IL. Skip rather than ship wrong debug symbols.
    let bitmono_reloc = args.dotnet_calli || args.dotnet_object_return
        || args.dotnet_anti_breakpoints || args.dotnet_locals_encode;
    if is_dotnet && pdb_remap_on && !dbg_maps.is_empty() && bitmono_reloc {
        println!("  [i] PDB regeneration skipped (BitMono body-relocating passes invalidate the IL offset maps)");
    }
    // Regenerate the Portable PDB for row-preserving il-obf builds: sequence
    // points / scopes remapped onto the new IL, same debug GUID as the PE.
    if is_dotnet && pdb_remap_on && !dbg_maps.is_empty() && !bitmono_reloc {
        let in_pdb = std::path::Path::new(&args.input[0]).with_extension("pdb");
        regenerate_pdb_for_image(&dbg_maps, &in_pdb, std::path::Path::new(&args.output));
    }

    // Post-write validation for single-file .NET outputs (folder mode already
    // validates per image in finalize_dotnet_image): re-parse + body-decode
    // check, so a protection pass that produced a broken image is caught here
    // instead of shipping.
    if is_dotnet && std::env::var_os("EXEOBF_SKIP_INIT").is_none() {
        if let Err(e) = dotnet::validate_output(&args.output, !(args.encrypt_functions || args.dotnet_lazy_decrypt)) {
            let _ = fs::remove_file(&args.output);
            anyhow::bail!("post-write validation failed, output removed: {e:#}");
        }
    }

    println!();
    println!("✓ Obfuscated executable saved to: {:?}", args.output);
    println!("  Original size: {} bytes", fs::metadata(&args.input[0])?.len());
    println!("  New size:      {} bytes", exe_data.len());

    // Version info / manifest was embedded into the input BEFORE obfuscation (see effective_input
    // above) and carried through the pipeline — do NOT post-process the obfuscated output with
    // BeginUpdateResource here: relayouting the PE breaks --encrypt-code / --advanced-protection
    // stubs and segfaults the result. Clean up the temporary metadata'd input copy.
    if let Some(tmp) = premeta_tmp.take() {
        let _ = fs::remove_file(&tmp);
    }

    Ok(())
}


/// Folder mode: copy a directory tree to the output folder, obfuscate every
/// managed assembly with cross-assembly-consistent renaming, and apply
/// export/import-safe native hardening to any native PEs found in the tree
/// (import names, export tables, and symbols are never modified). Non-PE
/// files are copied through untouched.

/// Scan a folder recursively. Returns Some(script files) when the folder
/// holds at least one obfuscatable script source and NO PE executables
/// (then the caller routes to the script pipelines). Returns None when a PE
/// is present (the .NET folder path must handle it) or nothing matches.
fn collect_script_folder_inputs(dir: &std::path::Path) -> Result<Option<Vec<std::path::PathBuf>>> {
    let mut scripts: Vec<std::path::PathBuf> = Vec::new();
    let mut stack: Vec<std::path::PathBuf> = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for ent in fs::read_dir(&d).with_context(|| format!("read dir {}", d.display()))? {
            let p = ent.with_context(|| format!("dir entry {}", d.display()))?.path();
            if p.is_dir() {
                let keep = p.file_name().map(|n| n != ".git").unwrap_or(true);
                if keep { stack.push(p); }
                continue;
            }
            let ext = p.extension().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
            let pe_like = matches!(ext.as_str(), "exe" | "dll")
                && fs::read(&p).map(|d| d.len() > 1 && d[0] == b'M' && d[1] == b'Z').unwrap_or(false);
            if pe_like {
                return Ok(None);
            }
            // family routing via the shared classifier (pyc excluded on
            // purpose: bytecode never mixes, and a folder of the rest routes
            // to the same pipelines as an explicit multi-input set)
            if matches!(pipeline::classify(&p),
                Some(pipeline::FileKind::Python | pipeline::FileKind::JavaScript
                    | pipeline::FileKind::Html | pipeline::FileKind::Css
                    | pipeline::FileKind::Batch | pipeline::FileKind::PowerShell
                    | pipeline::FileKind::Wasm))
            {
                scripts.push(p);
            }
        }
    }
    if scripts.is_empty() {
        Ok(None)
    } else {
        // deterministic order (bundling concatenates in this order)
        scripts.sort_by_key(|p| p.to_string_lossy().into_owned());
        Ok(Some(scripts))
    }
}

/// Write one `<stem>.rename-map.txt` per assembly with the old -> new
/// identifier pairs actually applied (production stack-trace decoding).
fn write_rename_maps(images: &[dotnet::AssemblyImage], maps: &[dotnet::RenameMap], out_dir: &std::path::Path) {
    for (img, m) in images.iter().zip(maps.iter()) {
        if m.is_empty() { continue }
        let stem = img.path_hint.as_deref()
            .map(std::path::Path::new)
            .and_then(|p| p.file_stem())
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| img.asm_name.clone());
        let mut body = format!("{} rename map ({} identifiers)
", img.asm_name, m.len());
        for (a, b) in m {
            body.push_str(&dotnet::escape_ident(a));
            body.push_str(" -> ");
            body.push_str(&dotnet::escape_ident(b));
            body.push('\n');
        }
        let _ = std::fs::write(out_dir.join(format!("{stem}.rename-map.txt")), body);
        // Obfuscar XmlMapping parity: the same map as XML for tooling
        let esc = |x: &str| x.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;");
        let mut xml = String::new();
        xml.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>
<renameMap assembly=\"");
        xml.push_str(&img.asm_name);
        xml.push_str("\">
");
        for (a, b) in m {
            xml.push_str("  <rename from=\"");
            xml.push_str(&esc(&dotnet::escape_ident(a)));
            xml.push_str("\" to=\"");
            xml.push_str(&esc(&dotnet::escape_ident(b)));
            xml.push_str("\"/>
");
        }
        xml.push_str("</renameMap>
");
        let _ = std::fs::write(out_dir.join(format!("{stem}.rename-map.xml")), xml);
    }
}

/// original bytes (legit transforms only APPEND to the blob). Prints the
/// first divergent offset; used to locate random #Blob corruption.
fn run_folder_mode(args: &Args) -> Result<()> {
    let input_dir = args.input[0].as_path();
    let output_dir = args.output.as_path();

    println!("🔒 Advanced Windows PE Executable Obfuscator — .NET folder mode");
    println!("================================================================");
    println!();
    println!("Input:  {:?}", input_dir);
    println!("Output: {:?}", output_dir);
    println!();

    if args.rust_hook_bruteforce {
        println!("  [!] .NET folder mode: --rust-hook-bruteforce not supported — ignored");
        println!();
    }
    warn_unsupported_for_dotnet(args);

    // 0. The output tree must not live inside the input tree (the recursive
    //    copy would chase its own output forever).
    let nested = match (fs::canonicalize(input_dir), fs::canonicalize(output_dir)) {
        (Ok(in_can), Ok(out_can)) => out_can.starts_with(&in_can),
        _ => output_dir.starts_with(input_dir),
    };
    if nested {
        anyhow::bail!("output directory {:?} is inside the input directory {:?}", output_dir, input_dir);
    }

    // Portable PDB preservation (partial RegenerateDebugInfo parity): renaming
    // leaves MethodDef rids AND every IL offset untouched, so the input PDB
    // stays valid as-is. Any body-rewriting or row-inserting transform (il-obf,
    // string/method/resource encryption, lazy, module-init layers) shifts
    // offsets/rids and stales it - those builds keep the skip-with-note.
    let pdb_safe = args.no_dotnet_cflow && args.no_dotnet_consts
        && !args.dotnet_flatten && !args.dotnet_lazy_decrypt
        && !args.encrypt_functions && !args.protect_strings
        && !args.encrypt_resources && !args.encrypt_code && !args.embed_dependencies
        && !args.anti_debug && !args.anti_tamper && !args.anti_decompile
        && !args.max_protection && !args.stealth;

    // 1. Recursively copy the folder, collecting PE candidates.
    let mut candidates: Vec<PathBuf> = Vec::new();
    copy_dir_recursive(input_dir, output_dir, &mut candidates, pdb_safe, pdb_remap_eligible(args))?;
    println!("✓ Copied {} files to output folder", candidates.len());
    println!();

    // 2. Load the managed assemblies (skip native apphosts and non-PEs).
    let mut images: Vec<dotnet::AssemblyImage> = Vec::new();
    let mut skipped_native: Vec<String> = Vec::new();
    let mut load_failed: Vec<String> = Vec::new();
    for path in &candidates {
        // Per-file isolation: one corrupt/unsupported PE must not abort the
        // whole batch - record it, keep going, report at the end.
        match dotnet::AssemblyImage::load(path) {
            Ok(Some(img)) => images.push(img),
            Ok(None) => {
                // Distinguish a native PE (apphost) from an arbitrary data
                // file - and say so: a .exe/.dll that fails the strict parse
                // (truncated/corrupt image) must not vanish silently.
                if let Ok(data) = fs::read(path) {
                    // .NET apphost stubs (net5+ exe launchers) embed a SHA-256
                    // binding over their own bytes: ANY modification invalidates
                    // the launcher. The recursive copy already placed the file in
                    // the output tree - leave it untouched and say so.
                    if dotnet::is_apphost(&data) {
                        println!("  [i] {}: .NET apphost launcher left untouched (its embedded self-hash rejects any byte change; the accompanying .dll is still obfuscated)",
                            path.file_name().map(|x| x.to_string_lossy()).unwrap_or_default());
                        continue;
                    }
                    match advanced_obfuscator::PEFile::parse(data) {
                        Ok(_) => skipped_native.push(path.display().to_string()),
                        Err(e) => {
                            eprintln!("  [!] {}: not a valid PE image (left unchanged): {e:#}", path.display());
                            load_failed.push(path.display().to_string());
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("  [!] {}: failed to load, skipping: {e:#}", path.display());
                load_failed.push(path.display().to_string());
            }
        }
    }
    if images.is_empty() && skipped_native.is_empty() {
        anyhow::bail!("no PE executables (.exe/.dll) could be processed from the input folder");
    }
    if !load_failed.is_empty() {
        eprintln!("  [i] {} file(s) skipped at load:", load_failed.len());
        for f in &load_failed { eprintln!("    - {f}"); }
    }

    // Strong-named assemblies cannot be obfuscated byte-wise (the loader
    // verifies the signature); de-sign them and re-point the in-batch refs
    // so the whole set still binds.
    // refuse re-obfuscation: our .NET outputs carry NativeMethods pinvoke
    // stubs; a second pass double-encrypts bodies/strings and the result
    // does not run (the native path guards the same way via the .obf footer)
    let mut skipped_obf: Vec<String> = Vec::new();
    images.retain(|img| {
        if dotnet::is_already_obfuscated(&img.pe) {
            skipped_obf.push(img.path_hint.as_ref().and_then(|p| std::path::Path::new(p).file_name())
                .map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| img.asm_name.clone()));
            false
        } else { true }
    });
    for s in &skipped_obf {
        println!("  [!] skipping {}: already obfuscated by exe_obfuscator - re-obfuscation corrupts encrypted ranges; start from the original assembly", s);
    }
    if !skipped_obf.is_empty() { println!(); }
    // Strong-named assemblies whose key cannot be re-keyed to the tool key
    // cannot be modified without invalidating their signature (no valid
    // re-sign possible): runtime Load/LoadFrom then fails strong-name
    // validation (observed: System.Data.SQLite in the RateBomber folder).
    {
        let mut i = 0;
        while i < images.len() {
            if dotnet::strong_named_unrekeyable(&images[i]) {
                let img = images.remove(i);
                println!("  [i] {}: strong-named with a non-reusable key - copied through untouched", img_name(&img));
                if let Some(hint) = &img.path_hint {
                    let _ = std::fs::copy(hint, args.output.join(std::path::Path::new(hint).file_name().unwrap_or(std::ffi::OsStr::new("passthrough"))));
                }
            } else {
                i += 1;
            }
        }
    }
    let designed = dotnet::design_batch(&mut images);
    if !designed.is_empty() {
        println!("[*] De-signed {} strong-named assembly(ies) for obfuscation: {}", designed.len(), designed.join(", "));
        println!("    (in-batch AssemblyRefs re-pointed; references from OUTSIDE this folder will fail to bind)");
        println!();
    }

    println!("📦 Managed assemblies ({}):", images.len());
    for img in &images {
        println!("  • {} (assembly \"{}\")", img_name(img), img.asm_name);
    }
    if !skipped_native.is_empty() {
        println!("🔧 Native executables to harden in place ({}):", skipped_native.len());
        for s in &skipped_native {
            println!("  • {s}");
        }
    }
    println!();

    // Names bound from folder-level data files (appsettings.json Options
    // binding, .config, .xml): identifiers found in them keep their names.
    let folder_keep_names: Vec<String> = {
        let mut out = Vec::new();
        // Unity (Mono backend) game folder? The managed folder carries the
        // engine modules; scenes/prefabs/assets in the sibling *_Data tree
        // bind members by NAME (serialized fields, UnityEvent persistent
        // calls). Types are bound by script GUID, so they still rename.
        let input_name = args.input[0].file_name()
            .map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
        let is_unity = input_name == "managed" || {
            std::fs::read_dir(&args.input[0]).map(|rd| rd.flatten().any(|e| {
                let n = e.file_name().to_string_lossy().to_lowercase();
                n.starts_with("unityengine") && n.ends_with(".dll")
            })).unwrap_or(false)
        };
        if is_unity {
            println!("  [i] Unity game detected - serialized fields and asset-bound names kept (message methods via strategy rules)");
            // Unity message methods are invoked by name via reflection.
        }
        // Identifier runs from raw bytes: serialized names inside Unity's
        // binary scene/asset files are length-prefixed strings, caught by the
        // same ascii-run scan used for PE resources.
        fn runs_from(bytes: &[u8], out: &mut Vec<String>) {
            let mut cur = String::new();
            for &b in bytes {
                let c = b as char;
                if c.is_ascii_alphanumeric() || c == '_' || c == '.' {
                    cur.push(c);
                } else {
                    if cur.len() >= 3 { out.push(std::mem::take(&mut cur)); } else { cur.clear(); }
                }
            }
            if cur.len() >= 3 { out.push(cur); }
        }
        let mut scan = |root: &std::path::Path| {
            let mut stack = vec![root.to_path_buf()];
            while let Some(dir) = stack.pop() {
                let Ok(rd) = std::fs::read_dir(&dir) else { continue };
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() { stack.push(p); continue; }
                    let ext = p.extension().map(|x| x.to_string_lossy().to_lowercase()).unwrap_or_default();
                    if matches!(ext.as_str(), "dll" | "exe" | "png" | "jpg" | "jpeg" | "tga" | "wav" | "ogg" | "mp3" | "fbx" | "ttf" | "otf" | "cubemap") { continue; }
                    let Ok(meta) = std::fs::metadata(&p) else { continue };
                    if meta.len() > 64 * 1024 * 1024 { continue; }
                    if is_unity {
                        // every serialized asset in a Unity data tree
                        if let Ok(bytes) = std::fs::read(&p) { runs_from(&bytes, &mut out); }
                    } else if matches!(ext.as_str(), "json" | "config" | "xml" | "yaml" | "yml") {
                        if let Ok(bytes) = std::fs::read(&p) { runs_from(&bytes, &mut out); }
                    }
                }
            }
        };
        scan(&args.input[0]);
        if is_unity {
            if let Some(parent) = args.input[0].parent() { scan(parent); }
        }
        out.sort();
        out.dedup();
        out
    };

    // 3. Cross-assembly-consistent identifier renaming.
    if args.no_dotnet_rename {
        println!("⏭  Identifier renaming disabled (--no-dotnet-rename)");
        println!();
    } else {
        println!("[*] Computing cross-assembly-consistent renames...");
        let all_rules = crate::rules::load_rules(args.rules.as_deref(), Some(&args.input[0]))?;
        dotnet::set_unicode_names(args.dotnet_unicode_names);
        dotnet::set_flatten_namespaces(args.dotnet_flatten_namespaces);
        dotnet::set_reuse_names(args.dotnet_reuse_names);
        dotnet::set_rename_prefix(args.dotnet_rename_prefix.as_deref().unwrap_or(""));
        let (stats, rename_maps) = dotnet::rename_consistent(&mut images, args.dotnet_rename_params, &folder_keep_names, &all_rules);
        {
            let merged: Vec<dotnet::RenameMap> = vec![rename_maps.iter().flatten().cloned().collect()];
            for img in images.iter_mut() {
                let n = dotnet::rewrite_baml_resources(&mut img.pe, &merged);
                if n > 0 { println!("  [✓] {}: {} WPF BAML identifier(s) rewritten", img_name(img), n); }
            }
        }
        write_rename_maps(&images, &rename_maps, &args.output);
        println!();
        println!("  [✓] .NET metadata obfuscation:");
        for (img, s) in images.iter().zip(stats.iter()) {
            println!(
                "      {}: types={} methods={} fields={} params={} props={} events={} genparams={} resources={}",
                img_name(img), s.types, s.methods, s.fields, s.params, s.properties, s.events, s.generic_params, s.resources
            );
        }
        println!();
        println!("  [i] Notes:");
        println!("      • private/internal members rename freely in every assembly");
        println!("      • public/protected members rename only when every referencing");
        println!("        assembly in the folder is patched to the same new name;");
        println!("        otherwise the original name is kept (still reachable)");
        println!("      • interface methods and interface-implementing methods keep");
        println!("        their names (runtime interface dispatch binds by name)");
        println!("      • reflection-by-name and name-based serializers can observe");
        println!("        renamed members (standard renaming-obfuscator caveat)");
        println!();
    }

    // assembly merge before renaming: merged types obfuscate with the app
    if !args.merge_assemblies.is_empty() {
        for lib in &args.merge_assemblies {
            let name = lib.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| lib.display().to_string());
            match fs::read(lib) {
                Ok(bytes) => {
                    let mut merged = 0;
                    for img in images.iter_mut() {
                        match dotnet::merge_library(&mut img.pe, &bytes) {
                            Ok(n) => merged += n,
                            Err(e) => println!("  [!] {}: merge of {name} skipped: {e:#}", img_name(img)),
                        }
                    }
                    if merged > 0 {
                        println!("[*] .NET: merged {name} ({} type instance(s) across the batch)", merged);
                    }
                }
                Err(e) => println!("  [!] cannot read {name}: {e}"),
            }
        }
    }

    // 3a-hidden. Hidden array initializers BEFORE il-obf: cflow/consts
    // encoding would dissolve the literal ldc forms the matcher needs.
    if args.hide_arrays {
        let mut hid = 0;
        for img in images.iter_mut() {
            match dotnet::hide_array_initializers(&mut img.pe) {
                Ok(n) => hid += n,
                Err(e) => println!("  [!] {}: array hiding failed: {e}", img_name(img)),
            }
        }
        if hid > 0 {
            println!("[*] .NET: hid array initializers in {hid} method body(ies)");
        }
    }

    // 3b. Per-assembly IL rewriting (control-flow obfuscation + constant encoding).
    let pdb_remap_on = pdb_remap_eligible(args);
    let mut dbg_maps: Vec<Vec<dotnet::IlDebugMap>> = vec![Vec::new(); images.len()];
    if !args.no_dotnet_cflow || !args.no_dotnet_consts {
        println!("[*] .NET: rewriting IL (control flow + constants)...");
        for (ii, img) in images.iter_mut().enumerate() {
            let mut maps: Vec<dotnet::IlDebugMap> = Vec::new();
            let pass: Option<&mut Vec<dotnet::IlDebugMap>> = if pdb_remap_on { Some(&mut maps) } else { None };
            if args.dotnet_encrypt_typeof {
                match dotnet::encrypt_typeof(&mut img.pe) {
                    Ok(n) if n > 0 => println!("  [\u{2713}] {}: typeof() hidden at {n} call site(s)", img_name(img)),
                    Ok(_) => {}
                    Err(e) => println!("  [!] {}: typeof encryption skipped: {e:#}", img_name(img)),
                }
                if args.dotnet_consts_array && !args.no_consts_array {
                    match dotnet::protect_constants(&mut img.pe) {
                        Ok(n) if n > 0 => println!("  [\u{2713}] constants/strings moved to getters at {n} site(s)"),
                        Ok(_) => {}
                        Err(e) => println!("  [!] constants protection skipped: {e:#}"),
                    }
                }
            }
            let r = dotnet::obfuscate_il(&mut img.pe, !args.no_dotnet_cflow, !args.no_dotnet_consts, !args.no_dotnet_cflow, args.dotnet_flatten, args.dotnet_junk_scale, args.dotnet_poison, pass);
            dbg_maps[ii] = maps;
            match r {
                Ok(s) if s.rewritten > 0 => println!(
                    "  [✓] {}: rewrote {} method bodies ({} inverted, {} constants, {} junk)",
                    img_name(img), s.rewritten, s.inverted, s.consts, s.junk
                ),
                Ok(_) => {}
                Err(e) => println!("  [!] {}: IL rewriting failed: {e}", img_name(img)),
            }
        }
        println!();
    }

    // 4. Per-assembly user-string encryption (--encrypt-strings / --protect-strings).
    if (args.encrypt_strings || args.protect_strings || args.hide_alloc_callstack || args.low_entropy_strings) && !args.no_encrypt_strings {
        println!("[*] .NET: encrypting user strings (runtime-decrypted via injected helper)...");
        let mut total = 0;
        for img in &mut images {
            let __kl: std::collections::HashSet<String> = {
                    let r = crate::rules::load_rules(args.rules.as_deref(), Some(&args.input[0]))?;
                    crate::rules::keep_strings(&crate::rules::rules_for_lib(&r, "dotnet", &img.asm_name)).into_iter().collect()
                };
                match dotnet::encrypt_user_strings(&mut img.pe, &__kl, args.hide_alloc_callstack, args.low_entropy_strings) {
                Ok(c) => {
                    total += c;
                    if c > 0 {
                        println!("  [✓] {}: encrypted {c} user strings", img_name(img));
                    }
                }
                Err(e) => println!("  [!] {}: user-string encryption failed: {e}", img_name(img)),
            }
        }
        if total == 0 {
            println!("  [~] No .NET user strings found to encrypt");
        }
        println!();
    }

    // 5. Harden + write each managed assembly (shared with multi-file mode;
    //    see finalize_dotnet_image).
    let mut written = 0usize;
    let mut failed: Vec<String> = Vec::new();
    // dlls before exes so --embed-dependencies reads fully-processed
    // (renamed, re-signed, hashed) dependency bytes at embed time
    let is_exe_img = |img: &dotnet::AssemblyImage| img.path_hint.as_deref()
        .map(|p| p.to_ascii_lowercase().ends_with(".exe")).unwrap_or(false);
    let mut order: Vec<usize> = (0..images.len()).filter(|&i| !is_exe_img(&images[i])).collect();
    order.extend((0..images.len()).filter(|&i| is_exe_img(&images[i])));
    let mut dep_plan: Vec<Vec<(String, usize)>> = vec![Vec::new(); images.len()];
    if args.embed_dependencies {
        for &i in &order {
            if !is_exe_img(&images[i]) { continue }
            for simple in dotnet::assembly_ref_names(&images[i].pe) {
                if let Some(j) = images.iter().position(|d| d.asm_name == simple) {
                    if j != i && !is_exe_img(&images[j]) { dep_plan[i].push((simple, j)); }
                }
            }
        }
    }
    // Snapshot every image BEFORE the per-image finalize loop: embedded
    // dependencies must be the renamed-but-PLAINTEXT form. A finalized dll
    // carries encrypted bodies whose decryptor discovers the image base via
    // the PEB/module handle - which does not exist for an Assembly.Load
    // (bytes) image, so the embedded copy's bodies stayed ciphertext and the
    // first call into it threw InvalidProgramException.
    let pre_finalize: Vec<Vec<u8>> = images.iter().map(|im| im.pe.data.clone()).collect();
    for &i in &order {
        // --obfuscate-imports rebuilds the import dir/stub in the same
        // appended-data area and currently destabilizes embedded-resource
        // exes (intermittent corrupt output) - gate the combo off (fail-open)
        // (no obfuscate_imports gate here: this loop only ever sees MANAGED
        // images, where --obfuscate-imports is a documented no-op - the gate
        // silently disabled embedding under --max-protection, which sets it)
        let embed_deps: Vec<(String, Vec<u8>)> = if args.embed_dependencies && !dep_plan[i].is_empty() {
            dep_plan[i].iter()
                .filter_map(|(name, j)| pre_finalize.get(*j).map(|d| (name.clone(), d.clone())))
                .collect()
        } else { Vec::new() };
        let img = &mut images[i];
        // Per-file isolation here too: a failure in one assembly's hardening
        // leaves the others intact.
        match finalize_dotnet_image(img, args, &embed_deps) {
            Ok(()) => {
                written += 1;
                let bm_reloc = args.dotnet_calli || args.dotnet_object_return
                    || args.dotnet_anti_breakpoints || args.dotnet_locals_encode;
                if pdb_remap_on && !dbg_maps[i].is_empty() && bm_reloc {
                    println!("  [i] {}: PDB regeneration skipped (BitMono body-relocating passes invalidate the IL offset maps)", img_name(img));
                }
                if pdb_remap_on && !dbg_maps[i].is_empty() && !bm_reloc {
                    if let Some(out_pe_str) = img.path_hint.clone() {
                        let out_pe = PathBuf::from(&out_pe_str);
                        if let Ok(rel) = out_pe.strip_prefix(output_dir) {
                            let in_pdb = input_dir.join(rel).with_extension("pdb");
                            regenerate_pdb_for_image(&dbg_maps[i], &in_pdb, &out_pe);
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("  [!] {}: finalizing failed, left unhardened: {e:#}", img_name(img));
                // restore the POST-RENAME/POST-WEAVE snapshot (taken before
                // this loop), NOT the raw input: a name-original dll next to
                // renamed referencing assemblies breaks every cross-assembly
                // lookup (TypeLoadException for the agreed new names)
                if let Some(bytes) = pre_finalize.get(i) {
                    if let Some(out_str) = img.path_hint.clone() {
                        let mut restored = bytes.clone();
                        if let Ok(mut pe_r) = advanced_obfuscator::PEFile::parse(restored.clone()) {
                            if dotnet::remove_empty_tail_carrier(&mut pe_r) {
                                restored = pe_r.data;
                            }
                        }
                        if fs::write(&out_str, &restored).is_ok() {
                            eprintln!("  [i] {}: restored pre-finalize (renamed, unhardened) copy", img_name(img));
                        }
                    }
                }
                failed.push(img_name(img));
            }
        }
    }
    if !failed.is_empty() {
        eprintln!("  [i] {} managed assembly(s) could not be hardened:", failed.len());
        for f in &failed { eprintln!("    - {f}"); }
    }

    // 5b. --dotnet-bundle-encrypt (CoreCLR): whole-assembly encryption.
    // Exe-matching dlls become decrypt-and-load stubs (apphost keeps
    // working); every other managed CoreCLR dll is encrypted to
    // <name>.dll.e and supplied at runtime by the stub's Resolving
    // handler. Runs strictly after every other layer so the payload
    // carries the final obfuscated bytes.
    if args.dotnet_bundle_encrypt {
        let mut wrapped = 0usize;
        let mut ed = 0usize;
        // exe stems present in the output tree (apphost launchers)
        let exe_stems: std::collections::HashSet<String> = candidates.iter()
            .filter(|p| p.extension().map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false))
            .filter_map(|p| p.file_stem().map(|s| s.to_string_lossy().to_lowercase()))
            .collect();
        // fallback entry: first managed image with an entry point (a
        // dll-only app started via `dotnet app.dll`)
        let mut fallback_done = exe_stems.iter().any(|s| {
            images.iter().any(|img| img.path_hint.as_deref()
                .map(|p| std::path::Path::new(p).file_stem().map(|x| x.to_string_lossy().to_lowercase() == *s).unwrap_or(false))
                .unwrap_or(false))
        });
        for img in &images {
            let Some(hint) = img.path_hint.clone() else { continue };
            let path = PathBuf::from(&hint);
            // classify from the WRITTEN file: finalize replaced img.pe.data
            // but img.pe.sections is stale (the writers grew sections on a
            // re-parsed copy), so is_coreclr_image on img.pe mis-reads
            let parsed = fs::read(&path).ok()
                .and_then(|d| advanced_obfuscator::PEFile::parse(d).ok());
            let Some(pe_chk) = parsed else { continue };
            if !dotnet::is_coreclr_image(&pe_chk) || dotnet::is_mixed_mode(&pe_chk) { continue }
            let stem = std::path::Path::new(&hint).file_stem()
                .map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
            let entry_style = exe_stems.contains(&stem)
                || (!fallback_done && dotnet::has_managed_entry(&pe_chk) && { fallback_done = true; true });
            if entry_style {
                match Some(pe_chk)
                {
                    Some(mut pe2) => match dotnet::coreclr_bundle_wrap(&mut pe2) {
                        Ok(()) => {
                            if let Err(e) = fs::write(&path, &pe2.data) {
                                println!("  [!] {}: bundle-wrap write failed: {e:#}", img_name(img));
                            } else {
                                println!("  [\u{2713}] {}: bundle-encrypted (decrypt-and-load stub; {} bytes payload)", img_name(img), pe2.data.len());
                                wrapped += 1;
                            }
                        }
                        Err(e) => println!("  [!] {}: bundle-wrap skipped: {e:#}", img_name(img)),
                    },
                    None => println!("  [!] {}: bundle-wrap skipped (re-parse failed)", img_name(img)),
                }
            } else {
                // dependency: encrypt the whole file to <name>.dll.e;
                // the entry stub's Resolving handler loads it on demand
                match fs::read(&path) {
                    Ok(bytes) => {
                        let key: u32 = crate::obf_rng::rng().gen();
                        let enc = dotnet::coreclr_bundle_payload_encrypt(&bytes, key);
                        let epath = path.with_file_name(format!("{}.e", path.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()));
                        match fs::write(&epath, &enc) {
                            Ok(()) => {
                                let _ = fs::remove_file(&path);
                                println!("  [\u{2713}] {} -> {} (encrypted dependency)", img_name(img),
                                    epath.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default());
                                ed += 1;
                            }
                            Err(e) => println!("  [!] {}: dependency encrypt write failed: {e:#}", img_name(img)),
                        }
                    }
                    Err(e) => println!("  [!] {}: dependency read failed: {e:#}", img_name(img)),
                }
            }
        }
        if wrapped > 0 || ed > 0 {
            println!("  [\u{2713}] bundle encryption: {wrapped} entry stub(s), {ed} encrypted dependenc(ies)");
        } else {
            println!("  [i] --dotnet-bundle-encrypt: no CoreCLR managed assemblies to wrap");
        }
        println!();
    }

    // 5c. XML doc-comment cleaning (JIEJIE.NET parity): drop <member>
    // entries that reference renamed identifiers from the shipped *.xml doc
    // files - the entries are stale after renaming and leak the original
    // API names.
    {
        let mut cleaned_files = 0usize;
        let mut cleaned_members = 0usize;
        // renamed identifiers from every written map file (raw form; the doc
        // files carry raw names)
        let mut renamed: std::collections::HashSet<String> = std::collections::HashSet::new();
        if let Ok(rd) = std::fs::read_dir(output_dir) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                if !n.ends_with(".rename-map.txt") { continue }
                if let Ok(body) = std::fs::read_to_string(e.path()) {
                    for line in body.lines() {
                        if let Some((a, _)) = line.split_once(" -> ") {
                            renamed.insert(dotnet::unescape_ident(a.trim()));
                        }
                    }
                }
            }
        }
        let xml_paths: Vec<std::path::PathBuf> = std::fs::read_dir(output_dir)
            .map(|rd| rd.flatten()
                .map(|e| e.path())
                .filter(|p| {
                    let n = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
                    n.ends_with(".xml") && !n.ends_with(".rename-map.xml")
                })
                .collect())
            .unwrap_or_default();
        for xml_path in xml_paths {
            let Ok(body) = std::fs::read_to_string(&xml_path) else { continue };
            const OPEN: &str = "<member name=\"";
            let mut out = String::with_capacity(body.len());
            let mut rest: &str = &body;
            let mut removed_here = 0usize;
            while let Some(i) = rest.find(OPEN) {
                out.push_str(&rest[..i]);
                let after_open = &rest[i + OPEN.len()..];
                let Some(qend) = after_open.find('"') else {
                    out.push_str(&rest[i..]);
                    rest = "";
                    break;
                };
                let name = &after_open[..qend];
                // a doc id is `K:Ns.Type.Member(ParamTypes)` - test every
                // identifier-shaped segment against the renamed set
                let hit = name
                    .split(|c: char| !(c.is_alphanumeric() || c == '_'))
                    .any(|seg| !seg.is_empty() && renamed.contains(seg));
                if hit {
                    // skip through the closing tag (or the rest of the line
                    // for malformed/self-closing forms)
                    let after = &after_open[qend..];
                    if let Some(close) = after.find("</member>") {
                        rest = &after[close + "</member>".len()..];
                    } else if let Some(nl) = after.find('\n') {
                        rest = &after[nl + 1..];
                    } else {
                        rest = "";
                    }
                    removed_here += 1;
                } else {
                    out.push_str(OPEN);
                    out.push_str(name);
                    rest = &after_open[qend..]; // resumes at the closing quote
                }
            }
            out.push_str(rest);
            if removed_here > 0 {
                if std::fs::write(&xml_path, &out).is_ok() {
                    cleaned_files += 1;
                    cleaned_members += removed_here;
                }
            }
        }
        if cleaned_members > 0 {
            println!("  [\u{2713}] XML doc cleaning: removed {cleaned_members} stale member entr(ies) from {cleaned_files} file(s)");
        }
    }

    // 5d. Blazor WebAssembly (JIEJIE.NET parity): after any assembly in a
    // Blazor publish folder changed, the integrity hashes in
    // blazor.boot.json are stale and the app refuses to boot - recompute
    // them, drop entries for vanished files, and delete symbol files the
    // pipeline invalidated (*.pdb / *.pdb.gz) plus stale pre-compressed
    // (*.gz/*.br) variants of modified assemblies.
    {
        let boot = output_dir.join("blazor.boot.json");
        if boot.exists() {
            match std::fs::read_to_string(&boot)
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
            {
                Some(mut v) => {
                    // delete stale symbols + compressed variants of managed dlls
                    let mut removed_files = 0usize;
                    if let Ok(rd) = std::fs::read_dir(output_dir) {
                        for e in rd.flatten() {
                            let n = e.file_name().to_string_lossy().to_lowercase();
                            if n.ends_with(".pdb") || n.ends_with(".pdb.gz")
                                || n.ends_with(".dll.gz") || n.ends_with(".dll.br") {
                                if std::fs::remove_file(e.path()).is_ok() { removed_files += 1; }
                            }
                        }
                    }
                    // recompute hashes for every listed resource that exists
                    let mut updated = 0usize;
                    let mut dropped = 0usize;
                    if let Some(res) = v.get_mut("resources").and_then(|r| r.as_object_mut()) {
                        for (_kind, group) in res.iter_mut() {
                            let Some(g) = group.as_object_mut() else { continue };
                            let keys: Vec<String> = g.keys().cloned().collect();
                            for k in keys {
                                let fp = output_dir.join(&k);
                                if fp.exists() {
                                    if let Ok(bytes) = std::fs::read(&fp) {
                                        let b64 = zlib_b64::b64_encode(&sha256::sha256(&bytes));
                                        let old = g.get(&k).and_then(|x| x.as_str()).unwrap_or("").to_string();
                                        let newv = if old.starts_with("sha256-") {
                                            format!("sha256-{b64}")
                                        } else {
                                            b64
                                        };
                                        g.insert(k, serde_json::Value::String(newv));
                                        updated += 1;
                                    }
                                } else {
                                    g.remove(&k);
                                    dropped += 1;
                                }
                            }
                        }
                    }
                    if serde_json::to_string_pretty(&v).ok()
                        .and_then(|s| std::fs::write(&boot, s).ok()).is_some() {
                        println!("  [\u{2713}] blazor.boot.json: {updated} integrity hash(es) refreshed, {dropped} stale entr(ies) dropped, {removed_files} stale file(s) deleted");
                    } else {
                        println!("  [!] blazor.boot.json: rewrite failed");
                    }
                }
                None => println!("  [!] blazor.boot.json present but unparseable - left untouched"),
            }
        }
    }

    // 6. Native executables in the folder: export/import-safe hardening,
    //    applied in place on the copies in the output tree.
    if !skipped_native.is_empty() {
        println!();
        println!("[*] Native executables: applying export/import-safe obfuscation ({} files)...", skipped_native.len());
        let mut native_ok = 0usize;
        // --obfuscate-exports: build one plan across every DLL in the set so
        // in-batch consumers are patched consistently, then apply per file.
        let export_plan: Vec<export_obf::ExportRename> = if args.obfuscate_exports {
            let mut plan = Vec::new();
            for s in &skipped_native {
                let p = PathBuf::from(s);
                if let Ok(data) = fs::read(&p) {
                    if let Ok(pe) = advanced_obfuscator::PEFile::parse(data) {
                        match export_obf::plan_for(&pe) {
                            Ok(mut v) => plan.append(&mut v),
                            Err(e) => println!("  [!] {}: export scan failed: {e:#}", p.display()),
                        }
                    }
                }
            }
            plan
        } else {
            Vec::new()
        };
        if !export_plan.is_empty() {
            println!("  [*] Export obfuscation: {} export(s) across the batch", export_plan.len());
        }
        for s in &skipped_native {
            let p = PathBuf::from(s);
            if !export_plan.is_empty() {
                if let Ok(data) = fs::read(&p) {
                    if let Ok(mut pe) = advanced_obfuscator::PEFile::parse(data) {
                        let is_dll = pe.data[pe.pe_header_offset + 22] & 0x20 != 0;
                        let _ = export_obf::apply_consumer(&mut pe, &export_plan);
                        if is_dll {
                            match export_obf::apply_dll(&mut pe, &export_plan) {
                                Ok(n) if n > 0 => println!("  [✓] {}: {} export name(s) obfuscated", p.file_name().map(|x| x.to_string_lossy()).unwrap_or_default(), n),
                                _ => {}
                            }
                        }
                        let _ = fs::write(&p, pe.write());
                    }
                }
            }
            match obfuscate_native_file(&p, &p, args, &[]) {
                Ok(()) => native_ok += 1,
                Err(e) => println!("  [!] {}: native obfuscation failed: {e:#}", p.display()),
            }
        }
        println!("  [✓] {native_ok}/{} native files obfuscated", skipped_native.len());
    }

    println!();
        // Portable PDB verification pass (safe-case preservation): a .pdb is
    // only shipped when its sibling PE survived obfuscation byte-for-byte.
    // Renaming leaves MethodDef rids and IL offsets untouched, so an
    // unchanged PE's original PDB stays fully valid (RSDS GUID + sequence
    // points + scopes). Any transformed PE (native padding/encryption or a
    // managed body-rewriting layer) would stale it -> skip with a note.
    if pdb_safe {
        let mut pdbs: Vec<PathBuf> = Vec::new();
        collect_files_by_ext(input_dir, "pdb", &mut pdbs)?;
        for pdb_in in pdbs {
            let rel = pdb_in.strip_prefix(input_dir).unwrap_or(&pdb_in);
            // Keep the PDB when the output image still carries the SAME
            // RSDS GUID+age as the input: that is the debugger's own matching
            // key, and rename-only builds preserve it. Byte-identity is NOT
            // required - MVID randomization etc. changes bytes without
            // staling symbols. No RSDS on either side -> fall back to exact
            // bytes (covers passthrough copies of debug-info-less tools).
            let mut keep = false;
            for ext in ["exe", "dll"] {
                let pe_in = pdb_in.with_extension(ext);
                let pe_out = output_dir.join(rel).with_extension(ext);
                if pe_in.exists() && pe_out.exists() {
                    let a = fs::read(&pe_in).ok().and_then(|d| rsds_guid_age(&d));
                    let b = fs::read(&pe_out).ok().and_then(|d| rsds_guid_age(&d));
                    keep = match (a, b) {
                        (Some(x), Some(y)) => x == y,
                        (None, None) => fs::read(&pe_in).ok() == fs::read(&pe_out).ok(),
                        _ => false,
                    };
                    break;
                }
            }
            if keep {
                fs::copy(&pdb_in, output_dir.join(rel))?;
                println!("  [i] kept {} (output PE keeps the same debug GUID: PDB stays valid)", pdb_in.display());
            } else {
                println!("  [i] skipped {} (output PE was transformed: PDB symbols would be stale; regenerate from the rename map)", pdb_in.display());
            }
        }
    }

println!("✓ Folder obfuscation complete: {written} managed assemblies written to {:?}", output_dir);
    Ok(())
}

/// Portable-PDB regeneration eligibility: row-preserving transforms only
/// (renaming + il-obf control-flow/constant/flatten rewrites - bodies move,
/// MethodDef row ids stay stable). Anything that inserts metadata rows
/// (module-init layers, string/resource/method encryption, lazy, embed,
/// anti-*) shifts rids and stales the rid-keyed debug tables -> skip.
fn pdb_remap_eligible(args: &Args) -> bool {
    !args.dotnet_lazy_decrypt && !args.encrypt_functions && !args.protect_strings
        && !args.encrypt_strings && !args.encrypt_resources && !args.encrypt_code
        && !args.embed_dependencies && !args.anti_debug && !args.anti_tamper
        && !args.anti_decompile && !args.max_protection && !args.stealth
        && !args.member_order
}

/// Regenerate the Portable PDB for one managed image whose bodies il-obf
/// rewrote: remap sequence points / scopes / hoisted-state-machine scopes
/// onto the new IL offsets. The PDB id is preserved, so the regenerated file
/// matches the output PE's untouched RSDS debug-directory entry.
fn regenerate_pdb_for_image(maps: &[dotnet::IlDebugMap], in_pdb: &std::path::Path, out_pe: &std::path::Path) {
    if maps.is_empty() { return; }
    let Ok(data) = fs::read(in_pdb) else { return };
    let remap: pdb::MethodOffsetMaps = maps.iter().cloned().collect();
    match pdb::regenerate_pdb(&data, &remap) {
        Some(bytes) => {
            let out_pdb = out_pe.with_extension("pdb");
            if fs::write(&out_pdb, bytes).is_ok() {
                println!("  [i] regenerated {} (debug symbols remapped to the obfuscated IL)", out_pdb.display());
            }
        }
        None => println!("  [i] {}: Portable PDB regeneration not applicable for this layout - symbols skipped", in_pdb.display()),
    }
}

/// Harden + write one managed assembly: timestamps, plausible section names,
/// cert strip, then the managed module initializer (anti-debug / anti-tamper /
/// resource + method-body decryption) injected LAST so the self-hash covers
/// the final bytes. Writes to `img.path_hint`. Shared by folder mode and
/// multi-file mode.
fn finalize_dotnet_image(img: &mut dotnet::AssemblyImage, args: &Args, embed_deps: &[(String, Vec<u8>)]) -> Result<()> {
    // FAIL-SAFE: --embed-dependencies currently yields apps that hang at
    // startup (the embedded-resource AssemblyResolve resolver + the CLI
    // resource-region relocation interact badly with cross-assembly renaming,
    // so the CLR never reaches Main; already-Costura-packed apps additionally
    // fail manifest load with 0x80131018). Until that path is fixed, skip the
    // embedding and leave the dependencies alongside the output - the app then
    // runs with every OTHER selected protection. This is functionally what the
    // old (empty-resource-name) behavior already did via disk fallback.
    // (un-parked: the startup hang was the CLR rejecting managed resources
    // placed in a WRITABLE section - embed now keeps its section read-only)
    let embed_deps: &[(String, Vec<u8>)] = embed_deps;
    // drop orphaned zero-size carriers from bail-after-create rewriters
    // (il-obf/ref-proxy bail paths): a zero-size trailing section made
    // small assemblies intermittently unloadable
    let _ = dotnet::remove_empty_tail_carrier(&mut img.pe);
    if std::env::var_os("EXEOBF_NOMVID").is_none() { dotnet::randomize_mvid(&mut img.pe); }
    // Execution Weaving (--weave): split integer statement-runs of eligible
    // methods into interpreter-executed fragments with a keyed channel. Runs
    // here (after cflow/consts, before encryption passes) so the IL rewriters
    // never touch the interpreter or the stitches (VM_INTERP_RVAS-registered)
    // while later body encryption still covers them at rest.
    // Same lazy/vm composition gate as the single-file pipeline: weaving plus
    // an IL-virtualization layer is experimental (EXEOBF_WEAVE_LAZY=1) -
    // without the gate, folder mode wove into a VM pipeline and produced
    // unvalidatable metadata (net8 weave+max silently dropped the dependency
    // dll and the app died with FileNotFoundException).
    if args.weave {
        let lazy_on = args.dotnet_lazy_decrypt
            || (args.max_protection && !args.no_lazy_decrypt)
            || args.dotnet_vm || args.vm_entry;
        // Blazor: the weave channel init is not mono-safe either (facade MemberRefs
        // in the injected initializer) - on Blazor hosts compose stays opt-in
        // via EXEOBF_WEAVE_LAZY=1 exactly as before; the profile only lifts
        // the gate for the proven-safe paths.
        let compose = std::env::var_os("EXEOBF_WEAVE_LAZY").is_some();
        if lazy_on && !compose {
            println!("  [i] {}: execution weaving disabled (IL-virtualization layer active; EXEOBF_WEAVE_LAZY=1 to compose)", img_name(img));
        } else {
        let secret: u64 = crate::obf_rng::rng().gen();
        match weave::pass::weave_assembly(&mut img.pe, secret) {
            Ok(s) if s.methods_woven > 0 => println!(
                "  [✓] {}: execution weaving - {} method(s), {} region(s), {} bytecode cells",
                img_name(img), s.methods_woven, s.regions_woven, s.cells),
            Ok(_) => println!("  [i] {}: execution weaving - no weaveable regions (v1 whitelist: integer statement runs without calls/strings/fields)",
                img_name(img)),
            Err(e) => println!("  [!] {}: execution weaving failed: {e:#}", img_name(img)),
        }
        }
    }
    let dn_ad = args.anti_debug;
    // CoreCLR maps assemblies so runtime image patching is impossible (see the
    // pipeline-1 note): gate image-level encryption for CoreCLR targets here too
    let dn_coreclr2 = dotnet::is_coreclr_image(&img.pe);
    // bundle-encrypt: the payload is stream-loaded (no file), so a managed
    // self-hash could never succeed at runtime - skip anti-tamper for images
    // that will be wrapped (the stub file itself carries no app code to hash)
    let dn_at = args.anti_tamper && !(args.dotnet_bundle_encrypt && dn_coreclr2);
    // per-image anti-tamper salt: generated ONCE here so the module-init
    // wrapper and the post-VM self-hash tail use the SAME salt
    let dn_salt: u32 = crate::obf_rng::rng().gen();
    if args.anti_tamper && !dn_at {
        println!("  [i] {}: managed anti-tamper skipped (bundle-encrypted payload is memory-loaded; no file to self-hash)", img_name(img));
    }
    if dn_coreclr2 && (args.encrypt_functions || args.encrypt_resources) {
        println!("  [i] {}: per-method body encryption (--encrypt-functions) is not applicable on .NET 5+/CoreCLR;", img_name(img));
        println!("      use --dotnet-bundle-encrypt (whole-assembly encryption; included in --max-protection) to hide bodies");
    }
    // mixed-mode C++/CLI: body walker mis-measures native-adjacent IL (EH
    // layouts) and runtime decryption cannot safely patch the image - skip
    // image encryption exactly like the CoreCLR case above.
    let dn_mixed2 = dotnet::is_mixed_mode(&img.pe);
    if dn_mixed2 && (args.encrypt_functions || args.encrypt_resources || args.dotnet_lazy_decrypt) {
        println!("  [i] mixed-mode C++/CLI target: skipping image-level method-body/resource/lazy encryption (native code beside IL)");
    }
    let dn_ff = args.encrypt_functions && !dn_coreclr2 && !dn_mixed2;
    let dn_res = args.encrypt_resources && !dn_coreclr2 && !dn_mixed2;
    let mut dn_lazy_req = args.dotnet_lazy_decrypt && !dn_coreclr2 && !dn_mixed2;
    if dn_coreclr2 && args.dotnet_lazy_decrypt {
        println!("  [i] .NET 5+/CoreCLR target: lazy per-function decryption is not applicable; skipping");
    }
    // pre-flight: image-level encryption REQUIRES the module-initializer
    // decryptor. When the image provably cannot host it (degenerate
    // metadata, no carrier room), skip those layers so the file is written
    // hardened with everything that needs no runtime decryptor, instead of
    // encrypting and then refusing to write the broken assembly.
    let mut dn_coreclr2 = dn_coreclr2;
    let mut dn_ff = dn_ff;
    let mut dn_res = dn_res;
    if (dn_ff || dn_res || dn_lazy_req) && !dn_coreclr2 {
        if let Err(why) = dotnet::can_host_module_init(&img.pe) {
            println!("  [i] {}: image-level encryption not applicable ({why}) - keeping renaming/string/metadata protection",
                img.path_hint.as_ref().and_then(|p| std::path::Path::new(p).file_name())
                    .map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| img.asm_name.clone()));
            dn_coreclr2 = true; // reuse the CoreCLR gate for this image
        }
    }
    dn_lazy_req = dn_lazy_req && !dn_coreclr2;
    dn_ff = dn_ff && !dn_coreclr2;
    dn_res = dn_res && !dn_coreclr2;
    // embed + ACTIVE lazy-decrypt hangs at startup (blocked pre-Main, 0 CPU;
    // minimal repro: --embed-dependencies --protect-strings
    // --dotnet-lazy-decrypt, where protect-strings' decryptor call sites make
    // lazy actually gate methods). The embed is the explicitly requested
    // feature, so lazy yields for images that embed dependencies.
    if dn_lazy_req && !embed_deps.is_empty() {
        println!("  [i] {}: lazy per-function decryption skipped (incompatible with --embed-dependencies)", img.asm_name);
        dn_lazy_req = false;
    }
    // embed + host-side method-body encryption crashes at startup (observed
    // on ICANotify.exe: insert-path module initializer carrying BOTH the
    // AssemblyResolve subscribe/handler rows and the body decryptor throws
    // before Main with an unprintable exception). The embedded copy is a
    // deployment convenience - the DLL stays beside the exe - so the body
    // encryption wins and the embed yields for this image.
    let embed_deps: &[(String, Vec<u8>)] = if dn_ff && !embed_deps.is_empty() {
        println!("  [i] {}: dependency embedding skipped (host gets --encrypt-functions; the dependency stays beside the exe)", img.asm_name);
        &[]
    } else {
        embed_deps
    };
    if std::env::var_os("EXEOBF_ILSTOP").map(|v| v == "carrier1").unwrap_or(false) && img.asm_name == "ICANotify" {
        eprintln!("[trace] AT-FINALIZE-TAKE: datalen={:#x} [125e84..125e94]={:02x?}", img.pe.data.len(),
            img.pe.data.get(0x125e84..0x125e94).map(|s| s.to_vec()).unwrap_or_default());
    }
    // --embed-dependencies (Costura/ConfuserEx-Compress parity): attach the
    // referenced folder assemblies as private manifest resources BEFORE the
    // module-initializer stage so the injected AssemblyResolve handler (and
    // the resource CryptPlan) see the new rows.
    if !embed_deps.is_empty() {
        match dotnet::embed_dependency_resources(&mut img.pe, embed_deps) {
            Ok(n) if n > 0 => println!("  [[✓]] {}: embedded {n} dependencies as manifest resources", img_name(img)),
            Ok(_) => {}
            Err(e) => println!("  [!] {}: dependency embedding failed: {e}", img_name(img)),
        }
    }
    let mut data = std::mem::take(&mut img.pe.data);
    if args.modify_timestamps {
        let _ = modify_timestamp(&mut data, img.pe.pe_header_offset);
    }
    if args.randomize_sections && !args.no_section_randomization {
        let _ = randomize_section_names(&mut data, img.pe.pe_header_offset, args.garbage_section_names);
    }
    // same header cosmetics the single-file path applies (main flow): they run
    // BEFORE the module-init injection so a baked anti-tamper self-hash covers
    // the final header bytes.
    if args.randomize_dos_stub {
        let mut so = SafeObfuscator::new(std::mem::take(&mut data));
        let _ = so.randomize_dos_stub();
        data = so.data;
    }
    if args.scramble_rich_header {
        let mut so = SafeObfuscator::new(std::mem::take(&mut data));
        let _ = so.scramble_rich_header();
        data = so.data;
    }
    let _ = av_hardening::strip_certificate(&mut data);
    // rename-only builds (Portable-PDB safe case): KEEP the debug directory
    // so the RSDS GUID survives and the shipped .pdb stays attached to the
    // image. The strip exists to (a) kill the PDB-path fingerprint pivot and
    // (b) keep anti-tamper self-hash consistent - neither applies here since
    // every body-rewriting/hash-baking layer is off in this configuration.
    let keep_debug_dir = pdb_remap_eligible(args);
    if !keep_debug_dir {
        let _ = av_hardening::strip_debug_directory(&mut data);
    }    if !args.strip_attributes.is_empty() {
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => match dotnet::strip_custom_attributes(&mut pe2, &args.strip_attributes) {
                Ok(n) if n > 0 => {
                    println!("  [✓] Stripped {n} custom attribute instance(s)");
                    data = std::mem::take(&mut pe2.data);
                }
                Ok(_) => {
                    data = std::mem::take(&mut pe2.data);
                }
                Err(e) => {
                    println!("  [!] attribute stripping failed: {e}");
                    data = std::mem::take(&mut pe2.data);
                }
            },
            Err(e) => println!("  [!] attribute stripping skipped (re-parse failed): {e}"),
        }
    }
    // member-order shuffle runs on the final plaintext image: every rid
    // reference (metadata columns, entry point, IL tokens) is remapped in
    // place before the module initializer inserts its own rows.
    if args.dotnet_remove_dead_code {
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => match dotnet::remove_dead_code(&mut pe2) {
                Ok(n) if n > 0 => {
                    println!("  [\u{2713}] {}: removed {} dead method(s)", img_name(img), n);
                    data = std::mem::take(&mut pe2.data);
                }
                Ok(_) => {
                    data = std::mem::take(&mut pe2.data);
                }
                Err(e) => {
                    println!("  [!] {}: dead-code removal skipped: {e:#}", img_name(img));
                    data = std::mem::take(&mut pe2.data);
                }
            },
            Err(e) => println!("  [!] {}: dead-code removal skipped (re-parse failed): {e}", img_name(img)),
        }
    }
    if args.member_order {
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => match dotnet::obfuscate_member_order(&mut pe2) {
                Ok(n) if n > 0 => {
                    println!("  [✓] Member order obfuscated ({} members shuffled)", n);
                    data = std::mem::take(&mut pe2.data);
                }
                Ok(_) => {}
                Err(e) => {
                    println!("  [!] member-order skipped: {e}");
                    data = std::mem::take(&mut pe2.data);
                }
            },
            Err(e) => println!("  [!] member-order skipped (re-parse failed): {e}"),
        }
    }
    let lock_spec_img: Option<dotnet::LockSpec> = {
        let mut ls = build_lock_spec(args)?;
        if let Some(s) = ls.as_mut() {
            if s.lic_key_b64.is_some() {
                if raw_has_managed_entry(&data) {
                    let stem = img.path_hint.as_deref()
                        .and_then(|p| std::path::Path::new(p).file_stem())
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_else(|| "app".to_string());
                    s.lic_name = Some(format!("{stem}.lic"));
                } else {
                    // license checks bind to the process entry; libraries in
                    // the folder stay unlocked
                    s.lic_key_b64 = None;
                }
            }
        }
        ls.filter(|s| s.expire_ticks.is_some() || s.notbefore_ticks.is_some()
                       || s.hwid_hash.is_some() || s.lic_key_b64.is_some()
                       || s.trial_runs.is_some() || s.trial_days.is_some()
                       || s.vm_check)
    };
    // ciphertext RVAs handed to the BitMono-parity passes below (phantom
    // call-site patches in encrypted bodies would corrupt the ciphertext)
    let mut enc_rvas_all: Vec<(u32, u32)> = Vec::new();
    if dn_ad || dn_at || dn_res || dn_ff || !embed_deps.is_empty() || lock_spec_img.is_some() || args.dotnet_decoy || args.dotnet_decoy_code || args.serial_secret.is_some() || args.dotnet_rename_resources || args.anti_dump { // embed needs the module-init handler
        let stem = img.path_hint.as_ref()
            .and_then(|p| std::path::Path::new(p).file_stem())
            .and_then(|s| s.to_str())
            .unwrap_or("app")
            .to_string();
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => {
                let dn_key: u32 = crate::obf_rng::rng().gen();
                let mut tasks: Vec<(u32, u32)> = Vec::new();
                let mut lazy_skip: std::collections::HashSet<u32> = std::collections::HashSet::new();
                let mut lazy_rvas: std::collections::HashSet<u32> = std::collections::HashSet::new();
                let mut lazy_imgf = 0u32;
                let mut lazy_rvamap: Vec<(u32, u32)> = Vec::new();
                let mut lazy_dectok = 0u32;
                if dn_lazy_req {
                    let lz_is_exe = img.path_hint.as_deref().and_then(|p| std::path::Path::new(p).extension())
                        .and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                    if let Ok(Some(lz)) = dotnet::inject_lazy_decrypt(&mut pe2, dn_key, lz_is_exe) {
                        lazy_skip.insert(lz.helper_rva);
                        lazy_rvas = lz.lazy_rvas.clone();
                        lazy_imgf = lz.img_field;
                        lazy_rvamap = lz.rva_map.clone();
                        lazy_dectok = lz.dec_tok;
                    }
                }
                if dn_lazy_req {
                    if let Ok(n) = dotnet::remap_baked_rvas(&mut pe2, &lazy_rvamap, lazy_dectok) {
                        if std::env::var_os("EXEOBF_DEBUG").is_some() {
                            eprintln!("[dbg] lazy: remapped {n} gate rva constants");
                        }
                    }
                }
                if dn_ff || dn_lazy_req {
                    let enc_extra: u32 = {
                        let ser0 = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
                        let exe0 = img.path_hint.as_deref().and_then(|p| std::path::Path::new(p).extension()).and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                        let mut e0 = if dotnet::pc_row_inserted(args.anti_debug, args.anti_dump) { 1u32 } else { 0 };
                        if dotnet::lock_row_inserted(&pe2, lock_spec_img.as_ref(), ser0, exe0) { e0 += 1; }
                        if !embed_deps.is_empty() { e0 += 2; }
                        e0
                    };
                    match dotnet::encrypt_method_bodies(&mut pe2, dn_key, &lazy_skip, enc_extra) {
                        Ok(t) => tasks.extend(t.iter()
                            .filter(|(r, _)| !lazy_rvas.contains(r)).copied()),
                        Err(e) => println!("  [!] {}: method-body encryption failed: {e}", img_name(img)),
                    }
                }
                if dn_res {
                    if let Ok(Some((rva, len))) = dotnet::encrypt_resources(&mut pe2, dn_key) {
                        tasks.push((rva, len));
                    }
                }
                enc_rvas_all.extend(tasks.iter().copied());
                let plan = if tasks.is_empty() { None } else { Some(dotnet::CryptPlan { tasks, key: dn_key }) };
                let fn_is_exe = img.path_hint.as_deref().and_then(|p| std::path::Path::new(p).extension()).and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(true);
                let fn_fname = img.path_hint.as_deref().and_then(|p| std::path::Path::new(p).file_name()).and_then(|s| s.to_str()).unwrap_or("app.exe").to_string();
                if let Err(e) = dotnet::inject_suppress_ildasm(&mut pe2) {
                    println!("  [!] {}: SuppressIldasm injection failed: {e}", img_name(img));
                }
                if args.dotnet_decoy {
                    if let Err(e) = dotnet::inject_decoy_markers(&mut pe2) {
                        println!("  [!] {}: decoy-marker injection failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_decoy_code {
                    match dotnet::inject_decoy_code(&mut pe2, 8, 4) {
                        Ok(n) if n > 0 => println!("  [✓] {}: injected {n} decoy types ({} fake methods)", img_name(img), n * 4),
                        Ok(_) => {}
                        Err(e) => println!("  [!] {}: decoy-code injection failed: {e}", img_name(img)),
                    }
                }
                if args.decoy_checks {
                    match dotnet::inject_decoy_checks(&mut pe2, 4) {
                        Ok(n) if n > 0 => println!("  [✓] {}: injected decoy license validator ({} fake check methods)", img_name(img), n * 4),
                        Ok(_) => {}
                        Err(e) => println!("  [!] {}: decoy-check injection failed: {e}", img_name(img)),
                    }
                }
                if args.dotnet_rename_resources {
                    match dotnet::rename_resources(&mut pe2) {
                        Ok(n) if n > 0 => println!("  [✓] {}: renamed {n} embedded resource name(s)", img_name(img)),
                        Ok(_) => {}
                        Err(e) => println!("  [!] {}: resource-rename failed: {e}", img_name(img)),
                    }
                }
                    let pwd_kdf: Option<(i32, i32)> = args.password.as_ref().map(|p| {
                        let salt: i32 = crate::obf_rng::rng().gen();
                        let mut acc: i32 = salt;
                        for u in p.encode_utf16() { acc = acc.wrapping_mul(31).wrapping_add(u as i32); }
                        (salt, acc)
                    });
                    let serial_seed: Option<i32> = args.serial_secret.as_ref().map(|s| serial_rolling_seed(s));
                    match dotnet::inject_module_init(&mut pe2, dn_ad, dn_at, &stem, &fn_fname, plan.as_ref(), fn_is_exe, dn_at, dn_salt, lazy_imgf, !embed_deps.is_empty() && std::env::var_os("EXEOBF_EMBED_NOROWS").is_none(), lock_spec_img.as_ref(), pwd_kdf, serial_seed, args.anti_dump) {
                Ok(s) if s.injected > 0 => {
                    if args.anti_decompile {
                        if let Err(e) = dotnet::inject_anti_decompile(&mut pe2, args.anti_decompile_junk) {
                            println!("  [!] {}: anti-decompile injection failed: {e}", img_name(img));
                        }
                        if dotnet::shuffle_resource_rows(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: resource table row order shuffled (unpacker desync)");
                        }
                        if dotnet::inject_invalid_metadata_full(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: invalid-metadata hardening (ConfuserEx InvalidMD parity)");
                        }
                    }
                    // gate on the request, not entry_wrapped (same contract as
                    // the single-file path: wrapper AND cctor-fallback)
                    if args.anti_tamper {
                        // watermark + strong-name re-sign BEFORE the tail
                        // (same contract as the single-file path)
                        if let Some(wm) = &args.watermark {
                            watermark::embed_binary(&mut pe2.data, wm);
                        }
                        if img.rekeyed {
                            let _ = dotnet::apply_strong_name_signature(&mut pe2.data)
                                .map_err(|e| println!("  [!] {}: strong-name re-sign failed: {e}", img_name(img)));
                        }
                        if let Err(e) = dotnet::append_selfhash_tail(&mut pe2, dn_salt) {
                            anyhow::bail!("{}: anti-tamper self-hash tail failed: {e}", img_name(img));
                        }
                    }
                    data = std::mem::take(&mut pe2.data);
                    println!("  [✓] {}: module initializer injected{}", img_name(img), if s.entry_wrapped { " + anti-tamper entry wrapper" } else { "" });
                }
                Ok(_) => {
                    if plan.is_some() {
                        // bodies/resources are ciphertext and the decryptor
                        // was not injected - writing this file would produce
                        // an assembly that cannot run.
                        anyhow::bail!("{}: module-initializer injection skipped but method bodies are encrypted - refusing to write a broken assembly", img_name(img));
                    }
                    if args.anti_decompile {
                        if let Err(e) = dotnet::inject_anti_decompile(&mut pe2, args.anti_decompile_junk) {
                            println!("  [!] {}: anti-decompile injection failed: {e}", img_name(img));
                        }
                        if dotnet::shuffle_resource_rows(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: resource table row order shuffled (unpacker desync)");
                        }
                        if dotnet::inject_invalid_metadata_full(&mut pe2).unwrap_or(false) {
                            println!("  [✓] .NET: invalid-metadata hardening (ConfuserEx InvalidMD parity)");
                        }
                    }
                    data = pe2.write();
                    println!("  [~] {}: module initializer skipped", img_name(img));
                }
                Err(e) => {
                    data = pe2.write();
                    println!("  [!] {}: module-initializer injection failed: {e}", img_name(img));
                }
                }
            },
            Err(e) => println!("  [!] {}: re-parse failed: {e}", img_name(img)),
        }
    }
    // BitMono-parity passes (single-file pipeline parity): run after the
    // module initializer and lazy/resource encryption, before watermark /
    // strong-name / write. Each is opt-in; per-image failure leaves the image
    // hardened without that pass. Bodies encrypted above are handed over as
    // ciphertext RVAs so phantom call sites are not patched.
    if !args.merge_assemblies.is_empty()
        && (args.dotnet_calli || args.dotnet_object_return || args.dotnet_anti_tooling
            || args.dotnet_anti_breakpoints || args.dotnet_antidnspy || args.dotnet_locals_encode) {
        println!("  [i] {}: BitMono passes skipped (--merge-assemblies pins the metadata root)", img_name(img));
    }
    if args.merge_assemblies.is_empty()
        && (args.dotnet_calli || args.dotnet_object_return || args.dotnet_anti_tooling
        || args.dotnet_anti_breakpoints || args.dotnet_antidnspy || args.dotnet_locals_encode) {
        let enc_rvas: Vec<(u32, u32)> = enc_rvas_all.clone();
        match advanced_obfuscator::PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe5) => {
                if args.dotnet_anti_tooling {
                    if let Err(e) = bitmono::inject_anti_tooling(&mut pe5) {
                        println!("  [!] {}: anti-tooling injection failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_antidnspy {
                    if let Err(e) = bitmono::antidnspy(&mut pe5) {
                        println!("  [!] {}: antidnspy failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_locals_encode {
                    if let Err(e) = bitmono::local_variable_encoding(&mut pe5, 512) {
                        println!("  [!] {}: locals-encode failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_anti_breakpoints {
                    if let Err(e) = bitmono::inject_anti_breakpoints(&mut pe5, 512) {
                        println!("  [!] {}: anti-breakpoints failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_calli {
                    if let Err(e) = bitmono::inject_calli(&mut pe5, 128, &enc_rvas) {
                        println!("  [!] {}: calli failed: {e}", img_name(img));
                    }
                }
                if args.dotnet_object_return {
                    if let Err(e) = bitmono::object_return_type(&mut pe5, 64, &enc_rvas) {
                        println!("  [!] {}: object-return failed: {e}", img_name(img));
                    }
                }
                data = std::mem::take(&mut pe5.data);
            }
            Err(e) => println!("  [!] {}: bitmono pass re-parse failed: {e}", img_name(img)),
        }
    }
    // IL virtualization runs LAST among metadata stages: the VM call table
    // baked into the blob holds MethodDef tokens, so every row-inserting
    // stage (module-init, lazy, member-order, dead-code) must already be done
    if args.dotnet_vm || args.vm_entry {
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => match dotnet::virtualize_methods(&mut pe2, args.vm_entry, !args.dotnet_vm, args.anti_debug, args.vm_decoys, args.vm_interpreters, args.anti_tamper && !args.dotnet_bundle_encrypt) {
                Ok(n) if n > 0 => {
                    println!("  [\u{2713}] {}: virtualized {n} method(s) into custom bytecode", img_name(img));
                    data = std::mem::take(&mut pe2.data);
                }
                Ok(_) => { data = std::mem::take(&mut pe2.data); }
                Err(e) => {
                    println!("  [!] {}: IL virtualization skipped: {e:#}", img_name(img));
                    data = std::mem::take(&mut pe2.data);
                }
            },
            Err(e) => println!("  [!] {}: vm re-parse failed: {e}", img_name(img)),
        }
    }
    // Re-append the anti-tamper self-hash tail over the post-everything file
    // (same contract as the single-file path: the runtime check reads the
    // LAST 8 bytes, the stale tail is covered by the new hash). Unconditional
    // for dn_at: the VM, the BitMono-parity passes, and any other late growth
    // all invalidate the module-init-time tail. Idempotent when nothing grew.
    if dn_at {
        match PEFile::parse(std::mem::take(&mut data)) {
            Ok(mut pe2) => {
                let _ = dotnet::vm_tamper_rekey(&mut pe2.data);
                if let Err(e) = dotnet::append_selfhash_tail(&mut pe2, dn_salt) {
                    anyhow::bail!("{}: anti-tamper self-hash tail (post-finalize) failed: {e}", img_name(img));
                }
                data = std::mem::take(&mut pe2.data);
            }
            Err(e) => anyhow::bail!("{}: anti-tamper self-hash tail post-finalize re-parse failed: {e}", img_name(img)),
        }
    }
    // bail-after-create rewriters (ref-proxy / il-obf / weave) can leave a
    // zero-size trailing .obf section after the earlier cleanup above; drop it
    // before signing and write-out so tiny assemblies stay loadable.
    if let Ok(mut pe_clean) = advanced_obfuscator::PEFile::parse(data.clone()) {
        if dotnet::remove_empty_tail_carrier(&mut pe_clean) {
            data = pe_clean.data;
        }
    }
    if dn_at {
        // checksum stays zero in anti-tamper outputs (see single-file path)
    } else {
        if let Some(wm) = &args.watermark {
            watermark::embed_binary(&mut data, wm);
        }
        // cosmetic overlay (parity with the single-file path): skipped for
        // anti-tamper images (self-hash covers the file tail) by living in
        // this branch, and before strong-name re-signing so sn -vf stays valid.
        if args.add_overlay && !has_trailing_overlay(&data, img.pe.pe_header_offset) {
            let _ = add_overlay_data(&mut data, args.overlay_size_kb, args.high_entropy_overlay);
        }
        if img.rekeyed {
            match dotnet::apply_strong_name_signature(&mut data) {
                Ok(()) => println!("  [\u{2713}] {}: strong-name re-signed (in-batch + outside refs keep binding)", img_name(img)),
                Err(e) => println!("  [!] {}: strong-name re-sign failed: {e}", img_name(img)),
            }
        }
        if args.strip_relocs {
            // NEVER for managed images: without .reloc the CLR bootstrap
            // hangs before Main (verified single-file and folder mode).
            println!("  [i] {}: --strip-relocs skipped (managed image: the CLR needs the IAT reloc; stripping it hangs startup)", img_name(img));
        }
        // The PE checksum must stay as it was when the strong-name signature was
        // computed (zero): recompute_checksum AFTER apply_strong_name_signature
        // writes a non-zero checksum the SN hash did not cover and invalidates the
        // signature (sn -vf failed on every re-signed output; observed via
        // System.Data.SQLite in the RateBomber folder). The OS loader ignores the
        // checksum for EXE/DLL images anyway.
        if !img.rekeyed {
            let _ = av_hardening::recompute_checksum(&mut data);
        }
    }
    if args.corflags.is_some() || args.subsystem.is_some() {
        let cf = match &args.corflags { Some(s) => Some(parse_num_u32(s)?), None => None };
        if dotnet::apply_pe_overrides(&mut data, cf, args.subsystem) {
            println!("  [i] {}: PE header overrides applied (corflags/subsystem)", img_name(img));
        }
    }
    if !img.rekeyed {
        if let Ok(mut pe_audit) = advanced_obfuscator::PEFile::parse(data.clone()) {
            dotnet::audit_sorted_tables(&mut pe_audit);
            data = pe_audit.data;
        }
    }
    fs::write(img_name(img), &data)?;
    if let Err(e) = dotnet::validate_output(std::path::Path::new(&img_name(img)), !(args.encrypt_functions || args.dotnet_lazy_decrypt)) {
        if std::env::var_os("EXEOBF_KEEP_BAD").is_some() {
            anyhow::bail!("{}: post-write validation failed (kept for debug): {e:#}", img_name(img));
        }
        // never ship a corrupt binary: drop the output, keep the original
        let _ = std::fs::remove_file(img_name(img));
        anyhow::bail!("{}: post-write validation failed, output removed: {e:#}", img_name(img));
    }
    // restore the image bytes: the take() above drained img.pe.data, and
    // later folder stages (--embed-dependencies) read sibling images'
    // processed bytes as embedding sources
    img.pe.data = data;
    Ok(())
}

/// Export/import-safe native obfuscation for related files (the DLLs an EXE
/// depends on, or several native EXEs at once). Only byte-level transforms are
/// applied - import names, export tables, and symbols are NEVER touched, so
/// cross-file references keep resolving exactly as before. Transform order
/// mirrors the single-file native pipeline: anti-tamper hashes the plaintext
/// image and every decryptor runs before the hash check.
/// Clear GUARD_CF and zero the LoadConfig GuardCF fields when a native image
/// will be code-modified. Mirrors the single-file path: without this, folder /
/// multi-file obfuscation of a CFG-enabled DLL leaves GuardCFFunctionTable
/// pointing into the encrypted .fcry section and LoadLibrary rejects the DLL
/// with ERROR_BAD_EXE_FORMAT (193) (observed: libSkiaSharp.dll in ILSpy).
fn neutralize_cfg_if_modified(pe: &mut PEFile, args: &Args) -> bool {
    let opt0 = pe.pe_header_offset + 24;
    if opt0 + 72 > pe.data.len() { return false }
    let dc = u16::from_le_bytes([pe.data[opt0 + 70], pe.data[opt0 + 71]]);
    if dc & 0x4000 == 0 { return false }
    let will_modify = (args.obfuscate_code && !args.no_obfuscate_code)
        || args.protect_strings || args.anti_debug || args.anti_tamper
        || args.encrypt_functions || args.encrypt_resources || args.encrypt_code
        || args.advanced_protection || args.obfuscate_imports || args.hide_calls
        || args.vm_entry || args.steal_oep || args.max_protection || args.weave;
    if !will_modify { return false }
    pe.data[opt0 + 70..opt0 + 72].copy_from_slice(&(dc & !0x4000).to_le_bytes());
    let magic = u16::from_le_bytes([pe.data[opt0], pe.data[opt0 + 1]]);
    let dd_base = opt0 + if magic == 0x20B { 112 } else { 96 };
    if dd_base + 11 * 8 <= pe.data.len() {
        let lc_rva = u32::from_le_bytes(pe.data[dd_base + 10 * 8..dd_base + 10 * 8 + 4].try_into().unwrap());
        if lc_rva != 0 {
            let lc_off = pe.sections.iter().find_map(|s| {
                let span = s.virtual_size.max(s.raw_size);
                if lc_rva >= s.virtual_address && lc_rva < s.virtual_address + span {
                    Some(s.raw_address as usize + (lc_rva - s.virtual_address) as usize)
                } else { None }
            });
            if let Some(lc_off) = lc_off {
                let (zero_from, zero_to) = if magic == 0x20B { (lc_off + 0x70, lc_off + 0x90) } else { (lc_off + 0x48, lc_off + 0x58) };
                if zero_to <= pe.data.len() {
                    for b in &mut pe.data[zero_from..zero_to] { *b = 0; }
                }
            }
        }
    }
    true
}

fn obfuscate_native_file(src: &std::path::Path, dst: &std::path::Path, args: &Args, sibling_dlls: &[String]) -> Result<()> {
    let data = fs::read(src)
        .with_context(|| format!("failed to read native input: {src:?}"))?;
    let mut pe = advanced_obfuscator::PEFile::parse(data)
        .with_context(|| format!("not a valid PE file: {src:?}"))?;

    // strip the debug directory BEFORE any protection layer hashes image
    // bytes - the single-file path strips it pre-parse; doing it after the
    // anti-tamper hash leaves zeroed-in-the-file bytes that mismatch the
    // baked hash (observed: every folder ef+at build self-crashed).
    let _ = av_hardening::strip_debug_directory(&mut pe.data);

    if let Some(reason) = unsupported_subsystem_reason(&pe) {
        println!("  [!] skipping {}: {reason}", src.display());
        return Ok(());
    }

    // Already-obfuscated guard (mirror of the single-file rule): the obf
    // footer marks outputs whose encrypted ranges re-processing would corrupt.
    if has_obf_footer(&pe.data) {
        println!("  [!] skipping {}: already obfuscated by exe_obfuscator - re-processing corrupts encrypted ranges; start from the original binary", src.display());
        if src != dst { let _ = fs::copy(src, dst); }
        return Ok(());
    }

    // UPX guard (mirror of the single-file rule): the protection layers would
    // corrupt the packer stub / compressed payload. Copy the original through
    // so a mixed folder still yields a complete output set.
    let is_upx = pe.sections.iter()
        .any(|s| s.name.trim_end_matches('\x00').starts_with("UPX"));
    if is_upx && (args.protect_strings || args.encrypt_strings || args.no_encrypt_strings
        || args.encrypt_functions || args.encrypt_resources || args.encrypt_code
        || args.anti_debug || args.anti_tamper || args.advanced_protection || args.stealth)
    {
        println!("  [!] skipping {}: UPX-packed - decompress first (upx -d); protection layers corrupt the unpacker", src.display());
        if src != dst { let _ = fs::copy(src, dst); }
        return Ok(());
    }

    // startpe wrapper guard: its PE3DATA footer is addressed at a fixed offset
    // from EOF, so size-changing layers break its self-signature. Size-
    // preserving --av-safe runs are safe; otherwise copy the original through
    // so a mixed folder still yields a runnable output set.
    if crate::pe_injector::has_startpe_footer(&pe.data) && !args.av_safe {
        println!("  [!] skipping {}: startpe-wrapped (PE3DATA footer at fixed EOF offset) - obfuscate the inner binary before wrapping with startpe, or use --av-safe for size-preserving in-place obfuscation", src.display());
        if src != dst { let _ = fs::copy(src, dst); }
        return Ok(());
    }

    // Anti-tamper chains to the current entry point; an image without one
    // (AddressOfEntryPoint == 0) would get a stub that jumps to RVA 0.
    if args.anti_tamper {
        let opt0 = pe.pe_header_offset + 24;
        if opt0 + 20 <= pe.data.len()
            && u32::from_le_bytes(pe.data[opt0 + 16..opt0 + 20].try_into().unwrap()) == 0
        {
            println!("  [!] skipping {}: no entry point (anti-tamper stub would chain to RVA 0)", src.display());
            if src != dst { let _ = fs::copy(src, dst); }
            return Ok(());
        }
    }

    // Neutralize Control Flow Guard before any code mutation/encryption
    // (folder/multi-file parity with the single-file path).
    if neutralize_cfg_if_modified(&mut pe, args) {
        println!("  [i] Control Flow Guard detected: GUARD_CF neutralized");
    }

    if args.encrypt_strings && !args.no_encrypt_strings && !args.protect_strings {
        encrypt_unreferenced_strings(&mut pe)?;
    }
    if args.advanced_protection {
        // mirror of the single-file rule: the suite subsumes the individual
        // anti-debug / code-encryption layers (it was previously silently
        // dropped in folder/multi-file mode)
        advanced_protection::AdvancedProtection::apply_all(&mut pe)?;
    } else {
        if args.anti_debug {
            advanced_protection::AntiDebugProtection::apply(&mut pe)?;
        }
        // --encrypt-code is handled by native_shield::encrypt_code_and_resources
        // below (single-file parity); the legacy padding-region CodeEncryption
        // stub had no re-entry guard and re-encrypted on DLL_THREAD_ATTACH.
    }
    if args.obfuscate_code && !args.no_obfuscate_code {
        native_shield::obfuscate_padding(&mut pe, args.safe_code_threshold);
        native_shield::mutate_instructions(&mut pe);
    }
    if args.hide_calls || args.max_protection {
        let _ = call_hide::apply(&mut pe).map_err(|e| {
            println!("  [!] call hiding skipped: {e}");
        });
    }
    let mut aphx_scrub: Vec<(u32, u32)> = Vec::new();
    if args.obfuscate_imports {
        api_hash::apply_with_keep(&mut pe, sibling_dlls)?;
        aphx_scrub = api_hash::take_scrub_ranges();
    }

    // Entry-stub virtualization (mirror of the single-file flow): runs
    // BEFORE function encryption so the OEP bytes it copies are plaintext,
    // and refuses --steal-oep the same way.
    if args.vm_entry {
        let blocked = args.steal_oep || args.anti_debug || args.anti_dump
            || args.protect_strings || args.encrypt_functions || args.encrypt_resources
            || args.encrypt_code || args.advanced_protection || args.stealth;
        let is_dll_vm = {
            let coff = pe.pe_header_offset + 4;
            let ch = u16::from_le_bytes([pe.data[coff + 18], pe.data[coff + 19]]);
            ch & 0x2000 != 0
        };
        if is_dll_vm {
            println!("  [i] VM entry skipped for {}: DLL entry is DllMain", src.display());
        } else if blocked {
            println!("  [i] VM entry skipped for {}: cannot combine with entry/entry-point layers", src.display());
        } else {
            vm_entry::virtualize_entry(&mut pe, 16)?;
        }
    }

    // Parity with the single-file pipeline: anti-VM + native decoy checks
    // (previously silent no-ops in folder mode), and honest notes for the
    // single-file-only experimental variants.
    if args.anti_vm {
        if native_is_64bit(&pe) {
            native_locks::NativeLocks::apply_antivm(&mut pe)?;
        } else {
            native_locks_x86::NativeLocksX86::apply_antivm(&mut pe)?;
        }
    }
    if args.decoy_checks {
        native_bitmono::inject_decoy_license_checks(&mut pe)?;
    }
    if args.lazy_imports {
        println!("  [i] {}: --lazy-imports is single-file only (experimental; the verified --obfuscate-imports ran instead)", src.display());
    }
    if args.full_virtualprotect {
        println!("  [i] {}: --full-virtualprotect is single-file only (alternative string-decryption stub)", src.display());
    }

    // mirror of the single-file flow: fcrypt result is KEPT so the
    // anti-tamper hash can cover the pre-entry preimage when the decryptor
    // is a TLS callback; anti-tamper runs even without protect-strings (it
    // was previously nested inside the protect-strings block and silently
    // dropped for `--anti-tamper` alone).
    let mut fcrypt: Option<native_shield::FcryptResult> = None;
    if args.encrypt_functions || args.encrypt_resources || args.encrypt_code
        || args.advanced_protection {
        fcrypt = Some(native_shield::encrypt_code_and_resources(
            &mut pe,
            args.encrypt_functions || args.encrypt_code || args.advanced_protection,
            args.encrypt_resources)?);
    }
    let mut ps_ranges: Vec<(u32, u32)> = Vec::new();
    if args.protect_strings {
        anyhow::ensure!(native_is_64bit(&pe),
            "string encryption requires an x86-64 image (PE32+ with Machine=AMD64; its stub is x64 assembly)");
        let stem = args.input[0].file_stem().map(|x| x.to_string_lossy().into_owned()).unwrap_or_default();
        let r = crate::rules::load_rules(args.rules.as_deref(), args.input[0].parent())?;
        let m = crate::rules::rules_for_lib(&r, "native", &stem);
        let feats = crate::rules::feature_overrides(&m);
        if feats.get("strings").map(|v| v == "off").unwrap_or(false) {
            println!("  [i] strategy rules: string encryption disabled for image '{}'", stem);
        } else {
            let keep: std::collections::HashSet<String> = crate::rules::keep_strings(&m).into_iter().collect();
            let ps_res = native_shield::protect_strings(&mut pe, args.stealth, &keep)?;
            ps_ranges = ps_res.ranges;
        }
    }
    let at_dll_skip = {
        let o = pe.pe_header_offset + 22;
        args.anti_tamper && o + 2 <= pe.data.len()
            && (u16::from_le_bytes([pe.data[o], pe.data[o + 1]]) & 0x2000) != 0
            && fcrypt.is_some()
    };
    if at_dll_skip {
        println!("  [i] anti-tamper skipped: native DLL with code/function encryption (the self-hash + runtime-decryptor stub pair faults on DLL unload; encryption stays active)");
    }
    // run list shared between the anti-tamper skip registration and the
    // native-junk fill below (both sides must agree byte for byte)
    let mut njunk_runs: Vec<(u32, u32)> = Vec::new();
    if args.anti_tamper && !at_dll_skip {
        anyhow::ensure!(native_is_64bit(&pe),
            "anti-tamper requires an x86-64 image (PE32+ with Machine=AMD64; its stub is x64 assembly)");
        // TLS-decryptor images: hash the pre-entry preimage (decrypted), then
        // restore the ciphertext - the runtime sees plaintext at the check.
        let preimage = matches!(&fcrypt, Some(fc) if fc.tls_decryptor);
        if preimage {
            if let Some(fc) = &fcrypt {
                native_shield::fcrypt_apply(&mut pe, fc);
            }
            println!("  [*] Anti-tamper self-integrity check (TLS decryptor: hashing pre-entry preimage)...");
        }
        let mut at_skips = ps_ranges;
        at_skips.extend(aphx_scrub.iter().copied());
        // --native-junk fills padding runs after the hash is baked; exclude
        // them (same contract as the single-file path). The SAME list drives
        // the fill below: re-scanning after the ciphertext is restored finds
        // different runs (CC fields inside encrypted bodies disappear), and
        // filled-but-unskipped ranges fail the runtime self-check at TLS time.
        if args.native_junk {
            njunk_runs = native_bitmono::junk_padding_runs(&pe);
            at_skips.extend(njunk_runs.iter().copied());
        }
        native_shield::add_anti_tamper_skips(&mut pe, &at_skips)?;
        if preimage {
            if let Some(fc) = &fcrypt {
                native_shield::fcrypt_apply(&mut pe, fc);
            }
        }
    }

    // Native junk padding (folder path): parity with the single-file hook.
    // Runs overlapping fcrypt-encrypted bodies are skipped (their ciphertext
    // terminators qualify adjacent CC fields as unreachable; junking them
    // corrupts the runtime decrypt window). With anti-tamper active, the fill
    // uses the run list registered above so hash skips and fills agree.
    if args.native_junk {
        let fc_ranges: &[(u32, u32)] = fcrypt.as_ref().map(|f| f.ranges.as_slice()).unwrap_or(&[]);
        let runs: Option<&[(u32, u32)]> = if !njunk_runs.is_empty() { Some(&njunk_runs) } else { None };
        if let Err(e) = native_bitmono::native_junk_padding(&mut pe, fc_ranges, runs) {
            println!("  [!] {}: native junk padding failed: {e}", src.display());
        }
    }

    // Native execution weaving (folder path): same default-on behavior as
    // the single-file hook above (DLLs by default, EXEOBF_NWEAVE to override).
    if args.weave && nweave_default_on(&pe) {
        if args.anti_tamper {
            println!("  [!] native execution weaving: skipped - incompatible with --anti-tamper self-hash (runtime re-encryption changes image bytes)");
        } else {
            let secret: u64 = match &args.seed {
                Some(sv) => weave::schedule::mix64(obf_rng::parse_seed(sv) ^ 0x0EB1_0000_0000_0003),
                None => rand::Rng::gen(&mut rand::thread_rng()),
            };
            let fc_ranges = fcrypt.as_ref().map(|f| f.ranges.as_slice()).unwrap_or(&[]);
            match weave::nstitch::apply(&mut pe, secret, fc_ranges) {
                Ok(s) if s.regions > 0 => println!(
                    "  [\u{2713}] native execution weaving - {} function(s), {} region(s), {} bytes in the keyed channel (vm {})",
                    s.functions, s.regions, s.bytes, s.vm_regions),
                Ok(_) => println!("  [i] native execution weaving - no regions applied"),
                Err(e) => println!("  [!] native execution weaving failed: {e:#}"),
            }
        }
    }

    let pe_offset = pe.pe_header_offset;
    let mut out = pe.write();
    // DOS stub / Rich header (opt-in hardening, same as the single-file path)
    if args.randomize_dos_stub {
        let mut safe_obf = SafeObfuscator::new(std::mem::take(&mut out));
        let _ = safe_obf.randomize_dos_stub().map_err(|e| println!("  [!] DOS stub randomization failed: {e}"));
        out = safe_obf.write();
    }
    if args.scramble_rich_header {
        let mut safe_obf = SafeObfuscator::new(std::mem::take(&mut out));
        let _ = safe_obf.scramble_rich_header().map_err(|e| println!("  [!] Rich header scrambling failed: {e}"));
        out = safe_obf.write();
    }
    if args.modify_timestamps {
        let _ = modify_timestamp(&mut out, pe_offset);
    }
    if args.randomize_sections && !args.no_section_randomization {
        let _ = randomize_section_names(&mut out, pe_offset, args.garbage_section_names);
    }
    // --hwid-lock / --license-key for folder-mode natives
    if args.hwid_lock.is_some() || args.license_key.is_some() {
        match PEFile::parse(std::mem::take(&mut out)) {
            Ok(mut pe2) => {
                if native_is_64bit(&pe2) {
                    let r = (|| -> Result<()> {
                        if let Some(hs) = &args.hwid_lock {
                            let t = hs.trim().trim_start_matches("0x").trim_start_matches("0X");
                            let h = u64::from_str_radix(t, 16)
                                .with_context(|| format!("bad --hwid-lock hex '{hs}'"))?;
                            native_locks::NativeLocks::apply_hwid(&mut pe2, h)?;
                        }
                        if let Some(kp) = &args.license_key {
                            let coff = pe2.pe_header_offset + 4;
                            let ch = u16::from_le_bytes([pe2.data[coff + 18], pe2.data[coff + 19]]);
                            if ch & 0x2000 != 0 {
                                println!("  [i] {}: --license-key skipped (DLL)", src.display());
                            } else {
                                let bytes = fs::read(kp)
                                    .with_context(|| format!("read license key {}", kp.display()))?;
                                let k = sn_sign::parse_snk(&bytes)
                                    .map_err(|e| anyhow::anyhow!("--license-key {}: {e}", kp.display()))?;
                                native_locks::NativeLocks::apply_license(&mut pe2, &k.blob[12..], k.bits / 8)?;
                            }
                        }
                        Ok(())
                    })();
                    if let Err(e) = r { println!("  [!] {}: native lock failed: {e}", src.display()); }
                } else {
                    println!("  [!] {}: --hwid-lock/--license-key skipped (32-bit native; the stubs are x64 assembly)", src.display());
                }
                out = pe2.write();
            }
            Err(e) => println!("  [!] {}: lock re-parse failed: {e}", src.display()),
        }
    }
    // --expire-date for folder-mode natives (same stub as the single-file path)
    if let Some(ds) = &args.expire_date {
        match PEFile::parse(std::mem::take(&mut out)) {
            Ok(mut pe2) => {
                if native_is_64bit(&pe2) {
                    match expiry_lock::expiry_filetime(ds)
                        .and_then(|ft| {
                            let nb = args.not_before.as_deref()
                                .and_then(|d| expiry_lock::expiry_filetime(d).ok())
                                .unwrap_or(0);
                            expiry_lock::ExpiryLock::apply(&mut pe2, ft, nb)
                        }) {
                        Ok(()) => {}
                        Err(e) => println!("  [!] {}: expiry lock failed: {e}", src.display()),
                    }
                } else {
                    println!("  [!] {}: --expire-date skipped (32-bit native; the stub is x64 assembly)", src.display());
                }
                out = pe2.write();
            }
            Err(e) => println!("  [!] {}: expiry re-parse failed: {e}", src.display()),
        }
    }
    if args.add_overlay {
        // same guard as the single-file path: don't shift EOF-relative structures
        if has_trailing_overlay(&out, pe_offset) {
            println!("  [i] {}: existing trailing data - skipping overlay addition", src.display());
        } else {
            add_overlay_data(&mut out, args.overlay_size_kb, args.high_entropy_overlay)?;
        }
    }
    let _ = av_hardening::strip_certificate(&mut out);
    if let Some(wm) = &args.watermark {
        watermark::embed_binary(&mut out, wm);
    }
    let _ = av_hardening::recompute_checksum(&mut out);
    if args.corflags.is_some() || args.subsystem.is_some() {
        let cf = match &args.corflags { Some(s) => Some(parse_num_u32(s)?), None => None };
        let _ = dotnet::apply_pe_overrides(&mut out, cf, args.subsystem);
    }
    // Mark output as processed (same contract as the single-file path): the
    // obf footer drives the re-obfuscation and compress guards. Without it
    // folder-mode outputs slipped past both: re-processing corrupted them,
    // and compressing a self-check-hardened native produced an exe that dies
    // under the in-memory loader (the guard's entire reason to exist).
    if (args.protect_strings || args.encrypt_strings || args.encrypt_functions
        || args.encrypt_resources || args.encrypt_code || args.anti_debug
        || args.anti_tamper || args.advanced_protection || args.stealth
        || args.dotnet_lazy_decrypt)
        && !crate::pe_injector::has_pyinstaller_archive(&out)
    {
        append_obf_footer(&mut out);
    }
    fs::write(dst, &out)
        .with_context(|| format!("failed to write native output: {dst:?}"))?;
    println!("  [✓] {} -> {} ({} bytes)", src.display(), dst.display(), out.len());
    Ok(())
}

/// Multi-file mode: `-i file1 file2 ... -o outdir`. The listed managed
/// assemblies are obfuscated together with cross-assembly-consistent renaming
/// (the listed set is the consistency scope); native PEs get export/import-
/// safe hardening; anything that is not a PE is copied through untouched.
fn run_multi_mode(args: &Args) -> Result<()> {
    println!("🔒 Advanced Windows PE Executable Obfuscator — multi-file mode");
    println!("================================================================");
    println!();
    println!("Inputs ({}):", args.input.len());
    for p in &args.input {
        println!("  • {:?}", p);
    }
    println!("Output: {:?}", args.output);
    println!();

    for p in &args.input {
        if p.is_dir() {
            anyhow::bail!("{:?} is a folder - pass a single folder to -i for folder mode, or files only for multi-file mode", p);
        }
    }
    fs::create_dir_all(&args.output)?;

    // Classify every input: managed assembly, native PE, or passthrough.
    let mut natives: Vec<PathBuf> = Vec::new();
    let mut others: Vec<PathBuf> = Vec::new();
    let mut images: Vec<dotnet::AssemblyImage> = Vec::new();
    for p in &args.input {
        let data = fs::read(p)
            .with_context(|| format!("failed to read input: {p:?}"))?;
        if advanced_obfuscator::PEFile::parse(data).is_err() {
            others.push(p.clone());
            continue;
        }
        match dotnet::AssemblyImage::load(p)? {

            Some(img) => images.push(img),

            None => {

                // .NET apphost stubs (net5+ exe launchers) embed a SHA-256

                // binding over their own bytes: ANY modification invalidates

                // the launcher, so they are copied through untouched.

                let raw = fs::read(p)?;

                if dotnet::is_apphost(&raw) {

                    println!("  [i] {}: .NET apphost launcher - copied through untouched (its embedded self-hash rejects any byte change; obfuscate the accompanying .dll instead)",

                        p.file_name().map(|x| x.to_string_lossy()).unwrap_or_default());

                    others.push(p.clone());

                } else {

                    natives.push(p.clone());

                }

            }

        }

    }

    if !images.is_empty() {
        warn_unsupported_for_dotnet(args);
        // Same de-sign treatment as folder mode: a strong-named input can
        // only be obfuscated once unsigned. Only safe because every
        // referencing assembly is in this same input set.
        let mut skipped_obf: Vec<String> = Vec::new();
    images.retain(|img| {
        if dotnet::is_already_obfuscated(&img.pe) {
            skipped_obf.push(img.asm_name.clone());
            false
        } else { true }
    });
    for s in &skipped_obf {
        println!("  [!] skipping {}: already obfuscated by exe_obfuscator - re-obfuscation corrupts encrypted ranges; start from the original assembly", s);
    }
    if !skipped_obf.is_empty() { println!(); }
    // Strong-named assemblies whose key cannot be re-keyed to the tool key
    // cannot be modified without invalidating their signature (no valid
    // re-sign possible): runtime Load/LoadFrom then fails strong-name
    // validation (observed: System.Data.SQLite in the RateBomber folder).
    {
        let mut i = 0;
        while i < images.len() {
            if dotnet::strong_named_unrekeyable(&images[i]) {
                let img = images.remove(i);
                println!("  [i] {}: strong-named with a non-reusable key - copied through untouched", img_name(&img));
                if let Some(hint) = &img.path_hint {
                    let _ = std::fs::copy(hint, args.output.join(std::path::Path::new(hint).file_name().unwrap_or(std::ffi::OsStr::new("passthrough"))));
                }
            } else {
                i += 1;
            }
        }
    }
    let designed = dotnet::design_batch(&mut images);
        if !designed.is_empty() {
            println!("[*] De-signed {} strong-named assembly(ies) for obfuscation: {}", designed.len(), designed.join(", "));
            println!("    (in-batch AssemblyRefs re-pointed; references from OUTSIDE this set will fail to bind)");
            println!();
        }
        println!("📦 Managed assemblies ({}):", images.len());
        for img in &images {
            println!("  • {} (assembly \"{}\")", img_name(img), img.asm_name);
        }
        println!();

        // Cross-assembly-consistent identifier renaming.
        if args.no_dotnet_rename {
            println!("⏭  Identifier renaming disabled (--no-dotnet-rename)");
            println!();
        } else {
            println!("[*] Computing cross-assembly-consistent renames...");
            let all_rules2 = crate::rules::load_rules(args.rules.as_deref(), Some(&args.input[0]))?;
            dotnet::set_unicode_names(args.dotnet_unicode_names);
        dotnet::set_flatten_namespaces(args.dotnet_flatten_namespaces);
        dotnet::set_reuse_names(args.dotnet_reuse_names);
        dotnet::set_rename_prefix(args.dotnet_rename_prefix.as_deref().unwrap_or(""));
            let (stats, rename_maps) = dotnet::rename_consistent(&mut images, args.dotnet_rename_params, &[], &all_rules2);
        {
            let merged: Vec<dotnet::RenameMap> = vec![rename_maps.iter().flatten().cloned().collect()];
            for img in images.iter_mut() {
                let n = dotnet::rewrite_baml_resources(&mut img.pe, &merged);
                if n > 0 { println!("  [✓] {}: {} WPF BAML identifier(s) rewritten", img_name(img), n); }
            }
        }
            write_rename_maps(&images, &rename_maps, &args.output);
            println!();
            println!("  [✓] .NET metadata obfuscation:");
            for (img, s) in images.iter().zip(stats.iter()) {
                println!(
                    "      {}: types={} methods={} fields={} params={} props={} events={} genparams={} resources={}",
                    img_name(img), s.types, s.methods, s.fields, s.params, s.properties, s.events, s.generic_params, s.resources
                );
            }
            println!();
        }

        // Per-assembly IL rewriting (control-flow obfuscation + constant encoding).
        let pdb_remap_on = pdb_remap_eligible(args);
        let mut dbg_maps: Vec<Vec<dotnet::IlDebugMap>> = vec![Vec::new(); images.len()];
        if !args.no_dotnet_cflow || !args.no_dotnet_consts {
            println!("[*] .NET: rewriting IL (control flow + constants)...");
            for (ii, img) in images.iter_mut().enumerate() {
                let mut maps: Vec<dotnet::IlDebugMap> = Vec::new();
                let pass: Option<&mut Vec<dotnet::IlDebugMap>> = if pdb_remap_on { Some(&mut maps) } else { None };
                if args.dotnet_encrypt_typeof {
                    match dotnet::encrypt_typeof(&mut img.pe) {
                        Ok(n) if n > 0 => println!("  [\u{2713}] {}: typeof() hidden at {n} call site(s)", img_name(img)),
                        Ok(_) => {}
                        Err(e) => println!("  [!] {}: typeof encryption skipped: {e:#}", img_name(img)),
                    }
                if args.dotnet_consts_array && !args.no_consts_array {
                    match dotnet::protect_constants(&mut img.pe) {
                        Ok(n) if n > 0 => println!("  [\u{2713}] constants/strings moved to getters at {n} site(s)"),
                        Ok(_) => {}
                        Err(e) => println!("  [!] constants protection skipped: {e:#}"),
                    }
                }
                }
                let r = dotnet::obfuscate_il(&mut img.pe, !args.no_dotnet_cflow, !args.no_dotnet_consts, !args.no_dotnet_cflow, args.dotnet_flatten, args.dotnet_junk_scale, args.dotnet_poison, pass);
                dbg_maps[ii] = maps;
                match r {
                    Ok(s) if s.rewritten > 0 => println!(
                        "  [✓] {}: rewrote {} method bodies ({} inverted, {} constants, {} junk)",
                        img_name(img), s.rewritten, s.inverted, s.consts, s.junk
                    ),
                    Ok(_) => {}
                    Err(e) => println!("  [!] {}: IL rewriting failed: {e}", img_name(img)),
                }
            }
            println!();
        }

        // Per-assembly user-string encryption (--encrypt-strings / --protect-strings).
        if (args.encrypt_strings || args.protect_strings || args.hide_alloc_callstack || args.low_entropy_strings) && !args.no_encrypt_strings {
            println!("[*] .NET: encrypting user strings (runtime-decrypted via injected helper)...");
            let mut total = 0;
            for img in &mut images {
                let __kl: std::collections::HashSet<String> = {
                    let r = crate::rules::load_rules(args.rules.as_deref(), Some(&args.input[0]))?;
                    crate::rules::keep_strings(&crate::rules::rules_for_lib(&r, "dotnet", &img.asm_name)).into_iter().collect()
                };
                match dotnet::encrypt_user_strings(&mut img.pe, &__kl, args.hide_alloc_callstack, args.low_entropy_strings) {
                    Ok(c) => {
                        total += c;
                        if c > 0 {
                            println!("  [✓] {}: encrypted {c} user strings", img_name(img));
                        }
                    }
                    Err(e) => println!("  [!] {}: user-string encryption failed: {e}", img_name(img)),
                }
            }
            if total == 0 {
                println!("  [~] No .NET user strings found to encrypt");
            }
            println!();
        }

        // Harden + write each managed assembly to the output directory.
        let dn_ad = args.anti_debug;
        let dn_at = args.anti_tamper;
        let dn_ff = args.encrypt_functions;
        let dn_res = args.encrypt_resources;
        if dn_ad || dn_at || dn_res || args.encrypt_functions {
            println!("[*] .NET: injecting module initializers ({} {}{}{})...",
                if dn_ad { "anti-debug" } else { "" }, if dn_at { "anti-tamper" } else { "" },
                if dn_res { "resource-decrypt" } else { "" }, if args.encrypt_functions { "method-decrypt" } else { "" });
        }
        for (i, img) in images.iter_mut().enumerate() {
            let cur_name = img_name(img);
            let file_name = std::path::Path::new(&cur_name)
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("managed input has no file name"))?;
            let out_path = args.output.join(file_name);
            img.path_hint = Some(out_path.display().to_string());
            let in_pdb = PathBuf::from(&cur_name).with_extension("pdb");
            finalize_dotnet_image(img, args, &[])?;
            if pdb_remap_on && !dbg_maps[i].is_empty() {
                regenerate_pdb_for_image(&dbg_maps[i], &in_pdb, &out_path);
            }
        }
        println!();
    }

    // --obfuscate-exports: one plan across the batch's DLLs; each native is
    // patched as a consumer, and DLLs get their own exports renamed.
    let export_plan: Vec<export_obf::ExportRename> = if args.obfuscate_exports && !natives.is_empty() {
        let mut plan = Vec::new();
        for p in &natives {
            if let Ok(data) = fs::read(p) {
                if let Ok(pe) = advanced_obfuscator::PEFile::parse(data) {
                    if let Ok(mut v) = export_obf::plan_for(&pe) { plan.append(&mut v) }
                }
            }
        }
        if !plan.is_empty() {
            println!("[*] Export obfuscation: {} export(s) across the batch", plan.len());
        }
        plan
    } else {
        Vec::new()
    };
    let sibling_dlls: Vec<String> = natives.iter()
        .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .collect();
    for p in &natives {
        let out_path = args.output.join(
            p.file_name().ok_or_else(|| anyhow::anyhow!("native input has no file name: {p:?}"))?);
        if !export_plan.is_empty() {
            if let Ok(data) = fs::read(p) {
                if let Ok(mut pe) = advanced_obfuscator::PEFile::parse(data) {
                    let _ = export_obf::apply_consumer(&mut pe, &export_plan);
                    let is_dll = pe.data[pe.pe_header_offset + 22] & 0x20 != 0;
                    if is_dll {
                        if let Ok(n) = export_obf::apply_dll(&mut pe, &export_plan) {
                            if n > 0 {
                                println!("  [✓] {}: {n} export name(s) obfuscated",
                                    p.file_name().map(|x| x.to_string_lossy()).unwrap_or_default());
                            }
                        }
                    }
                    fs::write(&out_path, pe.write())?;
                }
            }
            // obfuscate the PATCHED copy (obfuscate_native_file reads src)
            obfuscate_native_file(&out_path, &out_path, args, &sibling_dlls)?;
            continue;
        }
        obfuscate_native_file(p, &out_path, args, &sibling_dlls)?;
    }

    for p in &others {
        let out_path = args.output.join(
            p.file_name().ok_or_else(|| anyhow::anyhow!("input has no file name: {p:?}"))?);
        // A .pdb rides along as passthrough data, but symbols are only valid
        // while the sibling PE is byte-identical. Renaming keeps MethodDef
        // rids and IL offsets, so an unchanged PE's PDB stays valid; a
        // transformed PE would leave misleading frames - skip it instead.
        let is_pdb = p.extension().and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("pdb")).unwrap_or(false);
        if is_pdb {
            let mut identical = false;
            for ext in ["exe", "dll"] {
                let pe_in = p.with_extension(ext);
                if pe_in.exists() {
                    let pe_out = args.output.join(
                        pe_in.file_name().unwrap_or(std::ffi::OsStr::new("")));
                    if pe_out.exists() {
                        let a = fs::read(&pe_in).ok().and_then(|d| rsds_guid_age(&d));
                        let b = fs::read(&pe_out).ok().and_then(|d| rsds_guid_age(&d));
                        identical = match (a, b) {
                            (Some(x), Some(y)) => x == y,
                            (None, None) => fs::read(&pe_in).ok() == fs::read(&pe_out).ok(),
                            _ => false,
                        };
                    }
                    break;
                }
            }
            if !identical {
                println!("  [i] {}: PDB skipped (output PE was transformed: symbols would be stale; regenerate from the rename map)", p.display());
                continue;
            }
        }
        fs::copy(p, &out_path)?;
        println!("  [~] {}: not a PE - copied through untouched", p.display());
    }

    println!();
println!("✓ Multi-file obfuscation complete: {} managed, {} native, {} passthrough -> {:?}",
        images.len(), natives.len(), others.len(), args.output);
    Ok(())
}

/// Full recursive copy; collects copied .exe/.dll paths into `candidates`.
fn copy_dir_recursive(src: &std::path::Path, dst: &std::path::Path, candidates: &mut Vec<PathBuf>, pdb_safe: bool, pdb_remap: bool) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&from, &to, candidates, pdb_safe, pdb_remap)?;
        } else if from
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("pdb"))
            .unwrap_or(false)
        {
            if pdb_safe {
                // Deferred: after processing, a kept .pdb is only shipped when
                // its sibling PE survived obfuscation BYTE-IDENTICAL (see the
                // verification pass in run_folder_mode). Copying here would
                // ship stale symbols for native files, which always transform.
            } else if pdb_remap {
                // il-obf is on but only row-preserving transforms run: the
                // Portable PDB is REMAPPED after processing (sequence points
                // and scopes re-pointed at the new IL offsets).
                println!("  [i] deferring {} (debug symbols are remapped after processing)", from.display());
            } else {
                // row-inserting layers (encryption, module-init, lazy) stale
                // the rid-keyed debug tables; misleading frames are worse
                // than none.
                println!("  [i] skipping {} (PDB symbols are stale after obfuscation; regenerate them from the rename map)", from.display());
            }
        } else {
            fs::copy(&from, &to)?;
            if from
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("dll"))
                .unwrap_or(false)
            {
                candidates.push(to);
            }
        }
    }
    Ok(())
}

/// Recursively collect files whose extension matches `ext` (case-insensitive).
fn collect_files_by_ext(dir: &std::path::Path, ext: &str, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if entry.file_type()?.is_dir() {
            collect_files_by_ext(&path, ext, out)?;
        } else if path.extension().and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case(ext)).unwrap_or(false) {
            out.push(path);
        }
    }
    Ok(())
}
/// Read the CodeView (RSDS) GUID+age from a PE's debug directory - the exact
/// key a debugger uses to locate the matching PDB. Doubles as the perfect
/// "does the original .pdb still apply to this image" predicate: rename-only
/// builds preserve it (keep_debug_dir in finalize_dotnet_image), every
/// transform that would stale the symbols strips or invalidates it.
fn rsds_guid_age(data: &[u8]) -> Option<([u8; 16], u32)> {
    let pe_off = data.get(0x3c..0x40)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
        .map(u32::from_le_bytes)? as usize;
    if pe_off + 24 > data.len() { return None }
    let pe = pe_off;
    let nsec = u16::from_le_bytes(data[pe + 6..pe + 8].try_into().ok()?) as usize;
    let optsz = u16::from_le_bytes(data[pe + 20..pe + 22].try_into().ok()?) as usize;
    let opt = pe + 24;
    let magic = u16::from_le_bytes(<[u8; 2]>::try_from(data.get(opt..opt + 2)?).ok()?);
    let dd = opt + if magic == 0x10b { 96 } else if magic == 0x20b { 112 } else { return None };
    let dbg_rva = u32::from_le_bytes(data.get(dd + 6 * 8..dd + 6 * 8 + 4)?.try_into().ok()?) as usize;
    let dbg_sz = u32::from_le_bytes(data.get(dd + 6 * 8 + 4..dd + 6 * 8 + 8)?.try_into().ok()?) as usize;
    if dbg_rva == 0 || dbg_sz == 0 { return None }
    let soff = opt + optsz;
    let mut foff = None;
    for i in 0..nsec {
        let b = soff + i * 40;
        let vs = u32::from_le_bytes(data.get(b + 8..b + 12)?.try_into().ok()?) as usize;
        let va = u32::from_le_bytes(data.get(b + 12..b + 16)?.try_into().ok()?) as usize;
        let rs = u32::from_le_bytes(data.get(b + 16..b + 20)?.try_into().ok()?) as usize;
        let rp = u32::from_le_bytes(data.get(b + 20..b + 24)?.try_into().ok()?) as usize;
        if va <= dbg_rva && dbg_rva < va + vs.max(rs) { foff = Some(rp + (dbg_rva - va)); break }
    }
    let mut off = foff?;
    let end = off + dbg_sz;
    while off + 28 <= data.len() && off + 28 <= end {
        let ty = u32::from_le_bytes(data[off + 12..off + 16].try_into().ok()?);
        let dsz = u32::from_le_bytes(data[off + 16..off + 20].try_into().ok()?) as usize;
        let draw = u32::from_le_bytes(data[off + 20..off + 24].try_into().ok()?) as usize;
        if ty == 2 && dsz >= 24 {
            // verify the RVA maps into the file before trusting PointerToRawData
            let mut raw = None;
            for i in 0..nsec {
                let b = soff + i * 40;
                let vs = u32::from_le_bytes(data.get(b + 8..b + 12)?.try_into().ok()?) as usize;
                let va = u32::from_le_bytes(data.get(b + 12..b + 16)?.try_into().ok()?) as usize;
                let rs = u32::from_le_bytes(data.get(b + 16..b + 20)?.try_into().ok()?) as usize;
                let rp = u32::from_le_bytes(data.get(b + 20..b + 24)?.try_into().ok()?) as usize;
                if va <= draw && draw < va + vs.max(rs) { raw = Some(rp + (draw - va)); break }
            }
            if let Some(r) = raw {
                if r + 24 <= data.len() && &data[r..r + 4] == b"RSDS" {
                    let mut g = [0u8; 16];
                    g.copy_from_slice(&data[r + 4..r + 20]);
                    let age = u32::from_le_bytes(data[r + 20..r + 24].try_into().ok()?);
                    return Some((g, age));
                }
            }
        }
        off += 28;
    }
    None
}

/// Display name helper: the AssemblyImage knows its file via the path it was
/// loaded from; we stash it in `asm_name`-independent storage instead.
fn img_name(img: &dotnet::AssemblyImage) -> String {
    img.path_hint.clone().unwrap_or_else(|| img.asm_name.clone())
}

/// Per-switch audit for managed inputs (.NET single file or folder mode). Each
/// switch was evaluated against what it actually implements: switches that
/// touch native code layout or hook native startup cannot apply to IL/metadata,
/// and each one warns individually when requested. NOTE: --encrypt-strings IS
/// supported for .NET (all #US user strings are XOR-encrypted and decrypted at
/// runtime by an injected helper).
fn warn_unsupported_for_dotnet(args: &Args) {
    // Per-switch audit for managed inputs. Each switch was evaluated against
    // what it actually implements (see src/dotnet.rs and the tool docs):
    // switches that touch native code layout or hook native startup cannot
    // apply to IL/metadata, and each one warns individually when requested.
    // NOTE: --encrypt-strings IS supported for .NET (see the .NET branch of
    // the mode chain below) — every #US user string is encrypted and decrypted
    // at runtime via an injected helper method.
    let unsupported: &[(bool, &str, &str)] = &[
        (args.obfuscate_imports, "--obfuscate-imports",
         "a no-op placeholder even for native inputs, and a managed exe's single mscoree import must stay intact for the CLR to start it"),
        (args.entry_stub_decrypt, "--entry-stub-decrypt",
         "injects a native decryption stub at the entry point, replacing the CLR loader stub"),
        (args.tls_callback_decrypt, "--tls-callback-decrypt",
         "native TLS-callback payload decryption; managed startup has no native TLS callback stage to host it"),
        (args.writable_rdata_decrypt, "--writable-rdata-decrypt",
         "marks native .rdata writable for a decryption stub; .NET user strings live in the #US heap, not .rdata"),
        (args.full_virtualprotect, "--full-virtualprotect",
         "native VirtualProtect-based decryption of .rdata strings; nothing to decrypt in a managed image"),
        (args.debug_vp_only, "--debug-vp-only",
         "native VirtualProtect debug mode"),
        (args.debug_vp_one_string, "--debug-vp-one-string",
         "native VirtualProtect debug mode"),
        (args.test_minimal_stub, "--test-minimal-stub",
         "test-only native entry redirection"),
        (args.test_absolute_stub, "--test-absolute-stub",
         "test-only native entry redirection (also breaks with ASLR)"),
        (args.post_crt_hook, "--post-crt-hook",
         "hooks the native C-runtime startup sequence; managed executables have no CRT init to hook"),
        (args.c_toolchain, "--c-toolchain",
         "only steers native compiler detection for the hooking paths above"),
        // --encrypt-code / --advanced-protection now map to their managed
        // equivalents (see the alias block) and no longer warn here.
    ];
    let mut warned = 0;
    for &(enabled, switch, why) in unsupported {
        if enabled {
            println!("  [!] .NET: {switch} not supported for managed assemblies — {why}");
            warned += 1;
        }
    }
    if args.obfuscate_code && !args.no_obfuscate_code && args.safe_code_threshold != 4 {
        println!("  [!] .NET: --safe-code-threshold has no effect (it only tunes the skipped --obfuscate-code transform)");
        warned += 1;
    }
    if (args.encrypt_strings || args.protect_strings || args.hide_alloc_callstack || args.low_entropy_strings) && !args.no_encrypt_strings {
        println!("  [i] .NET: --encrypt-strings / --protect-strings XOR-encrypt every #US user string; an injected helper decrypts each one at the ldstr site at runtime");
    }
    if warned > 0 || (args.encrypt_strings && !args.no_encrypt_strings) {
        println!();
    }

}

fn modify_timestamp(exe_data: &mut [u8], pe_offset: usize) -> Result<()> {
    let timestamp_offset = pe_offset + 4 + 4; // PE signature + Machine field

    if timestamp_offset + 4 > exe_data.len() {
        anyhow::bail!("Invalid PE structure");
    }

    // Pick a plausible build date in the RECENT PAST (never future). A timestamp that
    // disagrees with the file's version resource/debug info — or sits in the future —
    // is an easy heuristic flag. In --seed mode the range base is FIXED so the
    // chosen timestamp is reproducible.
    let now = if crate::obf_rng::is_seeded() {
        1_700_000_000u32
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(1_700_000_000)
    };
    let min = now.saturating_sub(400 * 24 * 3600); // ~13 months back
    let span = now.saturating_sub(min).max(1);

    let mut rng = crate::obf_rng::rng();
    let random_timestamp: u32 = min + rng.gen_range(0..span);

    exe_data[timestamp_offset..timestamp_offset + 4]
        .copy_from_slice(&random_timestamp.to_le_bytes());

    println!("  [✓] Modified PE timestamp");
    Ok(())
}

fn section_name_bytes(name: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let bytes = name.as_bytes();
    let n = bytes.len().min(8);
    out[..n].copy_from_slice(&bytes[..n]);
    out
}

/// Sections the OS loader, exception dispatcher, resource manager, or plugin
/// frameworks locate by exact name - never rename these (notably Dart AOT's
/// `snapshot` and Qt's `.qtmetad`, plus DWARF `.debug*`/`.zdebug*`).
fn is_semantic_section_name(name: &str) -> bool {
    matches!(name,
        "snapshot" | ".qtmetad" | ".pdata" | ".xdata" | ".rsrc" | ".reloc"
        | ".edata" | ".idata" | ".tls" | ".CRT" | ".bss")
        || name.starts_with(".debug") || name.starts_with(".zdebug")
}

/// Plausible per-permission name pools (MSVC/COFF conventions). Injected stub
/// names (.aphx/.fcry/.nspx/.atp/injimp) used to fall through to a generic
/// [".text", ".data", ".rdata"] pool regardless of permissions, producing
/// executable `.data` sections, writable `.text` sections, and duplicate
/// names - all classic static-ML packer signals. Choose strictly by section
/// flags and never emit two sections with the same name.
fn plausible_section_name(
    original: &[u8; 8],
    characteristics: u32,
    index: usize,
    used: &mut std::collections::HashSet<[u8; 8]>,
) -> [u8; 8] {
    let name = std::str::from_utf8(original).unwrap_or("").trim_end_matches('\0');
    let exec = characteristics & 0x2000_0000 != 0;
    let write = characteristics & 0x8000_0000 != 0;
    let pool: &[&str] = if exec {
        &[".text", ".text$mn", ".text$x", ".code", "CODE", ".text$di", ".init", ".text$yp", ".text$zz"]
    } else if write {
        &[".data", ".data$rs", "DATA", ".data$r", ".data$1", ".data$2", ".data$3", ".data$4", ".data$5"]
    } else {
        &[".rdata", ".rodata", ".rdata$dbg", "rdata", ".rdata$r", ".rodata$1", ".rodata$2", ".rodata$3"]
    };
    let original_bytes = section_name_bytes(name);
    if !name.is_empty() && pool.contains(&name) && !used.contains(&original_bytes) {
        used.insert(original_bytes);
        return original_bytes;
    }
    let start = index % pool.len();
    for k in 0..pool.len() {
        let cand = section_name_bytes(pool[(start + k) % pool.len()]);
        if used.insert(cand) {
            return cand;
        }
    }
    for n in 0..0x10000u32 {
        let cand = section_name_bytes(&format!("SEC{n:04X}"));
        if used.insert(cand) {
            return cand;
        }
    }
    original_bytes
}

fn randomize_section_names(exe_data: &mut [u8], pe_offset: usize, garbage: bool) -> Result<()> {
    // COFF header is at PE_offset + 4 (after "PE\0\0")
    let coff_offset = pe_offset + 4;

    if coff_offset + 20 > exe_data.len() {
        anyhow::bail!("Invalid COFF header");
    }

    let number_of_sections =
        u16::from_le_bytes([exe_data[coff_offset + 2], exe_data[coff_offset + 3]]);
    let size_of_optional_header =
        u16::from_le_bytes([exe_data[coff_offset + 16], exe_data[coff_offset + 17]]);

    // Section headers start after COFF header (20 bytes) + optional header
    let section_table_offset = coff_offset + 20 + size_of_optional_header as usize;

    let mut rng = crate::obf_rng::rng();
    let mut used: std::collections::HashSet<[u8; 8]> = std::collections::HashSet::new();
    for i in 0..number_of_sections {
        let off = section_table_offset + (i as usize * 40);
        if off + 40 > exe_data.len() { break; }
        let orig: [u8; 8] = exe_data[off..off + 8].try_into().unwrap();
        let name = String::from_utf8_lossy(&orig);
        let trimmed = name.trim_end_matches('\x00');
        if is_semantic_section_name(trimmed) || (garbage && trimmed == "snapshot") {
            used.insert(orig);
        }
    }

    for i in 0..number_of_sections {
        let section_offset = section_table_offset + (i as usize * 40);

        if section_offset + 40 > exe_data.len() {
            break;
        }

        let original: [u8; 8] = exe_data[section_offset..section_offset + 8].try_into().unwrap();
        let characteristics = u32::from_le_bytes(
            exe_data[section_offset + 36..section_offset + 40].try_into().unwrap());
        let name_str = String::from_utf8_lossy(&original);
        let trimmed = name_str.trim_end_matches('\x00');

        if is_semantic_section_name(trimmed) {
            continue;
        }

        let new_name = if garbage {
            if trimmed == "snapshot" { continue; }
            let mut candidate = [0u8; 8];
            for _ in 0..64 {
                candidate = [0u8; 8];
                for byte in &mut candidate[0..7] {
                    *byte = rng.gen_range(b'A'..=b'Z');
                }
                if used.insert(candidate) { break; }
            }
            candidate
        } else {
            plausible_section_name(&original, characteristics, i as usize, &mut used)
        };

        exe_data[section_offset..section_offset + 8].copy_from_slice(&new_name);

        let out_str = std::str::from_utf8(&new_name).unwrap_or("????").trim_end_matches('\0');
        println!("  [✓] Renamed section {} to: {}", i, out_str);
    }

    Ok(())
}

fn add_overlay_data(exe_data: &mut Vec<u8>, size_kb: usize, high_entropy: bool) -> Result<()> {
    let overlay_size = size_kb * 1024;
    let mut rng = crate::obf_rng::rng();

    let overlay = if high_entropy {
        // Near-random overlay — classic packer/malware marker, avoid unless asked for
        let mut overlay = vec![0u8; overlay_size];
        rng.fill(&mut overlay[..]);
        for chunk in overlay.chunks_mut(256) {
            if rng.gen_bool(0.3) {
                chunk.fill(0);
            } else if rng.gen_bool(0.2) {
                let pattern: u8 = rng.gen();
                chunk.fill(pattern);
            }
        }
        overlay
    } else {
        // Low-entropy padding: mostly zeros with a few uniform blocks, like the trailing
        // padding of installers. Entropy ~0.3 instead of ~8.0.
        let mut overlay = vec![0u8; overlay_size];
        for chunk in overlay.chunks_mut(1024) {
            let r = rng.gen::<f64>();
            if r < 0.04 {
                chunk.fill(0x20); // erased/blank padding
            } else if r < 0.08 {
                chunk.fill(0xFF); // flash-style fill
            }
            // rest stays zero
        }
        overlay
    };

    exe_data.extend_from_slice(&overlay);

    println!("  [✓] Added {} KB of overlay data", size_kb);
    Ok(())
}
