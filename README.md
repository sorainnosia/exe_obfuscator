# 🔒 exe_obfuscator
<img width="300" alt="image" src="https://github.com/user-attachments/assets/15077750-7391-4e8f-a9b8-89acc6f498e5" />

**Windows PE Obfuscator & Compressor** — protect your executable's logic, strings, and
resources from reverse engineering, tampering, and debugging, then optionally pack it
into a single self-contained binary. One tool, two faces: a full command-line interface
and a zero-dependency drag & drop GUI in the same executable.

- **Native x86 / x64** executables and DLLs (Rust, MSVC C/C++, MinGW/GCC)
- **.NET** assemblies (Framework & Core / 5+), including full application folders
- **WebAssembly** modules (`.wasm`): full obfuscation or WZ1 compression
- **Compression** with an in-memory loader — no temp files, no extracted payload on disk

---

## Quick start

```bat
:: Obfuscate (pick your protections)
exe_obfuscator -i app.exe -o app_obf.exe --protect-strings --anti-tamper --anti-debug ^
    --encrypt-functions --encrypt-resources --stealth

:: ...or use a named preset (safe | balanced | strong | max); explicit flags
:: always win over the preset
exe_obfuscator -i app.exe -o app_obf.exe --preset strong

:: Audit what was applied: JSON report (hashes, per-file analysis, watermarks)
exe_obfuscator -i app.exe -o app_obf.exe --preset strong --report build\report.json

:: Compress into ONE self-contained runnable exe
exe_obfuscator -i app.exe -o app_packed.exe -c --single -a lzma -l 9

:: WebAssembly: obfuscate (max protection) or compress (wasm + glue js)
exe_obfuscator -i app.wasm -o app_obf.wasm
exe_obfuscator -i app.wasm -o app_packed.wasm -c --single

:: Or just run it with no arguments for the GUI
exe_obfuscator
```

---

## Supported executable types

| Type | Architectures | Obfuscate | Compress | Notes |
|---|---|:---:|:---:|---|
| Rust binaries | x64, x86 | ✓ | ✓ | Entry-stub string decryption (post-CRT hooking auto-fallback) |
| MSVC C/C++ | x64, x86 | ✓ | ✓ | Post-CRT hooking available for string decryption |
| MinGW / GCC | x64, x86 | ✓ | ✓ | Section-based string decryption |
| .NET (Framework, Core, 5–8+) | AnyCPU / per-arch | ✓ | ✓ | IL-level transforms + metadata renaming |
| .NET app folders | — | ✓ | — | Cross-assembly-consistent renaming of every DLL/EXE in the folder |
| Native DLLs | x64, x86 | ✓ | ✓ | Exports and public names are preserved |
| .NET apphost launchers | — | ✓ | — | Hardened in place; still locate the managed entry assembly |
| WebAssembly (`.wasm`) | wasm32 | ✓ | ✓ | Routed automatically by extension — see below |
| JavaScript / TypeScript (`.js`/`.mjs`/`.cjs`/`.ts`/`.mts`/`.cts`/`.jsx`/`.tsx`) | any JS runtime | ✓ | — | javascript-obfuscator logic ported to Rust (SWC) — see below |
| HTML / HTA / CSS (`.html`/`.htm`/`.hta`/`.css`) | any browser | ✓ | — | Cross-file shared class/id rename plan; `.hta` routes to the markup pipeline; inline `<script>` blocks are obfuscated too — see below |

## JavaScript / TypeScript (`.js` `.mjs` `.cjs` `.ts` `.mts` `.cts` `.jsx` `.tsx`)

A single input with a JS/TS extension routes to the SWC-based pipeline — a Rust port
of the widely used **javascript-obfuscator** transforms. TypeScript is parsed directly
(SWC `strip` removes type syntax); the output is one `.js` file, except `.mjs`/`.cjs`
inputs keep their extension (it decides how the runtime loads the file). No Node.js
is needed for obfuscation; run the result in any JS runtime.

Fixes applied on top of raw SWC behavior: string literals whose escapes produce
astral characters (`"\uD83D\uDE00 …"`) are re-cooked before entering the string array
(SWC leaves their value raw); TS `namespace` IIFEs are re-parenthesized (`strip`
emits them as bare function-expression statements, and `N || N = {}` with an
unparenthesized assignment operand — both unparseable); `'use strict'` directives
are never flattened into switch cases; the anti-debug `setInterval` is `unref`'d
when the host supports it so CLI scripts can still exit.

With the functions/code layer (`--encrypt-functions` / `--obfuscate-code` /
`--max-protection`) the pipeline also applies **function virtualization**
(pure-arithmetic leaf functions — single `return` over ≤3 parameters and
integer literals with `+ - * / % & | ^ << >> >>> - ~ !` — compile to
XOR-keyed postfix bytecode run by an injected interpreter; the expression
never exists as JS again; `--no-vm` opts out) and **property-name hiding**
(`obj.prop` accesses and object-literal keys become computed string accesses
whose names ride the encoded string array; `super.x`, private `#x` and
keep-listed names stay dot-form).

| Mode | Command | Output |
|---|---|---|
| **Default** (javascript-obfuscator `default` preset) | `exe_obfuscator -i app.js -o app_obf.js` | string array + rotate + local rename (hex) + compact |
| **Strings layer** | `… --protect-strings` | string array with base64 encoding + runtime rotate |
| **Functions layer** | `… --encrypt-functions` | control-flow flattening + dead code injection + numbers-to-expressions (`--obfuscate-code` maps to the same transform). Flattening runs BEFORE string-array encryption: the flow is restructured first, the encryption lands on top |
| **Anti layer** | `… --anti-debug` | devtools canary arms a `debugger;` interval, plus a **timing trap**: a debugger pause on the mid-snippet `debugger;` blows the wall-clock delta budget and parks the page in a tight `debugger;` loop (a no-op in normal runs — the delta cannot exceed the threshold without a pause) |
| **Resource layer** | `… --encrypt-resources` | long string literals become an XOR+base64 self-decrypting expression (TextDecoder), evaluated at first use |
| **Anti-tamper** | `… --anti-tamper` | SHA-256 of the file body embedded in a trailing marker line; a startup checker re-hashes the body (node-only, `require`-guarded + try/catch so browsers no-op) and exits on any byte-level edit. Also works with `-c`: the minified/bundled output carries the same checker |
| **Max protection** | `… --max-protection` | everything, with RC4 string encoding |

With **no** layer switch given, the `default` preset applies (mirroring javascript-
obfuscator). Globals (`console`, `JSON`, …) and top-level names are preserved
(`renameGlobals: false`); only locals are renamed, and `'use strict'` directives are
never moved into the string array.

**Minify & bundle** (`-c` on JS/TS inputs — terser-compatible logic via
`swc_ecma_minifier`, the Rust implementation of the widely used `terser` minifier):

| Mode | Command | Output |
|---|---|---|
| **Minify** | `exe_obfuscator -i app.js -o app.min.js -c` | terser defaults: compress + mangle, one `.js` (51% on typical glue code) |
| **Bundle** | `exe_obfuscator -i lib.js util.ts main.js -o bundle.js -c` | inputs concatenated in order into one program, intra-bundle imports resolved and dropped, exports unwrapped, then minified once (top-level mangling on, since a bundle is a closed whole) |

Bundles support named imports (incl. `x as y`, scope-shadowing safe via syntax-context
keyed renaming), **default exports/imports** (rewritten to `<stem>_default` aliases),
and TypeScript inputs; namespace imports and default-export mismatches are reported as
errors, and imports of files outside the bundle set are preserved (output stays ESM).
Plain-script bundles (no ESM syntax) also **rename top-level bindings that more than
one file declares** (`name$<idx>` per file) before the merge — two files that both
declare `function who` keep their own instead of colliding in the merged program,
while a name declared once (e.g. a `var` shared between files) is left untouched.
A post-minify pass re-parenthesizes assignments/sequences that the minifier can emit
bare in operator positions, and every minify output is **re-parsed before being
written** — with an automatic fallback ladder (mangle-only, then no-op) so a minifier
bug can never produce broken output.

Caveats (shared with javascript-obfuscator / terser): code that depends on
`function.toString()` text, direct `eval()` of strings referencing local variables, and
`with` blocks defeat any renamer — exclude such code from obfuscation.

Stress-tested (`_stest/stress/run_stress.sh`): a 18-case edge battery (directives,
labels, getters/setters, generators/async, private fields, static blocks, optional
chaining, destructuring defaults, ASI hazards, hoisting, BigInt, tagged templates,
`new.target`, sparse arrays) diffed behaviorally across all 6 obfuscation variants,
plus lodash (544 KB), acorn (231 KB), terser itself (1 MB, pre-minified), a 20 KB
TypeScript source, and a real lodash-es multi-file bundle — all byte-identical or
valid.

A second harness (`_stest/jsstress/run_js_stress.sh`, 137 checks) adds 12 more hand-written edge
files (regex-vs-division, template/tagged literals, ASI traps, classes with private
fields/static blocks, modern operators, strict-mode flattening, ES modules, TS
namespaces/enums/overloads), 8 real-world CDN libraries (underscore, esprima, acorn,
lz-string, prism, vue, javascript-obfuscator's own 1.4 MB bundle, terser syntax-only)
probed behaviorally after obfuscation, and a minify→obfuscate double-pass — every
case diffed original-vs-obfuscated across all 6 variants.

---

## WebAssembly (`.wasm`)

A single input whose extension is `.wasm` routes to the integrated WASM pipeline
(ported from the wasm_obfuscator project); PE switches are ignored on this path.

| Mode | Command | Output |
|---|---|---|
| **Obfuscation** | `exe_obfuscator -i app.wasm -o app_obf.wasm` | ONE `.wasm`, full `--max-protection` layer set: string encryption, multi-layer string encryption, code obfuscation, advanced code obfuscation (opaque predicates, arithmetic transforms), anti-debugging, runtime integrity check, 10 bogus functions, intensity 10 |
| **Compression** | `exe_obfuscator -i app.wasm -o app_packed.wasm -c --single` | TWO files in the output folder: a self-contained `.wasm` (loader + WZ1-compressed payload in a custom section, round-trip verified byte-exact) and a glue `.js` that decompresses and instantiates the original module with one call. The container ends with an FNV-1a-64 trailer over the original module — the loader traps (`unreachable`) on a tampered payload instead of instantiating edited bytes |

With **no** layer switch given, wasm obfuscation always applies the full max-protection
set. Passing any layer switch applies exactly the requested layers — the GUI checkboxes
therefore control wasm protection the same way as for PE files:

| Switch | WASM layer |
|---|---|
| `--protect-strings` / `--encrypt-strings` | Data-segment encryption + multi-layer wrapping (`--no-encrypt-strings` opts out) |
| `--encrypt-resources` | Data-segment encryption (wasm data segments hold both strings and embedded resources, so the two share the layer) |
| `--encrypt-functions` | Function-body obfuscation: code + advanced-code layers, 10 bogus functions (`--obfuscate-code` maps to the same layer) |
| `--anti-debug` | Anti-debug canary: a timing loop that must run to completion or the module traps — patching out the check trips it |
| `--anti-tamper` | Runtime integrity check: every active data segment is hashed at obfuscation time and re-hashed at start (after decryption); any patched byte traps the module |

The function layer additionally applies **constant encoding** (i32/i64 constants
split into xor pairs, add↔sub negation swaps, mul-by-power-of-two → shl),
**local padding** (unused locals hide the real local count), **variable
encryption** (defined mutable non-exported i32/i64 globals and, per function,
selected locals stay XOR-keyed at rest — every `global.get/set` and
`local.get/set/tee` is wrapped so plaintext exists only transiently on the
value stack; exported globals stay plaintext for the host), and **VM
virtualization**: straight-line i32 arithmetic leaf functions (≤3 params,
const/local/arith whitelist) compile to per-function-keyed 4-byte-cell
bytecode executed by an injected br_table-dispatch stack interpreter — the
original expression never exists as wasm code again. `--no-vm` opts out;
imported/shared/64-bit memories disable the layer safely.

Anti-tamper notes: the check covers linear-memory content (strings, resources, static
data) — wasm cannot introspect its own code from inside the sandbox, so code-level
tampering is deterred by the obfuscation layers instead. Modules without a memory or
without active data segments report `integrity checks skipped` rather than emitting a
broken binary.

Re-encoding correctness: function bodies are re-emitted through wasm-encoder's
`RoundtripReencoder` (every operator — SIMD, atomics, tail calls, saturating
truncations, multi-value, reference types — survives verbatim; the previous
hand-written opcode table replaced unlisted operators with `Nop`, breaking
validation and behavior), and exception-handling **tag sections** pass through
(tag order follows the canonical Memory → Tag → Global placement). Validated
against hand-built edge modules (passive data, `memory.init`, funcref tables,
exceptions, tail calls, SIMD, multi-memory, sign-extension, deep call graphs)
plus real-world binaries: Blazor `dotnet.wasm` (legacy and .NET 11
`dotnet.native.wasm`), Blazor app/framework assemblies, Go `js/wasm` output,
Rust wasm-bindgen, and Emscripten (sql.js) — all re-validate and instantiate
after obfuscation (`_stest/wasmstress/run_wasm_stress.sh`).

---

## Python (`.py` / `.pyc`)

Python routes to a dedicated pipeline, mirroring the other script types:

| Input | Transforms | Output |
|---|---|---|
| **`.py` source** | string literals -> `bytes([...]).decode()` / `''.join(map(chr,[...]))` (f-strings/raw/docstrings/kept-literals stay); int/float -> arithmetic equivalents; unreachable `if False:` junk; opt-in identifier renaming (safety gate: disabled automatically when `exec`/`eval`/`globals`/`getattr`/`__dict__` appear; never renames builtins, dunders, module names, attributes, keyword args, or names referenced in f-strings); `--anti-debug` prepends a `sys.gettrace()` guard (after any shebang); `--encrypt-resources` wraps long string literals as a `zlib`+base64 self-decrypting expression; `--anti-tamper` embeds a SHA-256 of the body (trailing `#__AT_…` marker line) plus a startup checker — any byte-level edit exits 1 | one `.py`, re-tokenized as a self-check before writing |
| **`.pyc` bytecode** | the marshal stream is walked (CPython 3.10-3.13 layouts, `FLAG_REF` semantics, `REF` dedup, per-version code-object fields), string consts are counted, and the whole payload is stream-XOR encrypted; the wrapper verifies an embedded FNV-1a-64 of the decrypted stream and exits 1 on any edit | one self-decrypting `.py` wrapper (zlib+base64 blob; run with the SAME python version); hash-based pyc refused |

**Multi-file** (several `.py` obfuscated together): `-i a.py b.py -o outdir [layers]` writes a
folder where ONE cross-file rename plan applies to every file - a name maps to the same `_0x…`
in all of them, so `from module import name` keeps resolving (module names themselves are never
renamed). Defined names and the safety exclusions (attributes, f-string refs, the exec/eval gate)
are unioned across the set; the gate disables renaming for the whole set if any file triggers it.

**Minify & bundle** (`-c` on Python inputs, mirroring the JS/TS minify path): comments dropped
(shebang kept), blank lines removed, whitespace squeezed, one-space indentation, non-docstring
orphan string statements removed; every output is re-lexed and compared token-for-token before
being written. Multiple `.py` inputs concatenate in order into one minified bundle (sequential
execution); with layer switches the files are obfuscated FIRST (same cross-file rename plan) and
the obfuscated result is bundled. A bundle that imports another file being bundled is refused
with guidance (concatenation cannot resolve cross-file imports - use folder mode); a `.pyc`
input yields a minified self-decrypting wrapper. Dragging `.py` files onto the GUI's compression
region runs this path automatically.

Strategy rules: `programType: "python"` / `"pyc"`, `libraryKind: "script"`; `keep_literals` strings
stay plaintext. Stress-tested in `_stest/pytest/run_py.sh` (56 checks, incl. anti-tamper clean/flip/shebang/folder cases and the pyc wrapper integrity check): general scripts x 4
variants, 3 pyc round-trips, minify + 2-file bundle, and a transformer/ML corpus -
a dependency-free mini-GPT (attention/softmax/layernorm, dataclasses, type hints),
karpathy's nanoGPT driven through a real torch CPU forward pass (obfuscated and minified
outputs produce bit-identical logits/loss), nanoGPT/picoGPT as import corpus (renamed
modules expose consistently-renamed classes - public API renaming is by design, keep
names via rules for import-stable libraries), and import-and-instantiate checks.
PyInstaller-produced exes are native PEs and follow the native pipeline.

One lexer subtlety: exponent literals (`1e-5`, `2.5E+3`) are single tokens - the sign
after `e` only extends the number when a digit follows.

## Script obfuscation (`.bat` / `.cmd` / `.ps1` / `.psm1`)

Batch and PowerShell scripts obfuscate through semantics-preserving line/token
transforms (differential-test by running original vs obfuscated):

| Transform | Batch | PowerShell |
|---|---|---|
| Variable renaming | `set`/`set /a`/`set /p` definitions, `%VAR%`/`!VAR!`/`%%loop` refs, `%VAR:~0,3%` / `%VAR:a=b%` substring-replacement modifier refs, `%%~nX` loop-modifier forms, `if defined`, `set NAME` print form, `for /f` subcommands | `$var` tokens (scoped/automatic/`$_`/member-access untouched; class bodies skipped; `$var` inside `"..."` and `@"..."@` here-strings renamed) |
| String obfuscation | `--protect-strings`: safe `set "NAME=value"` literals split into concatenated helper variables (multi-line, so no delayed-expansion dependency) | `--protect-strings`: plain literals -> `[char]N+...` chains (single-quoted, and pure double-quoted without `$`/backtick); `@"..."@` / `@'...'@` here-strings preserved verbatim |
| Case randomization | command keywords (never echo text) | Verb-Noun cmdlets + language keywords `function`/`if`/`foreach`/`switch`/`try`/... (case-insensitive language, semantics unchanged) |
| Junk | `rem` lines | `#` comment lines |

Layer switches: `--protect-strings` / `--encrypt-strings` enable the string layer; `--encrypt-functions`
adds case mangling + junk; `--anti-debug` prepends a debugger/ISE check (batch:
debugger process scan; PowerShell: `Debugger.IsAttached` + host check);
`--anti-tamper` embeds a SHA-256 of the body (trailing `rem`/`#` marker line) and a
startup checker that re-hashes and exits on any edit — batch delegates the byte-exact
check to a PowerShell one-liner (certutil would re-encode the file through the console
codepage and break non-ASCII hashes). `--encrypt-resources` folds into the string layer
(scripts have no separate resource segment) on every path - single file, folder, and
mixed; `--no-encrypt-strings` opts out of the string layer everywhere. Strategy rules use `programType: "bat"` / `"ps"`.

**Mixed sets**: `-i a.bat b.ps1 c.py d.js e.ts -o outdir [layers]` obfuscates
batch, PowerShell, Python, AND JS/TS files together in one invocation - each
file goes through its own pipeline with the same switch names (`--protect-
strings`, `--encrypt-functions`, ... map per type); batch files share one
rename plan, python files share one, powershell and js/ts are per-file (only
locals are renamed in JS, so modules stay import-consistent; TS is transpiled
to runnable JS as a side effect). With `-c` every file minifies into the
output folder via its own minifier (a single bundle across different runtimes
would not be runnable).

**Bulk** (several scripts at once): `-i a.bat b.bat c.ps1 -o outdir [layers]`
obfuscates every file into a folder. Batch files share ONE rename plan - a
`set NAME=` in any file maps to the same name everywhere, so `call`-ed scripts
(variables are session-global in cmd) keep working; PowerShell files obfuscate
per-file (separate runspaces share nothing). `-c` minifies (comment/blank-line
stripping; PowerShell block comments `<# #>` and here-strings `@"..."@` are
tracked): several same-kind inputs concatenate into one bundle that runs
sequentially in a single session; mixed batch+PowerShell bundles are refused.
Dragging script files onto either GUI region exercises these paths.

## Strategy rules (standard format)

A declarative JSON format tells the obfuscator HOW to treat specific libraries,
types and strings. Sources merge in order: the **bundled asset**
(`assets/obf-rules.json`, compiled into the binary), then `--rules <path>`, then
`exeobf.rules.json` found in the input folder.

```json
{
  "version": 1,
  "rules": [
    { "programType": "dotnet", "library": "MyApp.Core",
      "strings": ["AES_KEY_LITERAL"],
      "classes": ["MyApp.Dto.*"],
      "strategy": { "rename": "keep", "strings": "keep" } }
  ]
}
```

- `programType`: `dotnet` | `js` | `ts` | `wasm` | `native` | `*`
- `library`: assembly name (.NET), module/file name (js/ts) - `*` matches all
- `strings`: literals kept **plaintext** (never encrypted / never moved into the
  string array); members with these names are also kept from renaming
- `classes`: full type/class names with `*` globs. Listed classes and their
  members keep their names unless `strategy.rename` is `"rename"` (last matching
  rule wins)
- `strategy.strings: "keep"` keeps the class's literals plaintext
- `members`: member-name globs kept from renaming (accumulate) - the bundled
  Unity message-method list is expressed this way, not hardcoded
- `libraryKind`: `assembly` (.NET) | `module` (js/ts/wasm) | `image` (native) -
  disambiguates when `programType` is `*`; library names are `*` globs
- `strategy.features`: STANDARD per-pipeline feature names, value `on`/`off`
  (`keep` == `off`), last matching rule wins per feature:
  dotnet: rename, strings, controlFlow, constants, functions, resources,
  antiDebug, antiTamper; js/ts: rename, strings, controlFlow, deadCode,
  numbers, debugProtection; native: strings, functions, resources, antiDebug,
  antiTamper, debugInfo; wasm: strings, functions, resources, antiDebug,
  antiTamper

**Native PE support.** Native binaries are name-bound through string literals
(kept plaintext via `strings`), exports (`exports` declares keeps as a guard -
imports are loader-bound and never touched), and resources. Feature overrides
apply per image: `features.strings: "off"` skips string encryption for that
exe/dll (e.g. plugin DLLs with string-based configuration).

**Wasm support.** `strings` literals keep their data segments plaintext (the host reads them directly; the runtime deobfuscator skips those segments); `strategy.features` maps onto the wasm layers (strings/functions/resources/antiDebug/antiTamper) with the rule-adjusted state shown on the banner.

Works across pipelines: .NET renaming + #US string encryption, and JS/TS string
arrays + member renaming. The bundled defaults keep MVC `*Controller` /
`*ViewModel` / `*Page` / `*Window` / `*Form` classes and JS directive prologues.

## Multi-variant builds & decoy checks

| Feature | Switch | What it does |
|---|---|---|
| **Multi-variant builds** | `--variants N` | Emits N byte-distinct, behavior-identical builds of the output (per-variant derived seeds — reproducible when `--seed` is given), each carrying its own embedded `variant i/N` watermark retrievable with `--extract-watermark`. A leaked or pirated copy identifies which distributed build it came from. Works for every input type; folder outputs become `<dir>_v1..N` |
| **Decoy license checks** | `--decoy-checks` | Plants fake license validators that misdirect crackers: on .NET, a plausibly-named metadata type (`LicenseValidator`, `ActivationHelper`, …) with valid-IL `ValidateLicense`/`VerifyActivation`/… methods whose bodies gate on length and byte sums and reference fake `#US` failure strings ("Invalid license key.", "License expired.", …) via `ldstr`, so decompilers show them as used; on native PE, an embedded decoy string/code section (ASCII + UTF-16). Patching the decoys changes nothing — the real licensing (if any) lives elsewhere. Combines freely with the real licensing switches and `--max-protection` |

## Presets & reports
Debug symbols (Obfuscar `RegenerateDebugInfo` parity): a Portable PDB ships whenever the transforms keep MethodDef row ids stable. (1) Rename-only builds (every body-rewriting layer off) keep the ORIGINAL PDB - rids and IL offsets are untouched, and the debug directory is preserved so the RSDS GUID keeps the symbols attached. (2) il-obf builds (control flow / constants / junk / flattening - the default) REGENERATE the PDB: the exact old-to-new IL offset map every rewritten body already produces inside the IL encoder is captured, and the PDB's sequence points, local scopes, and hoisted state-machine scopes are re-pointed at the new IL (sequence-point payloads are spliced byte-for-byte; only the offset chain is rebuilt). The PDB id is preserved, so the regenerated file matches the output PE's untouched debug-directory entry. Verified with an independent System.Reflection.Metadata + Mono.Cecil harness: every remapped sequence point lands on a real instruction boundary of the obfuscated body. (3) Row-inserting layers (method-body/resource/string encryption, lazy decrypt, module-initializer layers, embed, anti-*) shift MethodDef rids and stale the rid-keyed debug tables - those builds skip the PDB with a note; use the rename maps to decode production stack traces in the meantime. Native files always transform, so their PDBs are always skipped.


| Switch | Effect |
|---|---|
| `--preset safe` | Code/section obfuscation + timestamps (no runtime stubs) |
| `--preset balanced` | safe + string protection + anti-debug |
| `--preset strong` | balanced + anti-tamper + import hashing + function/resource encryption + call hiding |
| `--preset max` | Same as `--max-protection` |
| `--av-safe` | Experimental low-AV-heuristic profile: keeps in-place RX instruction mutation, plausible section names, timestamps, and pure IL/metadata transforms (.NET flattening, constants/typeof encoding, member shuffle, ref proxies, renaming); disables RWX decryptor stubs, runtime string/code encryption, API hashing, anti-debug/tamper/dump, weaving/VM, decoy/lock stubs, garbage headers, and overlay/bundle packing. Overrides `--max-protection` and `--preset` when combined |
| `--report <file.json>` | Post-run audit: input/output SHA-256 + sizes, managed-PE detection, the input-vs-output section list (injected stub sections are visible evidence), extracted watermarks, the requested layer matrix; folder outputs get per-file entries and PZ1 two-file outputs include the loader half |

Presets only fill layers the caller did not explicitly enable — explicit flags
always win. Unknown preset names are rejected.

---

## Obfuscation features

### Always-on AV-heuristic hardening (default)

| Feature | What it does |
|---|---|
| Plausible section names | Sections are renamed to toolchain-typical names (`.text`, `.rdata`, `.pdata`…) instead of random garbage |
| Timestamp variation | Compilation timestamp randomized to a plausible recent-past date |
| Overlay padding (`--add-overlay`) | Opt-in low-entropy trailer data (like installer tail bytes), size-configurable; off by default because trailing overlays trip static-ML packer heuristics |
| Authenticode strip | Removes the now-invalid certificate table — a modified file advertising a broken signature is a heavy detection flag |
| Checksum recompute | PE checksum refreshed so the output never fails a tamper check |
| DOS stub / Rich header | Left intact by default (randomizing them is an opt-in `--randomize-dos-stub` / `--scramble-rich-header` switch) |
| Protection-section camouflage | *(default)* Injected stub sections are named with toolchain-typical names (`.text$mn`, `.text$x`, `.rdata$r`, `.gfids`…) instead of self-identifying fingerprints like `.adbg`/`.atp`/`.fcry` that AV rules and identifier tools (Detect It Easy, PEiD) key on |

### Native (unmanaged) protections

| Protection | Switch | What it does | Secures against |
|---|---|---|---|
| **Runtime string encryption** | `--protect-strings` | Every referenced *and* unreferenced string is XOR-encrypted; an entry-chain stub decrypts them in memory before any code runs | String harvesting (`strings`), static IoC extraction |
| **Stealth string mode** | `--stealth` | Same protection with a polymorphic stub: random per-build keystream constants, shuffled tables, no new section, synthetic VirtualProtect import — no byte signature survives across builds | Signature-based detection of the protector itself |
| **Anti-debug v2** | `--anti-debug` | PEB `BeingDebugged`, `NtGlobalFlag`, heap `ForceFlags`, RDTSC timing ×2, hardware breakpoint registers DR0–DR3, `IsDebuggerPresent`, CPUID hypervisor vendor, CPU-count (sandbox), **parent-process blacklist** (26 analysis tools, PBI→OpenProcess→image-name FNV-1a hash compare), **anti-instrumentation** (Toolhelp32 loaded-module scan; any module named *frida* — frida-agent/frida-gadget injection — denies, x64+x86), **sleep-acceleration detection** (sandbox time-skip) | Debuggers, memory inspection, dynamic analysis, sandboxes, tool-launched children |
| **Anti-VM & anti-sandbox** | `--anti-vm` | CPUID hypervisor-vendor match (VMware/VBox/KVM/Xen; Hyper-V allowed for Windows VBS), **CPUID timing** (min-of-3 rdtsc around CPUID - stealth hypervisors pay a VM-exit per CPUID; measured 2.7k cycles bare-metal vs the 100k threshold = 37× false-positive margin), **CPU brand-string scan** (QEMU/Bochs/Virtual), sleep-acceleration timing (`GetTickCount` around a real `Sleep` — sandboxes that skip sleeps trip it), core-count < 2 and RAM < 1 GB thresholds, VM-guest process scan (`vmtoolsd`/`vboxservice`/`vboxtray`/`vmwaretray`/`vmwareuser`), guest-service registry keys and virtual driver files. x64 and x86 stubs; DLLs run the checks only on process-attach (no per-thread storm). Opt-in — it denies real users inside VMs, so it is never part of `--max-protection` | Analysis VMs, sandboxes, automated detonation |
| **VM entry virtualization** | `--vm-entry` | The first entry-point instructions are packed into XOR-keyed 16-byte slots of an encrypted dispatch table and executed one at a time through a fetch-decrypt-execute interpreter (the entry prologue never exists as code in the image). Every register and the flags are preserved around each dispatch, stack-modifying prologues are safe, control transfers are position-independent rel32 jumps, and relocation-covered instructions are excluded from the walk. x64 and x86 interpreters; composes with the chaining guard layers | OEP analysis, entry-prologue signatures |
| **Embargo date** | `--not-before YYYY-MM-DD` | The inverse of `--expire-date`: the app refuses to run *before* the date (deliberate crash, KUSER clock, no imports) - embargoed releases, beta schedules, delayed delivery. Combines with `--expire-date` into a validity window; x64 and x86 stubs | Pre-release leakage, early activation |
| **Authenticode-signed compressed exes** | `-c --single --sign-pfx ...` | The PZ1 loaders locate their payload footer relative to the *logical* EOF: when an Authenticode certificate is appended, the loader reads the security directory and slides back over the signer's 8-byte alignment padding to the footer (PZ1S/PZ1B marker probe; the stealth footer validates candidates via the PZ1R magic). Signed compressed exes run correctly - the signature stays intact |
| **Locks on compressed exes** | `-c --single --expire-date/--not-before/--hwid-lock/--trial-*/--anti-debug/--anti-vm/--anti-dump` | The entry-chain guard stubs are applied to the PZ1 loader **before** the payload overlay is appended (the footer is EOF-relative), so a compressed single-file exe can still enforce expiry, embargoes, machine locks, trials and the anti-analysis guards. Payload-encryption layers are reported as ignored (the loader holds no plaintext payload) |
| **Trial locks** | `--trial-runs N --trial-days N` | Usage trials backed by a per-build-random `HKCU\SOFTWARE\<hex>` counter (REG_DWORD runs) and first-run FILETIME stamp (REG_BINARY); registry errors fail open, an exhausted trial exits cleanly. x64 and x86 stubs, .NET module-initializer equivalent | Trial bypass by reinstall, trial-period abuse |
| **Anti-tamper** | `--anti-tamper` | Dual self-hash (FNV-1a-64 + multiply-mix) over the loaded image; constants are computed over the final on-disk bytes and checked before any decryptor runs | Patching, cracked builds, byte-level tampering |
| **Whole-function encryption** | `--encrypt-functions` | Function bodies located via `.pdata` are encrypted; a pre-entry decryptor restores them (entry stub, or TLS callback when callbacks exist). **Pipeline order: the default-on padding flow obfuscation (below) rewrites alignment padding with fake code + opaque predicates FIRST — encryption always lands on already-flow-obfuscated code** | Disassembly, static analysis of core logic |
| **Resource encryption** | `--encrypt-resources` | `RT_RCDATA` resource payloads encrypted and decrypted at runtime. Icons/cursors (types 1/3/12/14), the manifest (24) and version block (16) stay plaintext — Explorer renders the file icon statically | Embedded data extraction (configs, scripts, keys) |
| **Code encryption** | `--encrypt-code` | Executable padding/regions replaced with fake code and encrypted stubs | Linear disassembly, code signature scans |
| **Padding logic obfuscation** | *(default)* | INT3/NOP alignment padding rewritten with fake instructions and opaque predicates | Disassembler desync, signature matching |
| **Metadata stamping** | `--product-name … --manifest` | Version info + manifest embedded *pre-obfuscation* so protection RVAs stay valid | Cheap "modified tool" flagging; brands the output |
| **Advanced protection suite** | `--advanced-protection` | Bundled combination of the above with control-flow hardening | All of the above, one switch |
| **Anti-dump** | `--anti-dump` | VirtualProtects the header page and zeroes the DOS stub + Rich header region in memory at startup (memory-only; the on-disk file is unchanged) - dumps lose the compiler fingerprint. The MZ magic, e_lfanew, COFF, optional header and section table stay intact: `RtlImageNtHeader` validates the MZ signature and its callers (CRT/SEH/stack-walk) run all process lifetime - wiping them crashes the process (verified empirically) | Memory-dump fingerprinting, Rich-header identification |
| **OEP stealing** | `--steal-oep` | The 16-byte prologue at the original entry point is LCG-encrypted at rest; a pre-entry stub VirtualProtects the page EXECUTE_READWRITE, decrypts in place and jumps. Static analysis/dumps see ciphertext at the OEP. Skipped when `--encrypt-functions` already covers the entry bytes (no double-encryption) | OEP identification, entry-prologue analysis |
| **Strip relocations** | `--strip-relocs` | Base-reloc directory and `.reloc` wiped, `DYNAMIC_BASE` cleared — fixed-base image; rebasing-dependent analysis (and ASLR) no longer applies. Loads at its preferred base only | Rebasing, ASLR-dependent unpacking |

Native combination gates (incompatible pairs are skipped with a printed notice
instead of producing a broken binary): **call hiding × function/resource
encryption** (a call thunk can run before the entry decryptor restores the
callee — `STATUS_ILLEGAL_INSTRUCTION`); **stealth string mode × anti-debug**
(both own the entry chain).

**32-bit (x86) native parity**: unmanaged PE32 images receive the full guard
set — anti-debug (including the parent-process blacklist), anti-VM &
anti-sandbox, anti-dump, anti-tamper, runtime string protection, expiry, HWID
lock, **RSA license verification** (CryptoAPI, same `.lic` format as x64/.NET),
serial/password prompts, **trial locks**, **VM entry virtualization** and
**API-hashing import virtualization** all have hand-assembled x86 stubs.
Still x64-only: `--lazy-imports` (experimental even on x64),
`--writable-rdata-decrypt` (legacy), and whole-function/resource encryption
stubs. 32-bit .NET and scripts are unaffected (pure IL / source).

Native correctness notes (all differentially tested, `_stest/natstress/run_nat_stress.sh`, 114 checks incl. PZ1 payload-integrity clean/tamper across brotli AND lzma, each in all four compression modes):
stub placement predicts the next section RVA via SectionAlignment (offset 32 in both
PE32+ and PE32 — reading FileAlignment at 36 for PE32 mis-aligned every stub on 32-bit
images); the TLS-callback decryptor locates its `.fcry` section **by RVA** (the name is
camouflaged and the first name match can be an existing section); decryptor stubs locate
their module by `call`/`pop` self-addressing, never `PEB.ImageBase` (which is the *host
process* base for a DLL), and jump to the original entry with a relative `jmp`; encrypted
regions are clamped to `VirtualSize` (the raw tail past it belongs to the next section's
read-only pages); whole-function/code-resource encryption and code-region encryption
require PE32+ (their stubs are 64-bit assembly) and refuse 32-bit images with a clear
error; padding obfuscation decodes in the image's own bitness and, on 32-bit images,
only rewrites unambiguous 16+ byte INT3 runs at 16-aligned offsets (shorter runs
intermittently corrupt C++ EH code). Corpus: MSVC C/C++ x64+x86 (C++ exceptions/RTTI/
SEH, TLS callbacks, WinMain GUI, DLL+data exports), Rust, Go, .NET apphost, overlay data
— behavior-diffed across all layer combinations.

Packed / special inputs (round 2, `_stest/natstress2/run_nat2.sh`): Authenticode
certificates are stripped **before** any layer runs (a late strip would zero the cert
bytes over freshly added stub sections — cert offsets are file offsets, not RVAs) with
a re-signing notice; new sections are placed **at EOF when the file has trailing data**
(PyInstaller PKG archives and self-extracting stubs keep absolute file offsets that an
insert-before-EOF would shift); the default overlay addition is skipped when the input
already has a trailing payload (appending more bytes would break its EOF-relative
lookup); UPX-packed inputs are detected by section name and aggressive layers are
refused (`upx -d` first — encrypting the packer stub corrupts it), while metadata-only
obfuscation stays allowed; output that carries protection stubs is footer-marked and
re-processing is refused (a second pass would rewrite padding inside still-encrypted
function ranges). Compilation-method corpus: MSVC debug (/Od /MDd /Zi), /MD dynamic CRT,
LTCG, CFG (`/guard:cf`), LARGEADDRESSAWARE, tiny `/FILEALIGNMENT:512`, resources +
`--encrypt-resources`, Rust debug/panic=abort, Go stripped, .NET NativeAOT, PyInstaller
onefile, UPX x86+x64, self-compressed loaders, signed binaries — all behavior-diffed.

Rust UI-library corpus (`_stest/rustui/run_rustui.sh`): **iced** (0.13, tiny-skia
software renderer, tokio timers, hidden window), **egui/eframe** (0.29, glow backend,
hidden viewport), and a raw **windows-rs** Win32 app (GUI subsystem, window proc,
watchdog exit). Each creates a real window, writes a deterministic payload file, and
self-closes, so GUI binaries are behavior-diffed (payload + exit code, hwnd
normalized) across all layer variants exactly like console apps.

C++ UI-library corpus (`_stest/cppui/run_cppui.sh`): raw **Win32** (/MT), **Dear
ImGui** (1.90, Win32 + DirectX 11 renderer, /MD), **wxWidgets** (3.2.6, monolithic
static build from source), and **FLTK** (1.4.1, static + GDI/GDI+, patched for the
MSVC `math.h` intrinsic clash) - same payload-file self-closing contract, 20 checks
(4 binaries x 5 variants), all identical after obfuscation.

NativeAOT deep corpus (`_stest/aotsuite/run_aot.sh`): three `PublishAot` apps -
a runtime-breadth suite (managed exceptions with filters/rethrow, reflection with
MakeGenericType/Activator/attribute/method invocation, P/Invoke plus reverse
callbacks via qsort delegates, Task/async state machines, GC finalizers/WeakReference
/GCHandle/stackalloc spans, string builder/UTF8/formatting, delegates/events,
records/tuples/layout structs, seed-deterministic Random), a metadata suite
(embedded resx resources through ResourceReader, GetType by name, full stack traces,
enum/array reflection, closure capture), and a GUI app (hidden native window +
message loop via P/Invoke). 27 checks (3 binaries x 9 variants incl. --stealth and
--advanced-protection) - all identical after obfuscation.

Alt-language tech-stack corpus (`_stest/stacks/run_stacks.sh`): **Zig** (0.13,
self-hosted LLVM backend), **Nim** (2.2, C backend via MSVC), **TCC** (0.9.27 - a 3 KB
PE with no .reloc and a section table exactly filling SizeOfHeaders), **Nuitka**
(Python compiled to C), and **Dart** (`dart compile exe` AOT). Console contract: args
+ stdin + payload file + distinct exit code, diffed across 4 variants each. Two real
bugs were exposed: (1) when the section table must grow past SizeOfHeaders, TCC's
layout made `add_section` write the new header over the first section's data - it now
shifts all section raw data forward by one file-alignment step; (2) Dart AOT resolves
its embedded snapshot through a `snapshot` section located BY NAME, so section
renaming broke every obfuscated build - the renamer preserves that name, overlay
addition is skipped (the snapshot is also EOF-offset sensitive), and protection layers
refuse with guidance, exactly like the UPX policy.

### .NET (managed) protections

| Protection | Switch | What it does | Secures against |
|---|---|---|---|
| **Metadata renaming** | *(default, `--no-dotnet-rename` opts out)* | Types, methods, fields, properties, parameters renamed — private/internal freely, public/protected only when every referencing assembly is patched consistently. `--dotnet-unicode-names` makes new identifiers mix zero-width/bidi/combining characters and Cyrillic-Greek homoglyphs (byte-budget-matched to the old slot) so decompiler output becomes visually unreadable; the rename map escapes them as `<U+XXXX>` | Decompilation readability, API surface analysis |
| **IL control-flow obfuscation** | *(default, `--no-dotnet-cflow` opts out)* | Branch inversion + junk insertion in method bodies. The dead-branch guards use ConfuserEx ExpressionPredicate-parity opaque predicates where the body has a 32-bit int local: `(v*v + v) & 1` (always 0 for any int v, but data-dependent-looking) instead of a constant, defeating pattern-based dead-code elimination **Pipeline order: this runs FIRST** — flow obfuscation, then #US string encryption, then method-body/resource encryption via the module initializer (encryption always lands on already-obfuscated flow) | IL decompilers (dnSpy/ILSpy) readability |
| **Integer constant encoding** | *(default, `--no-dotnet-consts` opts out)* | ConfuserEx Constants dynamic-mode parity: each `ldc.i4` is rebuilt by a per-site randomized shape — classic `a^b` split, `(a+b)^c`, `(a^b)+c`, `a-b`, or an odd/e modular-inverse multiply pair — so signature-based constant recovery has no fixed fingerprint | Constant scanning (magic numbers, keys) |
| **User-string encryption** | `--protect-strings` | Every `#US` heap string encrypted; an injected helper decrypts at each `ldstr` at runtime | `strings` on the assembly, embedded secrets |
| **Method-body encryption** | `--encrypt-functions` | Managed analogue of native function encryption with module-initializer bootstrap | Decompilation of core logic |
| **Resource encryption** | `--encrypt-resources` | Managed CLI resources encrypted | Embedded asset extraction |
| **Reference proxy** | `--dotnet-ref-proxy` | Selected `call`/`callvirt` sites (targets with ≥2 uniform sites) are redirected through generated static proxy methods on a new trailing TypeDef that forward to the original — static call-graph analysis in ILSpy/dnSpy breaks. Append-only metadata surgery; when anti-tamper is also on, the self-hash tail moves after the splice | Static call-graph analysis |
| **Anti-debug (managed)** | `--anti-debug` | Module-initializer IL: `IsDebuggerPresent`, `Debugger.IsAttached`, `CheckRemoteDebuggerPresent`, `NtQueryInformationProcess` (DebugPort + DebugFlags), a 5-second timing budget, and **anti-attach** (`NtSetInformationThread(ThreadHideFromDebugger)` on the startup thread - an attached debugger receives no debug events from it; functionally verified: 0 events delivered vs 24 unprotected, on native x64/x86 and .NET alike); a called helper (`PC`) walks `ProcessBasicInformation -> OpenProcess -> QueryFullProcessImageNameW` and FNV-1a-32 hashes the parent basename against a 26-tool blacklist (x64dbg, IDA, WinDbg, dnSpy, …) - `Environment.Exit` on a match; any API failure fails open. The `PC` helper additionally runs two ConfuserEx-parity checks (both fail-open, both with obfuscation-time kill switches): **profiler detection** — `GetEnvironmentVariableW("COR_ENABLE_PROFILING")` returning exactly `"1"` (the precise CLR profiler-enable test; a mere var-presence check false-positives on machines with `COR_PROFILER` leftovers) means `Environment.Exit`; and an **in-memory anti-dump wipe** — `GetModuleHandleExW(FROM_ADDRESS)` for the module base, then `VirtualProtect` + zero the PE section names and the CLI metadata directory entry in the loaded image, so in-memory dumpers (MegaDumper, Scylla, dnSpy dump) lose the metadata map while the running process is unaffected. Disable at obfuscation time with `EXEOBF_AD_NO_PROF` / `EXEOBF_AD_NO_HDRWIPE`. **Caveat**: the parent-blacklist compiles and runs cleanly, but positive detection (launching from a blacklisted parent) is not yet observed - the early module-initializer execution context appears to resolve a different parent path than expected; detection is best-effort | Debuggers, profilers, memory dumpers, analysis-tool-launched children |
| **Anti-VM / anti-sandbox (managed)** | `--anti-vm` | Module-initializer IL mirroring the native guard: `Registry.GetValue` probes for guest-service keys (VBoxGuest/VBoxService/vmci/vmmouse), `Environment.ProcessorCount < 2`, sleep-acceleration timing (`Environment.TickCount` around `Thread.Sleep(250)`), and a `Process.GetProcessesByName` scan for VM-guest tools — `Environment.Exit(1)` on any hit, fail-open on missing keys | Analysis VMs, sandboxes |
| **Anti-tamper (managed)** | `--anti-tamper` | Dual FNV-1a-32 self-hash (64 evenly spaced dwords) of the file on disk, computed in the module initializer before any decryptor runs; the expected values plus a per-file random salt are appended as a 12-byte tail after every other byte-mutating pass. Plausibility gates (path length/UTF-16 shape, size window, bytes-read) make the check fail OPEN - a flaky early `GetModuleFileNameW`/short read skips the check instead of killing a valid process; a double-confirmed mismatch exits. The hash gates the method-body/resource decryptors (ConfuserEx-style hash-tied decryption) | Patching, cracked builds |
| **Anti-ILDASM** | *(automatic with renaming)* | `SuppressIldasmAttribute` injected on the Assembly (sorted CustomAttribute insertion; idempotent) — `ildasm.exe` refuses to decompile the output | ildasm |
| **Anti-decompile** | `--anti-decompile` | ConfuserEx-style invalid-metadata trap: a CustomAttribute row with an out-of-range token the CLR tolerates but ILSpy/dnSpy/dotPeek abort on while building their metadata model, plus ConfuserEx InvalidMD-parity structural hardening (junk ENCLog/ENCMap rows, duplicate Module/Assembly rows named via the out-of-range #Strings offset 0x7fff7fff, 4-NUL version-string padding, duplicate trailing #GUID/#Strings/#Blob/#Schema heap directory entries) and a same-size trick: the ManifestResource table row order is shuffled in place (order is semantically irrelevant - lookup is by name - but ordinal-pairing unpackers that align resource rows with blobs by index desynchronize). **Caveat**: reflecting over *all* assembly attributes throws on the trap row (that is the mechanism); apps that merely load and run are unaffected. Not combined with cctor-based managed protection (`--anti-debug`/`--encrypt-functions`/`--encrypt-resources`/`--max-protection`) | ILSpy, dnSpy, dotPeek |
| **WPF BAML renaming** | *(with renaming)* | ConfuserEx-renamer parity: compiled XAML (`.baml` resources) is parsed and rewritten through the same rename map — TypeInfo type names, `x:Name` fields, event-handler hookups, attribute names. Locates documents by structural scan (works for both the classic ResourceManager envelope and the magicless .NET (Core) embedded form). Renames are length-preserving in place, so resource offsets are untouched. In BAML-bearing assemblies the built-in `*Window`/`*Page` keep rule relaxes (compiled-XAML references are rewritten consistently); `*ViewModel`/`*Form` stay kept (INPC binding-path strings / WinForms `.resx` serialization are not rewritable). Defer-carrying records (resource dictionaries, `DataTemplate`/key/static-resource blocks) are walked and copied - renames are length-preserving so their internal position fields stay valid; only records the WPF compiler never emits (`ClrEvent`/`DefTag`/`EndAttributes`) skip the file. Fail-open throughout | WPF decompilation, XAML readability |
| **Attribute directives** | *(with renaming)* | Obfuscar parity: members/types decorated with `[Obfuscation]`/`[Obfuscate]` keep their names - the CustomAttribute parent resolves precisely through the HasCustomAttribute coded index (this work also fixed a latent `coded_index` bug: CustomAttributeType has 3 tag bits, not 2) | Explicit developer opt-outs |
| **Member-order obfuscation** | *opt-in `--member-order`* | JIEJIE.NET parity: MethodDef/FieldDef rows are shuffled within each type's ownership range so related members are no longer adjacent in metadata. 100% in-place - every rid reference (metadata columns simple+coded, CLI entry-point token, 0x06/0x04 IL tokens) is remapped, Param rows move in lockstep (param ranges are positional), and the sorted coded tables (CustomAttribute/DeclSecurity/ImplMap/GenericParam) are re-sorted |
| **Custom-attribute stripping** | *opt-in `--strip-attributes A,B`* | JIEJIE.NET `RemoveCustomAttributeTypeFullnames` parity: removes CustomAttribute rows whose attribute type matches (exact or namespace-suffix), shrinking the table, output size, and metadata pivots |
| **Hidden allocation call stack** | *opt-in `--hide-alloc-callstack`* (requires `--protect-strings`) | JIEJIE.NET parity: string decryption - and thus the plaintext string allocation - runs on a dedicated background worker thread (created lazily under a `lock(typeof(owner))`, request/response synchronized by two AutoResetEvents). Memory profilers attribute the allocation to a decoy `ThreadStart` stack instead of the real call site. peverify-clean; stress-verified (8 threads x 3000 decryptions, zero mismatches). Every string access pays a cross-thread round trip (~100x slower - the price of the decoy stack) |
| **Assembly merge** | **WORKING** (`--merge-assemblies lib.dll`) | JIEJIE.NET merge parity (V1: plain class libraries - no generics/P-Invoke/properties/resources): a full ECMA-335 signature rewriter plus lib-internal token remapping (TypeDef/MemberRef/TypeSpec/StandAloneSig/#US), main-side MemberRef-parent and signature-blob rewriting to the new local TypeDefs, IL type-token patching, and body relocation - the output runs with NO library file present. Verified end-to-end on the full pipeline (renamed + string-encrypted + cflow): merged exe prints identical output and exit code with the library absent. The rebuilt metadata root is written back over its original location (the framework loader rejects roots at any other RVA) with the import package and EP thunk relocated past the grown root, and a final repatriation pass moves the root home again after the pipeline's carrier-relocating stages |
| **Hidden array initializers** | **WORKING** (`--hide-arrays`) | JIEJIE.NET "hidden array define" parity: `new T[]{...}`-style literal stores become `ldc; newarr; dup; ldtoken F; call InitializeArray` with the literal bytes in a field-RVA blob (primitive U1/U2/U4/U8 carriers for payloads up to 8 bytes, ExplicitLayout struct carriers with ClassLayout for larger ones). The rewritten body keeps the array on the stack via the dup (the missing dup was the InvalidProgram root cause - InitializeArray consumes the array the original stelem sequence left behind). Verified end-to-end on both paths and the full pipeline |
| **Reversible renaming** | `--rename-password <pw>` | ConfuserEx ReversibleRenamer parity: renames become a password-keyed shift over the identifier alphabet (SHA256(password\|position) keystream) instead of random noise - same length, fully reversible. Recover originals with `exe_obfuscator --decode-name <name> --rename-password <pw>` (no rename map needed in the field) | Support/debug workflows |
| **Dependency embedding** | `--embed-dependencies` | ConfuserEx Compress/Costura parity: referenced folder assemblies are attached to an EXE as private `exobf.<name>.dll` manifest resources (u32-length-prefixed, raw-DEFLATE compressed with an EXZ1 tag when that wins - the handler inflates via DeflateStream; Compress-parity) and an `AssemblyResolve` handler is injected into the module initializer — the requested simple name is rebuilt at runtime, the bytes read via `GetManifestResourceStream` and `Assembly.Load`'d, so the obfuscated EXE runs even with the DLLs absent. Folder mode processes DLLs before EXEs so embedded bytes are final; existing managed resources are preserved. Composes with anti-debug/anti-tamper/string/resource/method-body protection (verified). Gated OFF with `--obfuscate-imports` (unstable combo), refused for assemblies with an existing module initializer, and skipped per-image when the HOST image itself gets `--encrypt-functions` (the insert-path module initializer carrying both the AssemblyResolve handler and the body decryptor crashes pre-Main; the dependency simply stays beside the exe, so nothing is lost). Known limitation: fully-protected embedded DLLs that resolve their own module base by file name (method-body decryptor under `--encrypt-functions`) access-violate when loaded from bytes and the file is absent — embed such deps only when they will sit beside the EXE, or protect them with flag subsets verified for byte-loading | Single-file deployment, missing-DLL resilience |

Rename maps: every renaming run (single file and folder/multi-file) writes
`<stem>.rename-map.txt` plus `<stem>.rename-map.xml` (Obfuscar XmlMapping parity) (old → new identifiers) next to the output for
stack-trace decoding.

Parameter-name note: method parameter names are **kept** by default — ASP.NET minimal
APIs bind route/query values by handler parameter name, MVC model binding, Moq/NUnit
matching and constructor-parameter serializers all read them at runtime, and their
obfuscation value is negligible. `--dotnet-rename-params` opts back in.

Name-binding rules (members whose names are resolved by string at runtime are kept):
- names appearing as literals in #US or `.rsrc` (WPF BAML, WinForms resources)
- names found in folder-level data files (`appsettings*.json`, `.config`, `.xml` —
  the Options-binder / configuration / XML-serialization keys)
- implicit interface implementations (`virtual final newslot` on types implementing
  interfaces, including cross-assembly and type-forwarded interfaces — the runtime
  binds slots by name) and interface-declared members
- **Unity games** (Mono backend): point `-i` at the game's `*_Data/Managed`
  folder. The tool detects Unity (folder name / `UnityEngine*.dll`), keeps the
  engine message methods (`Update`, `Start`, `Awake`, … - invoked by reflection),
  and scans the whole sibling `*_Data` tree - including binary scene/asset files,
  where serialized field names and UnityEvent persistent-call method names live
  as strings - so everything the engine binds by name keeps its name. Type
  renames stay fully applied (Unity binds scripts by GUID, not name). Verified
  against a simulated engine host exercising serialization, message dispatch,
  persistent calls and SendMessage. IL2CPP builds (native `GameAssembly.dll`)
  go through the native pipeline instead; managed transforms don't apply.
- members of **strong-named assemblies**, which are passed through entirely
  (their signature covers every byte; .NET Framework verifies it at load) — the
  native apphost is still hardened

---

## Compression features

`-c` uses the **PZ1 structural compressor**: the PE is split into header / section /
overlay streams, each compressed with the codec of your choice, plus a call/jump (BCJ)
filter and an optional duplicate-string (dedup) pass. The bundled loader maps the
original image entirely **in memory** — reconstructing imports, relocations, TLS,
exception registration — and jumps to the original entry point. **Nothing is ever
written to disk.**

| Feature | Switch | What it does |
|---|---|---|
| Brotli / LZMA / NRV codecs | `-a brotli · lzma · nrv`, `-l 0..11` | LZMA = best ratio for executables; NRV = smallest loader (~64 KiB window); Brotli = fast default |
| Self-contained single exe | `--single` | Loader + payload + footer in ONE runnable `.exe` |
| Two-file mode | *(default)* | `<output>` payload + `<output>.loader.exe` decompressor |
| Multi-file bundle | `--bundle --main-entry` | Any number of files packed into one exe; extracts to a temp dir and runs the chosen main entry with that dir as its working directory (arguments forwarded) |
| Resource transplant | *(automatic)* | Icon and version resources cloned from the payload onto the loader |
| TLS template patch | *(automatic)* | Loader's static TLS rewritten to the payload's layout so spawned threads work (Rust `thread::current()` safe) |
| Payload-TLS + AV interaction fix | *(automatic)* | Callback array emptied instead of nulled — avoids per-thread AV deep-scan stutter |
| **Stealth compression** | `--stealth` | Per-build random XOR key over the packed payload, polymorphic loader (padding rewritten, timestamp randomized), marker-less footers — no `PZ1S`/`PZ1B` signatures, no byte signature across builds |
| **Payload integrity** | *(always on)* | Every container ends with an FNV-1a-64 trailer over the original image; the loader re-hashes the reconstruction and **refuses to run a tampered payload** (clean non-zero exit instead of executing edited bytes) — stored streams (method 0) have no codec check of their own, so this is the tamper line for them. Covers two-file, `--single`, and bundle payloads, plain and `--stealth`. Legacy trailer-less payloads still load |
| Round-trip verification | *(always)* | Every output is decompressed and compared byte-for-byte before being written |
| Watermark | `--watermark <id>` | Embedded in the runnable output — the loader (two-file mode), the self-contained exe (`--single`), inside the loader region of `--bundle`, and every obfuscation output; recover with `--extract-watermark` |
| Already-obfuscated inputs | *(refused)* | Inputs carrying the tool's `EXEOBFv1` footer are refused with guidance — self-check protections (anti-tamper self-hash / anti-debug) crash under the manual-mapping loader. Obfuscation and compression are alternatives, not stages |

**Zero-runtime loaders.** The embedded loaders (`c_loader/`, pure C, MSVC `/MT` static
CRT) import only `KERNEL32.dll` — compressed executables run on any Windows machine with
no Rust and no VC++ runtime installed. Decoders are the vendored Google Brotli C decoder
and liblzma raw-LZMA2 (`c_loader/vendor/`); all five loader binaries are rebuilt with
`build_loader.bat`. The original Rust loaders remain as `build_loader_rust.bat`.

---

## Security showcase

What each layer defeats — the layers are designed to be combined:

| Threat | String encryption | Anti-debug | Anti-tamper | Function encryption | Stealth mode | Anti-decompile / Anti-ILDASM |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `strings` / static string harvest | ✅ | — | — | — | ✅ | — |
| Decompilation (ILSpy / dnSpy) | ✅ | — | — | ✅ | — | ✅ |
| ildasm | — | — | — | — | — | ✅ |
| Debugger attachment (x64dbg, WinDbg) | — | ✅ | — | — | — | — |
| Runtime memory dumping | — | ✅ | — | ✅ | — | — |
| Patching / cracked builds | — | — | ✅ | — | — | — |
| Protector signature detection | — | — | — | — | ✅ | — |
| Disassembly of core logic | — | — | — | ✅ | — | — |
| Timing / breakpoint detection | — | ✅ | — | — | — | — |

**Layering example (maximum protection):**

```bat
exe_obfuscator -i app.exe -o app_sec.exe ^
  --protect-strings --stealth --anti-debug --anti-tamper ^
  --encrypt-functions --encrypt-resources --manifest --product-name "MyApp"
```

---

## AV false positives & code signing

Obfuscation intentionally makes binaries look like packed malware, so some engines
will flag any obfuscator's output — that's the cost of the protection working.

- **Code signing is the single most effective fix.** A valid Authenticode signature
  moves the file out of the "unsigned + packed" penalty bucket. Re-sign outputs with
  `signtool` after obfuscation/compression (the tool strips the invalidated cert for
  you). An `openssl` + `signtool` recipe is in `TECHNICAL.md`.
- Keep the defaults (plausible section names, intact DOS stub / Rich header, and no
  trailing overlay) — the "AV-unfriendly" alternatives (garbage names, DOS/Rich
  scrambling, `--add-overlay`, `--high-entropy-overlay`) are opt-in for a reason.
- `--stealth` lowers the static heuristic profile (no packer sections, no fixed
  signatures, unique bytes per build). Note it can also *increase* detections on some
  engines, which is why the GUI ships with it **unchecked** by default.
- `--av-safe` (experimental) drops every high-heuristic runtime layer (in-memory
  decryptors, API hashing, anti-analysis, weaving/VM, packing/overlays) and keeps only
  static in-place / metadata obfuscation. Detection rates drop sharply because the
  output no longer looks like a packed loader, at the cost of weaker runtime
  anti-analysis. Available on the CLI and as a GUI checkbox (unchecked by default).

---

## GUI

Running with no arguments opens a raw-Win32 drag & drop window (no webview, no extra
dependencies — the same single binary), styled with a light professional theme
(distinct per-side panel fills, themed caption via DWM, owner-drawn buttons,
checkbox backgrounds matched to the window):

- Two drop panels: **Obfuscate** (left) and **Compress** (right); dropping files on one
  disables the other, hovering highlights the target.
- Ten protection switches, ordered most-required → less-required:
  `--max-protection` heads the grid — checked, it applies **every** layer and greys
  out the individual boxes (they follow it; their state is preserved for when it is
  unchecked); the individuals are `--protect-strings`, `--anti-tamper`, `--anti-debug`,
  `--obfuscate-code`, `--encrypt-functions`, `--encrypt-resources`, `--encrypt-code`,
  `--advanced-protection`, `--stealth`, `--anti-decompile`. All default checked except
  stealth (AV-profile opt-in) and anti-decompile (.NET-only, documented caveats).
  A checkbox is **disabled when nothing in the dropped set can apply it** (dropping
  scripts disables the .NET-only and native-only boxes accordingly; a .NET exe disables
  the native code boxes — sniffed via the PE COM descriptor; compression mode disables
  the obfuscation-only boxes) and **Reset re-enables everything**. Incompatible
  combinations (e.g. stealth × anti-debug, call hiding × encryption) are gated by the
  engine with a printed notice, exactly like the CLI.
- **Start** → save-as / save-folder → progress dialog → success/failure summary
  (failures include the tool's error tail).
- Multi-file compress asks which `.exe` is the main entry and emits a single bundle.

---

## Markup obfuscation (`.html` / `.htm` / `.css`)

HTML and CSS obfuscate with a **cross-file shared class/id rename plan** — a
set of markup files dropped together (or a folder, or mixed with JS/TS) maps
every `.foo` / `#foo` to the SAME generated name everywhere. Inline
`<script>` blocks are obfuscated too (the full JS pipeline runs inside each
block; `src=`-linked, non-JS `type=`, and any block whose obfuscated form
would contain `</script` are left untouched), and JS/TS content saved with a
wrong extension (`.txt`, `.dat`, …) is content-sniffed and routed to the right
pipeline:

- CSS: class/id selectors in all rule segments (`#fff` colors, `url(#x)`
  references and declaration values are never touched);
- HTML: `class`, `id`, `for`, `href="#..."` fragments and the
  `aria-labelledby/describedby/controls` id-refs, plus `<style>` blocks
  (re-obfuscated as CSS inline). Comments are stripped (IE conditionals
  kept); text nodes, `<script>` bodies and `name=` form fields are untouched;
- JS/TS packed in the same set: string literals that reference planned names
  are renamed BEFORE the javascript-obfuscator pipeline runs (so the new
  names ride through string-array encryption) — every plain literal, every
  template literal without substitutions, and selector strings at the known
  DOM entry points (`getElementById`, `getElementsByClassName`,
  `querySelector(All)`, `classList.add/remove/toggle/contains`, jQuery `$`).
  A name is renamed ONLY when statically referenced — present in an HTML
  attribute or as a full quoted literal in a JS/TS source — so classes built
  dynamically (a syntax highlighter emitting `'syn-' + cls`) stay untouched
  everywhere and keep matching at runtime. The HTML side also covers
  `xlink:href="#id"` (SVG sprites), CSS `url(#id)` in declarations and in
  `style="..."` attributes (SVG paint servers, quoted and unquoted), cross-page
  `href="page.html#frag"` fragments (when the target page is in the set;
  external URLs never rename), `src="page.html#frag"` (iframes), the
  id-referencing attribute family (`list=` datalists, `headers=`, `form=`,
  `popovertarget=`, `commandfor=`, aria id-refs), inline event handlers
  (`onclick="..."` and siblings) and `javascript:` hrefs - both rewritten as
  JavaScript with quote-style switching when the emitted code contains the
  attribute's quote char - legacy raw-text elements (`xmp`/`noframes`/
  `noembed` alongside script/textarea/title), attribute selectors that
  reference renamed names (`[class~="panel"]`, `[id="x"]`), the wider
  selector-argument API (`closest`/`matches`/`matchesSelector`), className
  concatenation literals (`el.className += " panel"`), and markup strings in
  JS (`insertAdjacentHTML`/`parseFromString`/`innerHTML = "<div class=…>"`),
  JS URL literals with page fragments (`new URL("page.html#main")`,
  `fetch(...)`, `location.href`), and `<object data="page.html#id">` -
  and CSS Nesting (`& .child {}` inside a rule). Classic scripts the parser
  rejects (e.g. `document.write` pages) fall back to a textual literal
  rewrite with the same rename semantics, regex literals in the bare forms
  (`/^name$/`, `/\bname\b/`, `/name/`) rename with the plan, JSX/TSX
  attribute values (`className`/`id`/`htmlFor`) rename in .tsx sets (emitted
  as .jsx when JSX syntax is retained), whitespace around `=` in attributes
  is accepted with word boundaries on BOTH sides (`data-id` never matches
  `id`), and non-JS script types (`text/plain`, `application/json`,
  `text/template`, importmaps, ...) stay verbatim - data-block strings never
  admit names into the rename plan, and a style definition alone does not
  either (only attribute references and script literals do). Unclosed raw-text
  elements are treated as text to end-of-file. Plain string
  literals unrelated to the plan are never touched, and names that appear
  only in JS are never renamed.

`-c` on markup inputs minifies instead (CSS comment/whitespace squeeze,
HTML comment strip + inter-tag whitespace collapsed to one space — never
dropped, inline layout is preserved). Everything is byte-oriented: multibyte
UTF-8 content passes through untouched. Verified by a DOM-stub harness: the
obfuscated JS resolves every renamed id/class against the obfuscated HTML.

**Mixed with wasm**: a set may also contain `.wasm` modules — a single
invocation obfuscates every file with its own engine while the names that
cross the boundary stay consistent: wasm export/import names are never
renamed (neither is the JS engine's top-level names), so glue that calls
`instance.exports.add(...)` or feeds the `env.*` imports keeps binding after
both sides are obfuscated. Verified end-to-end: an obfuscated JS driver
instantiates the obfuscated wasm and gets the right result. (`-c` on a mixed
set containing wasm is refused with guidance — wasm compresses alone.)

---

## Code layout

- **`src/pipeline.rs`** — the file-type abstraction: `FileKind` + `classify()` (one
  extension table for the whole tool), the `Pipeline` trait (`WasmPipeline`,
  `PythonPipeline`, `JsPipeline`, `ScriptPipeline`) with a small registry, and the
  per-kind option builders (`py_opts`, `batps_opts`) that map CLI switches to layer
  options in ONE place. Dispatch rule: a uniform input set routes to its pipeline;
  a set spanning several script families routes to the mixed coordinator; anything
  else falls through to the native/.NET/compression paths.
- **`src/byteio.rs`** — the binary reader/writer layer: little-endian `Reader`
  (cursor, `take`, ULEB128) and `Writer` used by the container codecs, replacing the
  hand-rolled `from_le_bytes` indexing (`pz1.rs` streams/dedup/trailer; WZ1 mirrors it).
- **per-family engines** — `dotnet.rs` (metadata/IL), `js_obfuscator.rs` +
  `js_minify.rs` (SWC), `py_obf.rs` + `pyc_obf.rs`, `script_obf.rs`, `wasm/`
  (obfuscation + WZ1), and the native PE protection modules wired through
  `main.rs`'s single-file path.

## Documentation

- **`TECHNICAL.md`** — full CLI reference, pipeline ordering notes, loader internals,
  bundle format, AV-interaction details, and the code-signing recipe.
