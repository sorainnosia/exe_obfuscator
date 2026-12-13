//! WebAssembly support, ported from the wasm_obfuscator project: obfuscation
//! (--max-protection layer set) and WZ1 compression (-c --single: one
//! self-contained .wasm plus a glue .js). exe_obfuscator routes any single
//! input whose extension is .wasm here, before the PE pipeline.

pub mod obfuscator;
pub mod string_obfuscator;
pub mod code_obfuscator;
pub mod advanced_protection;
pub mod wz1;
pub mod compress_cmd;
pub mod glue_guards;
