//! Execution Weaving - Phase 0 core library.
//!
//! THE TECHNIQUE (spec)
//! --------------------
//! A protected function is split at basic-block boundaries into two
//! interleaved partitions: A stays in the host ISA (IL for .NET, machine code
//! for native), B is compiled to our custom VM bytecode. Control crosses
//! between the partitions at seeded "weave points"; every crossing carries the
//! live values through an encoded channel whose key ROLLS FORWARD on each
//! crossing:
//!
//! ```text
//! key0        = mix64(build_secret ^ (method_token * GOLDEN))
//! encode(i)   : enc = value ^ mix64(key_i ^ callsite_id)
//! roll(i)     : key_{i+1} = rotl64(key_i ^ mix64(value), r_i) ^ C_i
//!               where r_i = (mix64(key_i) & 63) | 1, C_i = per-crossing
//!               schedule constant (XOR-split in the emitted code)
//! ```
//!
//! Consequences: neither partition alone is a program; a memory snapshot
//! holds half the function as code and half as keyed ciphertext; replaying or
//! reordering lifted blocks desynchronises the key chain; two calls to the
//! same function use different encodings.
//!
//! This module holds everything that is target-independent: the key schedule
//! ([`schedule`]), the IL instruction walker / CFG / liveness ([`ilwalk`]),
//! the cut-point planner ([`planner`]) and the .NET dry-run reporter
//! ([`dotnet_report`]). Phase 1 adds the IL rewriter + interpreter opcodes;
//! Phases 2/3 add the native x64/x86 engines.

pub mod schedule;
pub mod ilwalk;
pub mod planner;
pub mod dotnet_report;
pub mod native;
pub mod nstitch;
pub mod asm;
pub mod fragment;
pub mod inject;
pub mod interp;
pub mod pass;
pub mod splice;
pub mod span;
pub mod nvm;
pub mod nvmrt;

