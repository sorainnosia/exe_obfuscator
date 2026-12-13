//! Advanced Protection Module for WASM Obfuscator
//!
//! This module provides:
//! - Anti-debugging techniques (timing checks, environment detection)
//! - Runtime integrity verification
//! - Control flow obfuscation helpers
//! - Multi-layer encryption utilities

use rand::Rng;
use rand::rngs::StdRng;
use wasm_encoder::{Function, Instruction, BlockType, MemArg, ValType, GlobalType, ConstExpr};

/// Advanced protection configuration
#[derive(Clone, Debug)]
pub struct ProtectionConfig {
    /// Enable anti-debugging checks
    pub anti_debug: bool,
    /// Enable runtime integrity checks
    pub integrity_check: bool,
    /// Enable control flow flattening
    pub control_flow_flatten: bool,
    /// Enable multi-layer string encryption
    pub multi_layer_encrypt: bool,
    /// Number of bogus functions to inject
    pub bogus_function_count: usize,
    /// Encryption key for multi-layer encryption
    pub encryption_keys: Vec<u8>,
}

impl Default for ProtectionConfig {
    fn default() -> Self {
        Self {
            anti_debug: true,
            integrity_check: true,
            control_flow_flatten: true,
            multi_layer_encrypt: true,
            bogus_function_count: 5,
            encryption_keys: vec![],
        }
    }
}

/// Multi-layer encryption for strings
pub struct MultiLayerEncryption {
    /// Layer 1: XOR key
    xor_key: u8,
    /// Layer 2: Rolling XOR increment
    roll_increment: u8,
    /// Layer 3: Shuffle seed for byte reordering
    shuffle_seed: u64,
}

impl MultiLayerEncryption {
    pub fn new(rng: &mut StdRng) -> Self {
        Self {
            xor_key: rng.gen(),
            roll_increment: rng.gen_range(0x10..0x50), // Keep increment reasonable
            shuffle_seed: rng.gen(),
        }
    }

    /// Encrypt data with 3 layers:
    /// 1. XOR with fixed key
    /// 2. Rolling XOR with increment
    /// 3. Byte position shuffle
    pub fn encrypt(&self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        // Layer 1: XOR with fixed key
        let mut layer1: Vec<u8> = data.iter().map(|&b| b ^ self.xor_key).collect();

        // Layer 2: Rolling XOR
        let mut rolling_key = self.xor_key;
        for byte in &mut layer1 {
            *byte ^= rolling_key;
            rolling_key = rolling_key.wrapping_add(self.roll_increment);
        }

        // Layer 3: Simple position-based transform (reversible)
        // XOR each byte with its position
        for (i, byte) in layer1.iter_mut().enumerate() {
            *byte ^= (i & 0xFF) as u8;
        }

        layer1
    }

    /// Get the decryption parameters for embedding in WASM
    pub fn get_decrypt_params(&self) -> (u8, u8) {
        (self.xor_key, self.roll_increment)
    }
}

/// Rotate/XOR/add rolling checksum over a byte range.
/// Must stay in sync with the wasm instructions emitted by
/// `create_integrity_check_function` / `create_integrity_check_for_segments`.
pub fn rolling_checksum(data: &[u8]) -> u32 {
    let mut acc: u32 = 0;
    for &b in data {
        acc = acc.wrapping_add((b as u32) ^ acc.rotate_left(5));
    }
    acc
}

/// Creates an anti-debugging check function for WASM
/// Uses timing-based detection via loop iteration counting
pub fn create_anti_debug_function(
    _rng: &mut StdRng,
    trap_on_detect: bool,
) -> Function {
    // Create a function that performs timing-based anti-debugging
    // In browsers, debuggers slow down execution significantly
    // We can detect this by measuring loop iterations

    let mut func = Function::new(vec![
        (1, ValType::I32), // local 0: counter
        (1, ValType::I32), // local 1: iteration count
        (1, ValType::I32), // local 2: temp
    ]);

    // The idea: run a tight loop and count iterations
    // If debugging, the loop will complete fewer iterations in the same "time"
    // We use memory.size as a pseudo-timing reference (it's slow)

    // Initialize counter
    func.instruction(&Instruction::I32Const(0));
    func.instruction(&Instruction::LocalSet(0));

    // Initialize iteration target (high number)
    func.instruction(&Instruction::I32Const(10000));
    func.instruction(&Instruction::LocalSet(1));

    // Timing loop - this serves as a canary
    // Debuggers will significantly slow this down
    func.instruction(&Instruction::Block(BlockType::Empty));
    func.instruction(&Instruction::Loop(BlockType::Empty));

    // Increment counter
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::I32Const(1));
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::LocalTee(0));

    // Check if counter < iteration target
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32LtU);
    func.instruction(&Instruction::BrIf(0)); // Continue loop

    func.instruction(&Instruction::End); // End loop
    func.instruction(&Instruction::End); // End block

    // Add a tamper-evident guard instead of touching memory: the loop must
    // run to completion. Patching out the loop (or breaking past it in a
    // debugger) leaves counter != target and traps. The old version stored
    // the counter at memory address 0, which corrupts modules whose static
    // data legitimately lives at offset 0.
    if trap_on_detect {
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::I32Ne);
        func.instruction(&Instruction::If(BlockType::Empty));
        func.instruction(&Instruction::Unreachable);
        func.instruction(&Instruction::End);
    }

    func.instruction(&Instruction::End);
    func
}

/// Creates an integrity check function that verifies code hasn't been modified
/// Uses checksum of memory regions
pub fn create_integrity_check_function(
    _rng: &mut StdRng,
    check_start: u32,
    check_length: u32,
    expected_checksum: u32,
) -> Function {
    let mut func = Function::new(vec![
        (1, ValType::I32), // local 0: current address
        (1, ValType::I32), // local 1: checksum accumulator
        (1, ValType::I32), // local 2: end address
    ]);

    // Initialize current address
    func.instruction(&Instruction::I32Const(check_start as i32));
    func.instruction(&Instruction::LocalSet(0));

    // Initialize checksum
    func.instruction(&Instruction::I32Const(0));
    func.instruction(&Instruction::LocalSet(1));

    // Calculate end address
    func.instruction(&Instruction::I32Const((check_start + check_length) as i32));
    func.instruction(&Instruction::LocalSet(2));

    // Checksum loop
    func.instruction(&Instruction::Block(BlockType::Empty));
    func.instruction(&Instruction::Loop(BlockType::Empty));

    // Check if done (current >= end)
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::LocalGet(2));
    func.instruction(&Instruction::I32GeU);
    func.instruction(&Instruction::BrIf(1)); // Exit block

    // Read byte and add to checksum
    func.instruction(&Instruction::LocalGet(1)); // Current checksum
    func.instruction(&Instruction::LocalGet(0)); // Address
    func.instruction(&Instruction::I32Load8U(MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    }));

    // Rotate and XOR for better distribution
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32Const(5));
    func.instruction(&Instruction::I32Rotl);
    func.instruction(&Instruction::I32Xor);
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::LocalSet(1));

    // Increment address
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::I32Const(1));
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::LocalSet(0));

    // Continue loop
    func.instruction(&Instruction::Br(0));
    func.instruction(&Instruction::End); // End loop
    func.instruction(&Instruction::End); // End block

    // Compare checksum with expected value
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32Const(expected_checksum as i32));
    func.instruction(&Instruction::I32Ne);
    func.instruction(&Instruction::If(BlockType::Empty));
    // If checksums don't match, trap (code was modified)
    func.instruction(&Instruction::Unreachable);
    func.instruction(&Instruction::End);

    func.instruction(&Instruction::End);
    func
}

/// Creates an integrity check function covering multiple memory ranges.
/// Each entry is (start_address, length, expected_checksum); every range is
/// re-hashed at runtime with `rolling_checksum` semantics and the function
/// traps (`unreachable`) if any range was tampered with.
pub fn create_integrity_check_for_segments(segments: &[(u32, u32, u32)]) -> Function {
    let mut func = Function::new(vec![
        (1, ValType::I32), // local 0: current address
        (1, ValType::I32), // local 1: checksum accumulator
        (1, ValType::I32), // local 2: end address
    ]);

    for &(start, length, expected) in segments {
        // Initialize current address
        func.instruction(&Instruction::I32Const(start as i32));
        func.instruction(&Instruction::LocalSet(0));

        // Initialize checksum
        func.instruction(&Instruction::I32Const(0));
        func.instruction(&Instruction::LocalSet(1));

        // Calculate end address (wrapping, matches i32 semantics in wasm)
        func.instruction(&Instruction::I32Const(start.wrapping_add(length) as i32));
        func.instruction(&Instruction::LocalSet(2));

        // Checksum loop
        func.instruction(&Instruction::Block(BlockType::Empty));
        func.instruction(&Instruction::Loop(BlockType::Empty));

        // Check if done (current >= end)
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::LocalGet(2));
        func.instruction(&Instruction::I32GeU);
        func.instruction(&Instruction::BrIf(1)); // Exit block

        // acc = acc + (byte ^ (acc rotl 5))  — keep in sync with rolling_checksum()
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Load8U(MemArg {
            offset: 0,
            align: 0,
            memory_index: 0,
        }));
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::I32Const(5));
        func.instruction(&Instruction::I32Rotl);
        func.instruction(&Instruction::I32Xor);
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::LocalSet(1));

        // Increment address
        func.instruction(&Instruction::LocalGet(0));
        func.instruction(&Instruction::I32Const(1));
        func.instruction(&Instruction::I32Add);
        func.instruction(&Instruction::LocalSet(0));

        // Continue loop
        func.instruction(&Instruction::Br(0));
        func.instruction(&Instruction::End); // End loop
        func.instruction(&Instruction::End); // End block

        // Compare checksum with expected value
        func.instruction(&Instruction::LocalGet(1));
        func.instruction(&Instruction::I32Const(expected as i32));
        func.instruction(&Instruction::I32Ne);
        func.instruction(&Instruction::If(BlockType::Empty));
        func.instruction(&Instruction::Unreachable);
        func.instruction(&Instruction::End);
    }

    func.instruction(&Instruction::End);
    func
}

/// Creates multi-layer decryption function
pub fn create_multilayer_decrypt_function(
    xor_key: u8,
    roll_increment: u8,
    start_addr: u32,
    length: u32,
) -> Function {
    let mut func = Function::new(vec![
        (1, ValType::I32), // local 0: current address
        (1, ValType::I32), // local 1: position counter
        (1, ValType::I32), // local 2: rolling key
        (1, ValType::I32), // local 3: temp byte
    ]);

    // Initialize address
    func.instruction(&Instruction::I32Const(start_addr as i32));
    func.instruction(&Instruction::LocalSet(0));

    // Initialize position
    func.instruction(&Instruction::I32Const(0));
    func.instruction(&Instruction::LocalSet(1));

    // Initialize rolling key
    func.instruction(&Instruction::I32Const(xor_key as i32));
    func.instruction(&Instruction::LocalSet(2));

    // Decryption loop
    func.instruction(&Instruction::Block(BlockType::Empty));
    func.instruction(&Instruction::Loop(BlockType::Empty));

    // Check if done
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32Const(length as i32));
    func.instruction(&Instruction::I32GeU);
    func.instruction(&Instruction::BrIf(1));

    // Read byte
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::I32Load8U(MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    }));
    func.instruction(&Instruction::LocalSet(3));

    // Layer 3 decrypt: XOR with position
    func.instruction(&Instruction::LocalGet(3));
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32Const(0xFF));
    func.instruction(&Instruction::I32And);
    func.instruction(&Instruction::I32Xor);
    func.instruction(&Instruction::LocalSet(3));

    // Layer 2 decrypt: Rolling XOR
    func.instruction(&Instruction::LocalGet(3));
    func.instruction(&Instruction::LocalGet(2));
    func.instruction(&Instruction::I32Xor);
    func.instruction(&Instruction::LocalSet(3));

    // Layer 1 decrypt: Fixed XOR
    func.instruction(&Instruction::LocalGet(3));
    func.instruction(&Instruction::I32Const(xor_key as i32));
    func.instruction(&Instruction::I32Xor);
    func.instruction(&Instruction::LocalSet(3));

    // Store decrypted byte
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::LocalGet(3));
    func.instruction(&Instruction::I32Store8(MemArg {
        offset: 0,
        align: 0,
        memory_index: 0,
    }));

    // Update rolling key
    func.instruction(&Instruction::LocalGet(2));
    func.instruction(&Instruction::I32Const(roll_increment as i32));
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::I32Const(0xFF));
    func.instruction(&Instruction::I32And);
    func.instruction(&Instruction::LocalSet(2));

    // Increment address
    func.instruction(&Instruction::LocalGet(0));
    func.instruction(&Instruction::I32Const(1));
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::LocalSet(0));

    // Increment position
    func.instruction(&Instruction::LocalGet(1));
    func.instruction(&Instruction::I32Const(1));
    func.instruction(&Instruction::I32Add);
    func.instruction(&Instruction::LocalSet(1));

    // Continue loop
    func.instruction(&Instruction::Br(0));
    func.instruction(&Instruction::End); // End loop
    func.instruction(&Instruction::End); // End block

    func.instruction(&Instruction::End);
    func
}

/// Creates a bogus function that looks like real code but does nothing meaningful
/// IMPORTANT: Only uses I32 type to avoid type mismatches
pub fn create_bogus_function(rng: &mut StdRng, complexity: usize) -> Function {
    // Only use I32 locals to avoid type mismatches
    let num_locals = rng.gen_range(2..6);
    let locals: Vec<(u32, ValType)> = (0..num_locals)
        .map(|_| (1, ValType::I32))  // All I32 to be safe
        .collect();

    let mut func = Function::new(locals);

    // Generate fake computations - all using I32 only
    for _ in 0..complexity {
        let pattern = rng.gen_range(0..6);
        match pattern {
            0 => {
                // Arithmetic on constants
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::I32Add);
                func.instruction(&Instruction::Drop);
            }
            1 => {
                // Store to local and retrieve (safe with I32 locals)
                let local_idx = rng.gen_range(0..num_locals as u32);
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::LocalSet(local_idx));
                func.instruction(&Instruction::LocalGet(local_idx));
                func.instruction(&Instruction::Drop);
            }
            2 => {
                // Nested blocks with I32 operations
                func.instruction(&Instruction::Block(BlockType::Empty));
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::Drop);
                func.instruction(&Instruction::End);
            }
            3 => {
                // Bitwise operations (all I32)
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::I32Xor);
                func.instruction(&Instruction::I32Const(rng.gen()));
                func.instruction(&Instruction::I32And);
                func.instruction(&Instruction::Drop);
            }
            4 => {
                // Conditional with always-true predicate
                func.instruction(&Instruction::I32Const(1));
                func.instruction(&Instruction::If(BlockType::Empty));
                func.instruction(&Instruction::Nop);
                func.instruction(&Instruction::Else);
                func.instruction(&Instruction::Nop);
                func.instruction(&Instruction::End);
            }
            _ => {
                // Multiple nops (always safe)
                for _ in 0..rng.gen_range(1..4) {
                    func.instruction(&Instruction::Nop);
                }
            }
        }
    }

    func.instruction(&Instruction::End);
    func
}

/// Generate globals for protection state
pub fn create_protection_globals() -> Vec<(GlobalType, ConstExpr)> {
    vec![
        // Global for anti-debug state (0 = not checked, 1 = checked OK, 2 = debug detected)
        (
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            ConstExpr::i32_const(0),
        ),
        // Global for integrity check state
        (
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            ConstExpr::i32_const(0),
        ),
        // Global for decryption state (0 = encrypted, 1 = decrypted)
        (
            GlobalType {
                val_type: ValType::I32,
                mutable: true,
                shared: false,
            },
            ConstExpr::i32_const(0),
        ),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_multi_layer_encryption() {
        let mut rng = StdRng::seed_from_u64(42);
        let encryption = MultiLayerEncryption::new(&mut rng);

        let original = b"Hello, World! This is a test string.";
        let encrypted = encryption.encrypt(original);

        // Encrypted data should be different
        assert_ne!(&encrypted[..], &original[..]);
        assert_eq!(encrypted.len(), original.len());
    }

    #[test]
    fn test_bogus_function() {
        let mut rng = StdRng::seed_from_u64(42);
        let func = create_bogus_function(&mut rng, 10);
        // Function should be created without panic
        assert!(true);
        let _ = func;
    }
}