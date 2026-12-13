//! Enhanced Code Obfuscation Module
//!
//! Provides multiple code obfuscation techniques:
//! - Dead code insertion
//! - Opaque predicates (always true/false conditions)
//! - Control flow flattening
//! - Stack-based obfuscation
//! - Arithmetic identity transforms

use anyhow::Result;
use rand::Rng;
use rand::rngs::StdRng;
use wasmparser::Operator;

/// Code obfuscation configuration
#[derive(Clone, Debug)]
pub struct CodeObfuscationConfig {
    /// Probability of inserting dead code (0.0 - 1.0)
    pub dead_code_probability: f64,
    /// Enable opaque predicates
    pub opaque_predicates: bool,
    /// Enable arithmetic identity transforms
    pub arithmetic_transforms: bool,
    /// Enable stack confusion patterns
    pub stack_confusion: bool,
    /// Intensity level (1-10, higher = more obfuscation)
    pub intensity: u8,
}

impl Default for CodeObfuscationConfig {
    fn default() -> Self {
        Self {
            dead_code_probability: 0.15,
            opaque_predicates: true,
            arithmetic_transforms: true,
            stack_confusion: true,
            intensity: 5,
        }
    }
}

pub struct CodeObfuscator<'a> {
    rng: &'a mut StdRng,
    config: CodeObfuscationConfig,
}

impl<'a> CodeObfuscator<'a> {
    pub fn new(rng: &'a mut StdRng) -> Self {
        Self {
            rng,
            config: CodeObfuscationConfig::default(),
        }
    }

    pub fn with_config(rng: &'a mut StdRng, config: CodeObfuscationConfig) -> Self {
        Self { rng, config }
    }

    /// Obfuscate function code with all enabled techniques
    pub fn obfuscate_function<'b>(&mut self, ops: &[Operator<'b>]) -> Result<Vec<Operator<'b>>> {
        let mut obfuscated = Vec::new();

        for op in ops {
            // Insert dead code before some instructions
            if self.should_insert_dead_code() {
                self.insert_dead_code(&mut obfuscated);
            }

            // Insert opaque predicates occasionally
            if self.config.opaque_predicates && self.rng.gen_bool(0.05) {
                self.insert_opaque_predicate(&mut obfuscated);
            }

            // Clone the original instruction
            obfuscated.push(op.clone());

            // Insert more obfuscation after certain instructions
            if self.config.intensity > 5 && self.rng.gen_bool(0.03) {
                self.insert_stack_neutral_ops(&mut obfuscated);
            }
        }

        Ok(obfuscated)
    }

    /// Advanced obfuscation with stack-safe dead code insertion
    /// NOTE: Arithmetic transforms are disabled as they can cause type mismatches
    /// when instructions expect specific stack types (e.g., f64 after i32.const transform)
    pub fn obfuscate_advanced<'b>(&mut self, ops: &[Operator<'b>]) -> Result<Vec<Operator<'b>>> {
        let mut obfuscated = Vec::new();

        for op in ops {
            // Only insert dead code that is completely stack-neutral
            // (pushes values and immediately drops them)
            if self.should_insert_dead_code() {
                self.insert_safe_dead_code(&mut obfuscated);
            }

            // Copy the original instruction unchanged
            obfuscated.push(op.clone());
        }

        Ok(obfuscated)
    }

    fn should_insert_dead_code(&mut self) -> bool {
        self.rng.gen_bool(self.config.dead_code_probability)
    }

    /// Insert stack-safe dead code that doesn't affect the existing stack
    /// All patterns push their own values and drop them completely
    /// These are safe because they form complete, self-contained stack operations
    fn insert_safe_dead_code(&mut self, ops: &mut Vec<Operator>) {
        let pattern = self.rng.gen_range(0..8);

        match pattern {
            0 => {
                // Pattern: i32.const 0; drop (stack neutral)
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::Drop);
            }
            1 => {
                // Pattern: i32.const X; i32.const Y; i32.add; drop (stack neutral)
                let x = self.rng.gen::<i32>();
                let y = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: y });
                ops.push(Operator::I32Add);
                ops.push(Operator::Drop);
            }
            2 => {
                // Pattern: nop (completely safe)
                ops.push(Operator::Nop);
            }
            3 => {
                // Pattern: i64.const 0; drop (stack neutral)
                ops.push(Operator::I64Const { value: 0 });
                ops.push(Operator::Drop);
            }
            4 => {
                // Pattern: i32.const X; i32.eqz; drop (stack neutral)
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Eqz);
                ops.push(Operator::Drop);
            }
            5 => {
                // Pattern: X ^ X = 0; drop (stack neutral)
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Xor);
                ops.push(Operator::Drop);
            }
            6 => {
                // Pattern: Multiple nops for padding (completely safe)
                let count = self.rng.gen_range(2..4);
                for _ in 0..count {
                    ops.push(Operator::Nop);
                }
            }
            7 => {
                // Pattern: i64 XOR (stack neutral)
                let x = self.rng.gen::<i64>();
                ops.push(Operator::I64Const { value: x });
                ops.push(Operator::I64Const { value: x });
                ops.push(Operator::I64Xor);
                ops.push(Operator::Drop);
            }
            _ => {
                ops.push(Operator::Nop);
            }
        }
    }

    fn insert_dead_code(&mut self, ops: &mut Vec<Operator>) {
        // Use safe dead code insertion
        self.insert_safe_dead_code(ops);
    }

    /// Add opaque predicates (always true/false conditions that are hard to analyze)
    pub fn insert_opaque_predicate(&mut self, ops: &mut Vec<Operator>) {
        let pattern = self.rng.gen_range(0..5);

        match pattern {
            0 => {
                // (x * x) >= 0 is always true for any integer (in signed comparison)
                let x = self.rng.gen_range(-100..100);
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Mul);
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::I32GeS);
                ops.push(Operator::Drop);
            }
            1 => {
                // (x | x) == x is always true
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Or);
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Eq);
                ops.push(Operator::Drop);
            }
            2 => {
                // (x & 0) == 0 is always true
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::I32And);
                ops.push(Operator::I32Eqz);
                ops.push(Operator::Drop);
            }
            3 => {
                // (x ^ x) == 0 is always true
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Xor);
                ops.push(Operator::I32Eqz);
                ops.push(Operator::Drop);
            }
            4 => {
                // ((x + y) - y) == x is always true
                let x = self.rng.gen::<i32>();
                let y = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: y });
                ops.push(Operator::I32Add);
                ops.push(Operator::I32Const { value: y });
                ops.push(Operator::I32Sub);
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Eq);
                ops.push(Operator::Drop);
            }
            _ => {
                // Default: simple predicate
                ops.push(Operator::I32Const { value: 1 });
                ops.push(Operator::Drop);
            }
        }
    }

    /// Transform i32.add into equivalent but more complex operations
    fn transform_i32_add(&mut self, ops: &mut Vec<Operator>) {
        let pattern = self.rng.gen_range(0..3);

        match pattern {
            0 => {
                // a + b = a - (-b) (but we can't negate on stack easily)
                // Instead: a + b = (a ^ b) + 2*(a & b) - this is complex
                // Simpler: just add dead code around
                self.insert_dead_code(ops);
                ops.push(Operator::I32Add);
            }
            1 => {
                // Add via subtraction of negation
                // a + b = a - (0 - b)
                // Stack: [a, b] -> we need to transform b to -b first
                // This requires local, so skip for now
                ops.push(Operator::I32Add);
                self.insert_dead_code(ops);
            }
            _ => {
                ops.push(Operator::I32Add);
            }
        }
    }

    /// Transform i32.sub into equivalent operations
    fn transform_i32_sub(&mut self, ops: &mut Vec<Operator>) {
        self.insert_dead_code(ops);
        ops.push(Operator::I32Sub);
        if self.rng.gen_bool(0.5) {
            self.insert_dead_code(ops);
        }
    }

    /// Transform i32.const into computed value
    fn transform_i32_const(&mut self, ops: &mut Vec<Operator>, value: i32) {
        let pattern = self.rng.gen_range(0..4);

        match pattern {
            0 => {
                // value = (value + X) - X
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: value.wrapping_add(x) });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Sub);
            }
            1 => {
                // value = (value ^ X) ^ X
                let x = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: value ^ x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Xor);
            }
            2 => {
                // value = value * 1 (with computed 1)
                // 1 = (X / X) where X != 0
                ops.push(Operator::I32Const { value });
                let x = self.rng.gen_range(1..1000) as i32;
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32Const { value: x });
                ops.push(Operator::I32DivS);
                ops.push(Operator::I32Mul);
            }
            3 => {
                // value = ~(~value)
                ops.push(Operator::I32Const { value: !value });
                ops.push(Operator::I32Const { value: -1 });
                ops.push(Operator::I32Xor); // XOR with -1 is bitwise NOT
            }
            _ => {
                ops.push(Operator::I32Const { value });
            }
        }
    }

    /// Insert stack-neutral operations (push and pop equal amounts)
    fn insert_stack_neutral_ops(&mut self, ops: &mut Vec<Operator>) {
        let pattern = self.rng.gen_range(0..4);

        match pattern {
            0 => {
                // Push two, compute, drop
                let a = self.rng.gen::<i32>();
                let b = self.rng.gen::<i32>();
                ops.push(Operator::I32Const { value: a });
                ops.push(Operator::I32Const { value: b });
                ops.push(Operator::I32And);
                ops.push(Operator::Drop);
            }
            1 => {
                // Comparison that's always true, then drop
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::I32Const { value: 0 });
                ops.push(Operator::I32Eq);
                ops.push(Operator::Drop);
            }
            2 => {
                // Memory size (if memory exists) then drop
                ops.push(Operator::MemorySize { mem: 0 });
                ops.push(Operator::Drop);
            }
            _ => {
                ops.push(Operator::Nop);
            }
        }
    }

    /// Add stack-based obfuscation
    #[allow(dead_code)]
    pub fn add_stack_confusion(&mut self, ops: &mut Vec<Operator>) {
        let patterns = vec![
            // Pattern 1: add 0 (no change to value)
            vec![
                Operator::I32Const { value: 0 },
                Operator::I32Add,
            ],
            // Pattern 2: multiply by 1 (no change)
            vec![
                Operator::I32Const { value: 1 },
                Operator::I32Mul,
            ],
            // Pattern 3: XOR with 0 (no change)
            vec![
                Operator::I32Const { value: 0 },
                Operator::I32Xor,
            ],
        ];

        let pattern = &patterns[self.rng.gen_range(0..patterns.len())];
        for op in pattern {
            ops.push(op.clone());
        }
    }

    /// Create a bogus conditional block that's always taken/not taken
    pub fn create_bogus_conditional<'b>(&mut self, inner_ops: Vec<Operator<'b>>) -> Vec<Operator<'b>> {
        let mut result = Vec::new();

        // Always-true condition: (1 == 1)
        result.push(Operator::I32Const { value: 1 });
        result.push(Operator::I32Const { value: 1 });
        result.push(Operator::I32Eq);

        // If block
        result.push(Operator::If {
            blockty: wasmparser::BlockType::Empty,
        });

        // Real code goes in the "then" branch
        result.extend(inner_ops);

        // Else branch with unreachable (never executed)
        result.push(Operator::Else);
        result.push(Operator::Unreachable);

        result.push(Operator::End);

        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_obfuscate_function() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = CodeObfuscator::new(&mut rng);

        let original_ops = vec![
            Operator::I32Const { value: 42 },
            Operator::LocalSet { local_index: 0 },
            Operator::LocalGet { local_index: 0 },
            Operator::Return,
        ];

        let obfuscated = obfuscator.obfuscate_function(&original_ops).unwrap();
        assert!(obfuscated.len() >= original_ops.len());
    }

    #[test]
    fn test_insert_dead_code() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = CodeObfuscator::new(&mut rng);

        let mut ops = Vec::new();
        obfuscator.insert_dead_code(&mut ops);
        assert!(!ops.is_empty());
    }

    #[test]
    fn test_opaque_predicate() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = CodeObfuscator::new(&mut rng);

        let mut ops = Vec::new();
        obfuscator.insert_opaque_predicate(&mut ops);
        assert!(!ops.is_empty());
    }

    #[test]
    fn test_advanced_obfuscation() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = CodeObfuscator::new(&mut rng);

        let original_ops = vec![
            Operator::I32Const { value: 10 },
            Operator::I32Const { value: 20 },
            Operator::I32Add,
            Operator::Drop,
        ];

        let obfuscated = obfuscator.obfuscate_advanced(&original_ops).unwrap();
        assert!(obfuscated.len() >= original_ops.len());
    }

    #[test]
    fn test_config() {
        let config = CodeObfuscationConfig {
            dead_code_probability: 0.5,
            opaque_predicates: true,
            arithmetic_transforms: true,
            stack_confusion: true,
            intensity: 8,
        };

        let mut rng = StdRng::seed_from_u64(42);
        let obfuscator = CodeObfuscator::with_config(&mut rng, config);

        assert_eq!(obfuscator.config.intensity, 8);
    }
}
