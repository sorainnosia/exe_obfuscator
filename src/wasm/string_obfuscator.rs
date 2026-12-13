//! Enhanced String Obfuscation Module
//!
//! Provides multiple layers of string encryption:
//! - Layer 1: Fixed XOR encryption
//! - Layer 2: Rolling XOR with incrementing key
//! - Layer 3: Position-based XOR
//! - Layer 4: Optional byte shuffling (for advanced mode)

use rand::Rng;
use rand::rngs::StdRng;

/// String obfuscation configuration
#[derive(Clone, Debug)]
pub struct StringObfuscationConfig {
    /// Enable multi-layer encryption
    pub multi_layer: bool,
    /// Enable position-based encoding
    pub position_encoding: bool,
    /// Custom XOR key (None = random)
    pub custom_key: Option<u8>,
    /// Rolling key increment
    pub roll_increment: u8,
}

impl Default for StringObfuscationConfig {
    fn default() -> Self {
        Self {
            multi_layer: true,
            position_encoding: true,
            custom_key: None,
            roll_increment: 0x1B,
        }
    }
}

pub struct StringObfuscator<'a> {
    rng: &'a mut StdRng,
    config: StringObfuscationConfig,
}

/// Result of string encryption with all necessary decryption parameters
#[derive(Clone, Debug)]
pub struct EncryptionResult {
    /// Encrypted data
    pub data: Vec<u8>,
    /// Primary XOR key
    pub xor_key: u8,
    /// Rolling key increment
    pub roll_increment: u8,
    /// Whether position encoding was used
    pub position_encoded: bool,
    /// Number of encryption layers applied
    pub layers: u8,
}

impl<'a> StringObfuscator<'a> {
    pub fn new(rng: &'a mut StdRng) -> Self {
        Self {
            rng,
            config: StringObfuscationConfig::default(),
        }
    }

    pub fn with_config(rng: &'a mut StdRng, config: StringObfuscationConfig) -> Self {
        Self { rng, config }
    }

    /// Simple XOR obfuscation (legacy, single layer)
    pub fn obfuscate_data(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        let key: u8 = self.config.custom_key.unwrap_or_else(|| self.rng.gen());
        data.iter().map(|&byte| byte ^ key).collect()
    }

    /// Advanced multi-layer encryption
    pub fn obfuscate_advanced(&mut self, data: &[u8]) -> EncryptionResult {
        if data.is_empty() {
            return EncryptionResult {
                data: Vec::new(),
                xor_key: 0,
                roll_increment: 0,
                position_encoded: false,
                layers: 0,
            };
        }

        let xor_key: u8 = self.config.custom_key.unwrap_or_else(|| self.rng.gen());
        let roll_increment = self.config.roll_increment;
        let mut layers = 0u8;

        // Layer 1: Fixed XOR
        let mut result: Vec<u8> = data.iter().map(|&b| b ^ xor_key).collect();
        layers += 1;

        // Layer 2: Rolling XOR (if multi-layer enabled)
        if self.config.multi_layer {
            let mut rolling_key = xor_key;
            for byte in &mut result {
                *byte ^= rolling_key;
                rolling_key = rolling_key.wrapping_add(roll_increment);
            }
            layers += 1;
        }

        // Layer 3: Position-based encoding
        if self.config.position_encoding {
            for (i, byte) in result.iter_mut().enumerate() {
                *byte ^= (i & 0xFF) as u8;
            }
            layers += 1;
        }

        EncryptionResult {
            data: result,
            xor_key,
            roll_increment,
            position_encoded: self.config.position_encoding,
            layers,
        }
    }

    /// Encrypt with byte scrambling (reversible)
    /// This adds an additional layer by scrambling byte positions
    pub fn obfuscate_with_scramble(&mut self, data: &[u8]) -> EncryptionResult {
        if data.is_empty() {
            return EncryptionResult {
                data: Vec::new(),
                xor_key: 0,
                roll_increment: 0,
                position_encoded: false,
                layers: 0,
            };
        }

        // First apply standard multi-layer encryption
        let mut result = self.obfuscate_advanced(data);

        // Then apply pair-wise swap for even indices
        // This is reversible by applying the same operation
        if result.data.len() >= 2 {
            for i in (0..result.data.len() - 1).step_by(2) {
                result.data.swap(i, i + 1);
            }
            result.layers += 1;
        }

        result
    }

    /// For more advanced obfuscation, use a rolling XOR key
    #[allow(dead_code)]
    pub fn obfuscate_data_rolling(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        let mut obfuscated = Vec::with_capacity(data.len());
        let mut key: u8 = self.rng.gen();

        for &byte in data {
            let obfuscated_byte = byte ^ key;
            obfuscated.push(obfuscated_byte);
            key = key.wrapping_add(self.config.roll_increment);
        }

        obfuscated
    }

    /// Obfuscate with substitution cipher
    #[allow(dead_code)]
    pub fn obfuscate_data_substitution(&mut self, data: &[u8]) -> Vec<u8> {
        if data.is_empty() {
            return Vec::new();
        }

        // Create a random substitution table
        let mut substitution_table: Vec<u8> = (0..=255).collect();

        // Fisher-Yates shuffle
        for i in (1..=255).rev() {
            let j = self.rng.gen_range(0..=i);
            substitution_table.swap(i, j);
        }

        // Apply substitution
        data.iter()
            .map(|&byte| substitution_table[byte as usize])
            .collect()
    }

    /// Generate decryption parameters as WASM globals or constants
    pub fn get_decrypt_constants(&self, result: &EncryptionResult) -> Vec<(String, i32)> {
        vec![
            ("__decrypt_xor_key".to_string(), result.xor_key as i32),
            ("__decrypt_roll_inc".to_string(), result.roll_increment as i32),
            ("__decrypt_layers".to_string(), result.layers as i32),
            ("__decrypt_pos_enc".to_string(), if result.position_encoded { 1 } else { 0 }),
        ]
    }
}

/// Standalone function for simple XOR encryption with a given key
pub fn xor_encrypt(data: &[u8], key: u8) -> Vec<u8> {
    data.iter().map(|&b| b ^ key).collect()
}

/// Multi-layer encryption function (matches decryption in advanced_protection.rs)
pub fn multi_layer_encrypt(data: &[u8], xor_key: u8, roll_increment: u8) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }

    // Layer 1: Fixed XOR
    let mut result: Vec<u8> = data.iter().map(|&b| b ^ xor_key).collect();

    // Layer 2: Rolling XOR
    let mut rolling_key = xor_key;
    for byte in &mut result {
        *byte ^= rolling_key;
        rolling_key = rolling_key.wrapping_add(roll_increment);
    }

    // Layer 3: Position-based XOR
    for (i, byte) in result.iter_mut().enumerate() {
        *byte ^= (i & 0xFF) as u8;
    }

    result
}

/// Verify that encryption is reversible
pub fn verify_encryption(original: &[u8], xor_key: u8, roll_increment: u8) -> bool {
    let encrypted = multi_layer_encrypt(original, xor_key, roll_increment);
    let decrypted = multi_layer_decrypt(&encrypted, xor_key, roll_increment);
    original == decrypted.as_slice()
}

/// Multi-layer decryption (for verification)
fn multi_layer_decrypt(data: &[u8], xor_key: u8, roll_increment: u8) -> Vec<u8> {
    if data.is_empty() {
        return Vec::new();
    }

    let mut result = data.to_vec();

    // Layer 3 reverse: Position-based XOR (same operation)
    for (i, byte) in result.iter_mut().enumerate() {
        *byte ^= (i & 0xFF) as u8;
    }

    // Layer 2 reverse: Rolling XOR (same operation)
    let mut rolling_key = xor_key;
    for byte in &mut result {
        *byte ^= rolling_key;
        rolling_key = rolling_key.wrapping_add(roll_increment);
    }

    // Layer 1 reverse: Fixed XOR (same operation)
    for byte in &mut result {
        *byte ^= xor_key;
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::SeedableRng;

    #[test]
    fn test_obfuscate_data() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = StringObfuscator::new(&mut rng);

        let original = b"Hello, World!";
        let obfuscated = obfuscator.obfuscate_data(original);

        assert_ne!(obfuscated, original);
        assert_eq!(obfuscated.len(), original.len());
    }

    #[test]
    fn test_obfuscate_empty() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = StringObfuscator::new(&mut rng);

        let original = b"";
        let obfuscated = obfuscator.obfuscate_data(original);

        assert_eq!(obfuscated.len(), 0);
    }

    #[test]
    fn test_obfuscate_rolling() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = StringObfuscator::new(&mut rng);

        let original = b"Test string for rolling XOR";
        let obfuscated = obfuscator.obfuscate_data_rolling(original);

        assert_ne!(obfuscated, original);
        assert_eq!(obfuscated.len(), original.len());
    }

    #[test]
    fn test_multi_layer_encryption() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = StringObfuscator::new(&mut rng);

        let original = b"Test multi-layer encryption";
        let result = obfuscator.obfuscate_advanced(original);

        assert_ne!(result.data, original);
        assert_eq!(result.data.len(), original.len());
        assert!(result.layers >= 2);
    }

    #[test]
    fn test_encryption_reversibility() {
        let original = b"Test reversible encryption!";
        let xor_key = 0x42;
        let roll_increment = 0x1B;

        assert!(verify_encryption(original, xor_key, roll_increment));
    }

    #[test]
    fn test_scramble_encryption() {
        let mut rng = StdRng::seed_from_u64(42);
        let mut obfuscator = StringObfuscator::new(&mut rng);

        let original = b"Scramble test string";
        let result = obfuscator.obfuscate_with_scramble(original);

        assert_ne!(result.data, original);
        assert_eq!(result.data.len(), original.len());
        assert!(result.layers >= 3);
    }
}
