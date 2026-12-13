use anyhow::Result;
use rand::Rng;

/// Encrypted string metadata
#[derive(Debug, Clone)]
pub struct EncryptedString {
    pub original_offset: usize,
    pub encrypted_offset: usize,
    pub length: usize,
    pub xor_key: u8,
    pub decrypt_stub_rva: u32,
}

/// Generate x86-64 assembly for string decryption stub
/// This stub decrypts a string in-place when called
pub fn generate_decrypt_stub(encrypted_rva: u32, length: usize, xor_key: u8) -> Vec<u8> {
    let mut code = Vec::new();

    // Push registers we'll use
    code.extend_from_slice(&[
        0x50,                   // push rax
        0x51,                   // push rcx
        0x52,                   // push rdx
    ]);

    // Get string address in rax
    // lea rax, [rip + offset_to_string]
    let offset_to_string = calculate_rip_relative_offset(&code, encrypted_rva);
    code.push(0x48); // REX.W
    code.push(0x8D); // LEA
    code.push(0x05); // ModRM for [rip + disp32]
    code.extend_from_slice(&offset_to_string.to_le_bytes());

    // Set counter in rcx
    // mov rcx, length
    code.push(0x48); // REX.W
    code.push(0xC7); // MOV r64, imm32
    code.push(0xC1); // rcx
    code.extend_from_slice(&(length as u32).to_le_bytes());

    // Set XOR key in dl
    // mov dl, xor_key
    code.extend_from_slice(&[
        0xB2, xor_key,         // mov dl, imm8
    ]);

    // Decryption loop
    // .loop:
    let loop_start = code.len();
    code.extend_from_slice(&[
        0x30, 0x10,            // xor byte [rax], dl
        0x48, 0xFF, 0xC0,      // inc rax
        0x48, 0xFF, 0xC9,      // dec rcx
        0x75, 0xF6,            // jnz .loop (relative -10 bytes)
    ]);

    // Pop registers
    code.extend_from_slice(&[
        0x5A,                   // pop rdx
        0x59,                   // pop rcx
        0x58,                   // pop rax
    ]);

    // Return decrypted string address
    // lea rax, [rip + offset_to_string_from_here]
    let offset_from_here = calculate_rip_relative_offset(&code, encrypted_rva);
    code.push(0x48); // REX.W
    code.push(0x8D); // LEA
    code.push(0x05); // ModRM
    code.extend_from_slice(&offset_from_here.to_le_bytes());

    code.push(0xC3);           // ret

    code
}

/// Calculate RIP-relative offset for x86-64
fn calculate_rip_relative_offset(current_code: &[u8], target_rva: u32) -> i32 {
    // This is simplified - in reality we need the actual RVA of where this code will be
    // For now, return a placeholder that will be fixed up later
    target_rva as i32
}

/// Generate a more compact inline decryption stub
/// This version is smaller but doesn't preserve registers as carefully
pub fn generate_inline_decrypt_stub(encrypted_rva: u32, length: usize, xor_key: u8) -> Vec<u8> {
    let mut code = Vec::new();

    // Simpler version: assume string address is already in a register
    // Just XOR in place

    // push rax
    code.push(0x50);

    // mov al, xor_key
    code.extend_from_slice(&[0xB0, xor_key]);

    // lea rdi, [rip + offset]
    code.extend_from_slice(&[0x48, 0x8D, 0x3D]);
    code.extend_from_slice(&(encrypted_rva as i32).to_le_bytes());

    // mov ecx, length
    code.push(0xB9);
    code.extend_from_slice(&(length as u32).to_le_bytes());

    // .loop: xor [rdi], al; inc rdi; dec ecx; jnz .loop
    code.extend_from_slice(&[
        0x30, 0x07,            // xor [rdi], al
        0x48, 0xFF, 0xC7,      // inc rdi
        0xFF, 0xC9,            // dec ecx
        0x75, 0xF7,            // jnz .loop
    ]);

    // pop rax
    code.push(0x58);

    // ret
    code.push(0xC3);

    code
}

/// Shared decryption function that can be called for all strings
/// More space-efficient: one function + multiple data entries
pub fn generate_shared_decrypt_function() -> Vec<u8> {
    let mut code = Vec::new();

    // Function signature: decrypt_string(char* str, size_t len, uint8_t key)
    // Windows x64 calling convention: RCX = str, RDX = len, R8B = key

    // Preserve registers
    code.extend_from_slice(&[
        0x50,                   // push rax
        0x51,                   // push rcx
    ]);

    // Move parameters to working registers
    // rax = str (already in rcx)
    code.extend_from_slice(&[
        0x48, 0x89, 0xC8,      // mov rax, rcx
    ]);

    // rcx = len (already in rdx)
    code.extend_from_slice(&[
        0x48, 0x89, 0xD1,      // mov rcx, rdx
    ]);

    // dl = key (already in r8b)
    code.extend_from_slice(&[
        0x44, 0x88, 0xC2,      // mov dl, r8b
    ]);

    // Decryption loop
    // .loop:
    code.extend_from_slice(&[
        0x30, 0x10,            // xor byte [rax], dl
        0x48, 0xFF, 0xC0,      // inc rax
        0x48, 0xFF, 0xC9,      // dec rcx
        0x75, 0xF6,            // jnz .loop
    ]);

    // Restore registers
    code.extend_from_slice(&[
        0x59,                   // pop rcx
        0x58,                   // pop rax
    ]);

    // Return (original string pointer is in rcx, now decrypted)
    code.extend_from_slice(&[
        0x48, 0x89, 0xC8,      // mov rax, rcx (return value)
        0xC3,                   // ret
    ]);

    code
}

/// Generate a call stub that calls the shared decrypt function
pub fn generate_decrypt_call_stub(
    string_rva: u32,
    length: usize,
    xor_key: u8,
    decrypt_func_rva: u32,
    stub_rva: u32,
) -> Vec<u8> {
    let mut code = Vec::new();

    // Load parameters for decrypt_string(str, len, key)

    // lea rcx, [rip + string_offset]  ; RCX = string pointer
    code.extend_from_slice(&[0x48, 0x8D, 0x0D]);
    let string_offset = (string_rva as i32) - (stub_rva as i32) - (code.len() as i32) - 4;
    code.extend_from_slice(&string_offset.to_le_bytes());

    // mov rdx, length  ; RDX = length
    code.extend_from_slice(&[0x48, 0xC7, 0xC2]);
    code.extend_from_slice(&(length as u32).to_le_bytes());

    // mov r8b, key  ; R8 = XOR key
    code.extend_from_slice(&[0x41, 0xB0, xor_key]);

    // call decrypt_function
    code.push(0xE8); // call rel32
    let call_offset = (decrypt_func_rva as i32) - (stub_rva as i32) - (code.len() as i32) - 4;
    code.extend_from_slice(&call_offset.to_le_bytes());

    // return address in rax
    code.push(0xC3); // ret

    code
}

/// Test function to verify stub generation
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stub_generation() {
        let stub = generate_decrypt_stub(0x1000, 10, 0x42);
        assert!(stub.len() > 0);
        assert!(stub.len() < 100); // Should be compact
    }

    #[test]
    fn test_shared_function() {
        let func = generate_shared_decrypt_function();
        assert!(func.len() > 0);
        assert!(func.len() < 50);
    }
}