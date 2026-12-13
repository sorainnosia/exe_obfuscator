use anyhow::{Context, Result};
use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};
use std::collections::HashMap;

/// Information about a string reference found in code
#[derive(Debug, Clone)]
pub struct StringReference {
    pub code_offset: usize,      // Offset in code section where reference is
    pub instruction_rva: u32,     // RVA of the instruction
    pub string_rva: u32,          // RVA of the string being referenced
    pub instruction_length: usize, // Length of the instruction
    pub instruction_bytes: Vec<u8>, // Original instruction bytes
}

/// Read (is_64, image_base) from the PE optional header.
pub fn pe_bitness_and_base(pe_data: &[u8], pe_header_offset: usize) -> (bool, u64) {
    let opt = pe_header_offset + 24;
    if opt + 32 > pe_data.len() {
        return (true, 0x1_4000_0000);
    }
    let magic = u16::from_le_bytes([pe_data[opt], pe_data[opt + 1]]);
    if magic == 0x20B {
        let base = u64::from_le_bytes(pe_data[opt + 24..opt + 32].try_into().unwrap());
        (true, base)
    } else {
        let base = u32::from_le_bytes(pe_data[opt + 28..opt + 32].try_into().unwrap()) as u64;
        (false, base)
    }
}

/// Disassemble code section and find all string references.
/// `is_64` selects the decoder mode; on 32-bit images strings are referenced
/// by ABSOLUTE virtual address (push offset / mov reg, offset / [VA]) rather
/// than RIP-relative lea, so immediates and absolute memory displacements are
/// matched against image_base + rva. The old always-64 decoder found zero
/// x86 references, which let the "unreferenced-only" encryptor encrypt live
/// strings (observed: x86 --encrypt-strings printed ciphertext).
pub fn find_string_references(
    code_data: &[u8],
    code_rva: u32,
    string_rvas: &[u32],
    is_64: bool,
    image_base: u64,
) -> Result<Vec<StringReference>> {
    let mut references = Vec::new();
    let mut decoder = Decoder::with_ip(if is_64 { 64 } else { 32 }, code_data, code_rva as u64, DecoderOptions::NONE);

    // VA -> rva lookup for the x86 absolute-reference scan
    let va_map: std::collections::HashMap<u64, u32> =
        string_rvas.iter().map(|&r| (image_base.wrapping_add(r as u64), r)).collect();

    while decoder.can_decode() {
        let instruction = decoder.decode();
        let ip = instruction.ip() as u32;

        let hit = if is_64 {
            check_instruction_for_string_ref(&instruction, string_rvas, code_rva)
        } else {
            check_instruction_for_string_ref_x86(&instruction, &va_map)
        };
        if let Some(string_rva) = hit {
            references.push(StringReference {
                code_offset: (ip - code_rva) as usize,
                instruction_rva: ip,
                string_rva,
                instruction_length: instruction.len(),
                instruction_bytes: code_data[((ip - code_rva) as usize)..((ip - code_rva) as usize + instruction.len())].to_vec(),
            });
        }
    }

    Ok(references)
}

/// x86: any immediate operand or absolute memory displacement equal to a
/// string VA marks the string referenced (push offset s; mov r, offset s;
/// mov r, [s]; cmp [s], ...). Over-matching is the safe direction here -
/// a false "referenced" only means the string stays plaintext.
fn check_instruction_for_string_ref_x86(
    instruction: &Instruction,
    va_map: &std::collections::HashMap<u64, u32>,
) -> Option<u32> {
    for i in 0..instruction.op_count() {
        match instruction.op_kind(i) {
            OpKind::Immediate32 => {
                if let Some(&r) = va_map.get(&(instruction.immediate32() as u64)) {
                    return Some(r);
                }
            }
            OpKind::Immediate8to32 => {
                let v = instruction.immediate8to32() as u32 as u64;
                if let Some(&r) = va_map.get(&v) {
                    return Some(r);
                }
            }
            OpKind::Memory => {
                // absolute addressing only (no base/index register)
                if instruction.memory_base() == Register::None && instruction.memory_index() == Register::None {
                    let disp = instruction.memory_displacement32() as u64;
                    if let Some(&r) = va_map.get(&disp) {
                        return Some(r);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

/// Check if an instruction references a string
fn check_instruction_for_string_ref(
    instruction: &Instruction,
    string_rvas: &[u32],
    code_rva: u32,
) -> Option<u32> {
    // Check for LEA (Load Effective Address) instructions
    // These are common for loading string addresses
    if instruction.mnemonic() == iced_x86::Mnemonic::Lea {
        // Check if it's a RIP-relative address
        if instruction.op0_kind() == OpKind::Register &&
           instruction.op1_kind() == OpKind::Memory {

            let mem = instruction.memory_displacement64();
            let target_rva = calculate_rip_relative_target(instruction, mem);

            // Check if this target matches any of our string RVAs
            for &string_rva in string_rvas {
                if target_rva == string_rva {
                    return Some(string_rva);
                }
            }
        }
    }

    // Check for MOV instructions that load addresses
    if instruction.mnemonic() == iced_x86::Mnemonic::Mov {
        if instruction.op0_kind() == OpKind::Register &&
           instruction.op1_kind() == OpKind::Memory {

            let mem = instruction.memory_displacement64();
            let target_rva = calculate_rip_relative_target(instruction, mem);

            for &string_rva in string_rvas {
                if target_rva == string_rva {
                    return Some(string_rva);
                }
            }
        }
    }

    None
}

/// Calculate the target RVA of a RIP-relative instruction
fn calculate_rip_relative_target(instruction: &Instruction, displacement: u64) -> u32 {
    let next_ip = instruction.next_ip();
    let target = next_ip.wrapping_add(displacement);
    target as u32
}

/// Patch an instruction to call a decryption stub instead of accessing string directly
pub fn patch_instruction_to_decrypt_stub(
    code_data: &mut [u8],
    reference: &StringReference,
    decrypt_stub_rva: u32,
) -> Result<()> {
    let instruction_offset = reference.code_offset;
    let instruction_rva = reference.instruction_rva;

    // Calculate offset to decrypt stub from current instruction
    let next_ip = instruction_rva + reference.instruction_length as u32;
    let call_offset = (decrypt_stub_rva as i64) - (next_ip as i64);

    // Generate new instruction: call rel32 to decrypt stub
    // Opcode: E8 (CALL rel32)
    let call_instruction = generate_call_instruction(call_offset as i32);

    // If original instruction was longer, fill remainder with NOPs
    let original_len = reference.instruction_length;
    let new_len = call_instruction.len();

    if new_len <= original_len {
        // Write new call instruction
        code_data[instruction_offset..instruction_offset + new_len]
            .copy_from_slice(&call_instruction);

        // Fill remaining bytes with NOPs
        for i in new_len..original_len {
            code_data[instruction_offset + i] = 0x90; // NOP
        }
    } else {
        // Instruction too long - need more complex handling
        anyhow::bail!("New instruction longer than original - need code expansion");
    }

    Ok(())
}

/// Generate a CALL rel32 instruction
fn generate_call_instruction(offset: i32) -> Vec<u8> {
    let mut bytes = vec![0xE8]; // CALL opcode
    bytes.extend_from_slice(&offset.to_le_bytes());
    bytes
}

/// More advanced: Replace LEA with CALL and preserve destination register
pub fn generate_call_and_move(
    original_dest_reg: Register,
    stub_rva: u32,
    instruction_rva: u32,
    instruction_len: usize,
) -> Vec<u8> {
    let mut code = Vec::new();

    // Calculate call offset
    let next_ip = instruction_rva + instruction_len as u32;
    let call_offset = (stub_rva as i64) - (next_ip as i64 + 5); // +5 for CALL instruction

    // CALL stub
    code.push(0xE8);
    code.extend_from_slice(&(call_offset as i32).to_le_bytes());

    // The stub returns decrypted string address in RAX
    // If original destination wasn't RAX, move it
    if original_dest_reg != Register::RAX && original_dest_reg != Register::EAX {
        // MOV dest, RAX
        match original_dest_reg {
            Register::RCX => code.extend_from_slice(&[0x48, 0x89, 0xC1]), // mov rcx, rax
            Register::RDX => code.extend_from_slice(&[0x48, 0x89, 0xC2]), // mov rdx, rax
            Register::RBX => code.extend_from_slice(&[0x48, 0x89, 0xC3]), // mov rbx, rax
            Register::RSI => code.extend_from_slice(&[0x48, 0x89, 0xC6]), // mov rsi, rax
            Register::RDI => code.extend_from_slice(&[0x48, 0x89, 0xC7]), // mov rdi, rax
            Register::R8 => code.extend_from_slice(&[0x49, 0x89, 0xC0]),  // mov r8, rax
            Register::R9 => code.extend_from_slice(&[0x49, 0x89, 0xC1]),  // mov r9, rax
            _ => {
                // For other registers, just leave in RAX
                // Most uses will work with RAX anyway
            }
        }
    }

    code
}

/// Find all string RVAs in data sections
pub fn scan_for_string_rvas(
    data: &[u8],
    section_rva: u32,
    section_offset: usize,
    section_size: usize,
) -> Vec<(u32, usize)> {
    let mut string_rvas = Vec::new();
    let mut current_string_start = None;
    let mut current_string_len = 0;

    for i in 0..section_size {
        if section_offset + i >= data.len() {
            break;
        }

        let byte = data[section_offset + i];

        if byte >= 0x20 && byte <= 0x7E || byte == b'\n' || byte == b'\r' || byte == b'\t' {
            if current_string_start.is_none() {
                current_string_start = Some(i);
                current_string_len = 0;
            }
            current_string_len += 1;
        } else if byte == 0 && current_string_len >= 4 {
            // Found null-terminated string
            if let Some(start) = current_string_start {
                let string_rva = section_rva + start as u32;
                string_rvas.push((string_rva, current_string_len));
            }
            current_string_start = None;
            current_string_len = 0;
        } else {
            current_string_start = None;
            current_string_len = 0;
        }
    }

    string_rvas
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_call_generation() {
        let call = generate_call_instruction(0x1000);
        assert_eq!(call.len(), 5);
        assert_eq!(call[0], 0xE8);
    }

    #[test]
    fn test_rip_relative() {
        // Test calculation (simplified)
        let offset = 0x1000i32;
        let call = generate_call_instruction(offset);
        let decoded_offset = i32::from_le_bytes([call[1], call[2], call[3], call[4]]);
        assert_eq!(decoded_offset, offset);
    }
}
