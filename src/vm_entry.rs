//! Entry-stub virtualization: a custom fetch-decrypt-execute VM that runs
//! the first instructions of the original entry point out of an encrypted
//! table, so the entry prologue never appears as code in the image.
//!
//! How it works: the first `max_instrs` entry-point instructions that are
//! safe to copy verbatim (no RIP-relative operand on x64, no relocation-
//! covered bytes on either arch, no branch/call, length <= 11) are packed
//! one per 16-byte table slot as [instruction + 0x90 padding][jmp rel32 back
//! to the interpreter loop]. The whole slot is XOR-encrypted with a per-slot
//! key. The entry point is redirected to an interpreter that loops:
//! VirtualProtect(scratch, RWX) -> decrypt slot into the scratch area ->
//! VirtualProtect(scratch, RX) -> jmp scratch (the copied instruction runs
//! and its tail jumps back). When the table is exhausted the interpreter
//! jumps to OEP+consumed and the program continues normally.
//!
//! Register/flag transparency (v2): EVERY general-purpose register and the
//! flags are saved on the stack around each dispatch, so the emulated
//! instructions observe exactly the state the previous one produced -
//! including flag consumers (cmp ... jcc across the boundary) and volatile
//! registers. v1 kept interpreter state in rbx/r12-r15 and let the
//! VirtualProtect calls clobber the volatile registers between copied
//! instructions, which silently corrupted any entry whose early instructions
//! fed later ones. All jumps (dispatch + continuation) are direct rel32, so
//! no register is needed to transfer control and ASLR is unaffected.
//!
//! Restrictions: copied instructions must not contain relocation-covered
//! bytes (an absolute address would be rebased only at its original
//! location) and, on x64, must not be RIP-relative.

use anyhow::Result;

use crate::advanced_obfuscator::PEFile;
use crate::pe_injector::PEInjector;

/// RVAs covered by base relocations (HIGHLOW=3 -> 4 bytes, DIR64=10 -> 8).
fn reloc_sites(pe: &PEFile) -> Vec<(u32, u32)> {
    let mut out = Vec::new();
    let opt = pe.pe_header_offset + 24;
    if opt + 112 > pe.data.len() { return out }
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    let dd = opt + if magic == 0x20B { 112 } else { 96 };
    if dd + 6 * 8 > pe.data.len() { return out }
    let rva = u32::from_le_bytes(pe.data[dd + 5 * 8..dd + 5 * 8 + 4].try_into().unwrap());
    let size = u32::from_le_bytes(pe.data[dd + 5 * 8 + 4..dd + 6 * 8].try_into().unwrap());
    if rva == 0 || size < 8 { return out }
    let Some(mut off) = crate::dotnet::rva_to_file_offset(pe, rva) else { return out };
    let end = (off + size as usize).min(pe.data.len());
    while off + 8 <= end {
        let page = u32::from_le_bytes(pe.data[off..off + 4].try_into().unwrap());
        let bsz = u32::from_le_bytes(pe.data[off + 4..off + 8].try_into().unwrap()) as usize;
        if bsz < 8 || off + bsz > end { break }
        let mut e = off + 8;
        while e + 2 <= off + bsz {
            let ent = u16::from_le_bytes(pe.data[e..e + 2].try_into().unwrap());
            let ty = ent >> 12;
            let r = page + (ent & 0xFFF) as u32;
            match ty {
                3 => out.push((r, 4)),
                10 => out.push((r, 8)),
                _ => {}
            }
            e += 2;
        }
        off += bsz;
    }
    out
}

struct Item { bytes: Vec<u8> }

/// Walk the entry point and collect the virtualizable prefix.
fn collect_items(pe: &PEFile, oep_rva: u32, oep_off: usize, bitness: u32, max_instrs: usize) -> (Vec<Item>, u32) {
    let relocs = reloc_sites(pe);
    let mut items: Vec<Item> = Vec::new();
    let mut consumed = 0u32;
    let avail = &pe.data[oep_off..(oep_off + 256).min(pe.data.len())];
    let mut decoder = iced_x86::Decoder::with_ip(
        bitness, avail, oep_rva as u64, iced_x86::DecoderOptions::NONE);
    while decoder.can_decode() && items.len() < max_instrs {
        let ins = decoder.decode();
        if ins.is_invalid() { break }
        if ins.flow_control() != iced_x86::FlowControl::Next { break }
        if bitness == 64 && ins.is_ip_rel_memory_operand() { break }
        let len = ins.len();
        if len == 0 || len > 11 { break }
        let off = ins.ip() as usize - oep_rva as usize;
        if off + len > avail.len() { break }
        let irva = oep_rva + off as u32;
        if relocs.iter().any(|&(r, l)| irva < r + l && r < irva + len as u32) { break }
        items.push(Item { bytes: avail[off..off + len].to_vec() });
        consumed += len as u32;
    }
    (items, consumed)
}

pub fn virtualize_entry(pe: &mut PEFile, max_instrs: usize) -> Result<bool> {
    let opt = pe.pe_header_offset + 24;
    if opt + 64 > pe.data.len() { return Ok(false) }
    let magic = u16::from_le_bytes([pe.data[opt], pe.data[opt + 1]]);
    if magic != 0x20B {
        return virtualize_entry_x86(pe, max_instrs);
    }
    virtualize_entry_x64(pe, max_instrs)
}

fn virtualize_entry_x64(pe: &mut PEFile, max_instrs: usize) -> Result<bool> {
    let opt = pe.pe_header_offset + 24;
    let oep_rva = u32::from_le_bytes(pe.data[opt + 16..opt + 20].try_into().unwrap());
    if oep_rva == 0 { return Ok(false) }
    let Some(oep_off) = crate::dotnet::rva_to_file_offset(pe, oep_rva) else {
        println!("  [i] VM entry: OEP rva {oep_rva:#x} unmapped");
        return Ok(false);
    };
    let (items, consumed) = collect_items(pe, oep_rva, oep_off, 64, max_instrs);
    if items.is_empty() {
        println!("  [i] VM entry: no safe entry instructions to virtualize");
        return Ok(false);
    }

    // no VirtualProtect: the .vmx section is born RWX, and a VP protection
    // flip is PAGE-granular - flipping the scratch to RX made the whole
    // page (code + frame slots) read-only and the next frame write faulted
    let Some(stub_rva) = crate::advanced_protection::AdvancedProtection::predict_next_section_rva(pe) else { return Ok(false) };

    let key_base: u64 = rand::Rng::gen(&mut crate::obf_rng::rng());
    let mut c: Vec<u8> = Vec::with_capacity(640);
    // fixups: (operand offset, marker). 0xFFFF_FF00+n = absolute RVA of slot n;
    // 0xFFFF_FF80+n = delta (slot n RVA - loop-anchor RVA). 0xFFFF_FFE0/1 =
    // rel32 jump targets (scratch / continuation).
    let mut fix: Vec<(usize, u32)> = Vec::new();
    macro_rules! d32 { ($m:expr) => {{ fix.push((c.len(), $m)); c.extend_from_slice(&0u32.to_le_bytes()); }} }
    const M_TAB: u32 = 0xFFFF_FF00; const M_SCR: u32 = 0xFFFF_FF01;
    const M_VPS: u32 = 0xFFFF_FF02; const M_VP: u32 = 0xFFFF_FF03;
    const M_KEYB: u32 = 0xFFFF_FF04; const M_KEY: u32 = 0xFFFF_FF05;
    const M_SLOT: u32 = 0xFFFF_FF06; const M_IDX: u32 = 0xFFFF_FF07;
    const M_CNT: u32 = 0xFFFF_FF08; const M_OUT: u32 = 0xFFFF_FF09;
    const D_TAB: u32 = 0xFFFF_FF80; const D_SCR: u32 = 0xFFFF_FF81;
    const D_VP: u32 = 0xFFFF_FF83; const D_KEYB: u32 = 0xFFFF_FF84;
    const D_KEY: u32 = 0xFFFF_FF85; const D_SLOT: u32 = 0xFFFF_FF86;
    const D_IDX: u32 = 0xFFFF_FF87; const D_CNT: u32 = 0xFFFF_FF88;
    const D_OUT: u32 = 0xFFFF_FF89;
    const A_TAB: u32 = 0xFFFF_FF0A; const A_SCR: u32 = 0xFFFF_FF0B;
    const R_SCR: u32 = 0xFFFF_FFE0; const R_CONT: u32 = 0xFFFF_FFE1;
    let mut relfix: Vec<(usize, u32)> = Vec::new();

    // ---- prologue: init the frame slots (memory-resident, addressed via
    // image base here and via a loop-local call/pop anchor in the loop, so
    // emulated instructions may freely modify rsp AND every register) ----
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call +0
    c.push(0x5B);                              // pop rbx
    c.extend_from_slice(&[0x48, 0x81, 0xEB]);  // sub rbx, stub_rva+5
    c.extend_from_slice(&(stub_rva + 5).to_le_bytes());
    c.extend_from_slice(&[0x31, 0xC0]);        // xor eax, eax
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(M_IDX);  // mov [rbx+IDX], rax
    c.extend_from_slice(&[0xB8]);              // mov eax, count
    c.extend_from_slice(&(items.len() as u32).to_le_bytes());
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(M_CNT);  // mov [rbx+CNT], rax
    c.extend_from_slice(&[0x48, 0x8D, 0x83]); d32!(A_TAB);  // lea rax,[rbx+table]
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(M_TAB);  // mov [rbx+TAB], rax
    c.extend_from_slice(&[0x48, 0x8D, 0x83]); d32!(A_SCR);  // lea rax,[rbx+scratch]
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(M_SCR);  // mov [rbx+SCR], rax
    c.extend_from_slice(&[0x48, 0xB8]);        // mov rax, key_base (imm64)
    c.extend_from_slice(&key_base.to_le_bytes());
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(M_KEYB); // mov [rbx+KEYB], rax

    // ---- dispatch loop ----
    let loop_pos = stub_rva + c.len() as u32;
    c.push(0x9C); // pushfq
    c.extend_from_slice(&[0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,
                          0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
                          0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    // loop-local anchor: rbx = EIP (restored by the pops below), so every
    // slot access is [rbx + delta] - independent of the moving rsp
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call +0
    let anchor_pos = stub_rva + c.len() as u32;
    c.push(0x5B);                              // pop rbx
    c.extend_from_slice(&[0x48, 0x8B, 0x83]); d32!(D_IDX);  // mov rax,[rbx+dIDX]
    c.extend_from_slice(&[0x48, 0x3B, 0x83]); d32!(D_CNT);  // cmp rax,[rbx+dCNT]
    c.push(0x0F); c.push(0x83); let j_done = c.len(); c.extend_from_slice(&0i32.to_le_bytes());
    c.extend_from_slice(&[0x8D, 0x50, 0x01]);               // lea edx,[rax+1]
    c.extend_from_slice(&[0x69, 0xD2, 0xB1, 0x79, 0x37, 0x9E]); // imul edx,edx,K
    c.extend_from_slice(&[0x48, 0x33, 0x93]); d32!(D_KEYB); // xor rdx,[rbx+dKEYB]
    c.extend_from_slice(&[0x48, 0x89, 0x93]); d32!(D_KEY);  // mov [rbx+dKEY], rdx
    c.extend_from_slice(&[0x48, 0xC1, 0xE0, 0x04]);         // shl rax,4
    c.extend_from_slice(&[0x48, 0x03, 0x83]); d32!(D_TAB);  // add rax,[rbx+dTAB]
    c.extend_from_slice(&[0x48, 0x89, 0x83]); d32!(D_SLOT); // mov [rbx+dSLOT], rax
    // decrypt 16 bytes into scratch (the section is RWX at rest)
    c.extend_from_slice(&[0x48, 0x8B, 0xB3]); d32!(D_SLOT); // mov rsi,[rbx+dSLOT]
    c.extend_from_slice(&[0x48, 0x8B, 0xBB]); d32!(D_SCR);  // mov rdi,[rbx+dSCR]
    c.extend_from_slice(&[0x48, 0x8B, 0x8B]); d32!(D_KEY);  // mov rcx,[rbx+dKEY]
    c.extend_from_slice(&[0x48, 0x8B, 0x06, 0x48, 0x31, 0xC8, 0x48, 0x89, 0x07]);
    c.extend_from_slice(&[0x48, 0x8B, 0x46, 0x08, 0x48, 0x31, 0xC8, 0x48, 0x89, 0x47, 0x08]);
    c.extend_from_slice(&[0x48, 0xFF, 0x83]); d32!(D_IDX);  // inc qword [rbx+dIDX]
    // restore everything, flags last, then a register-free direct jump
    c.extend_from_slice(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C,
                          0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58,
                          0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58]);
    c.push(0x9D); // popfq
    c.push(0xE9); relfix.push((c.len(), R_SCR)); c.extend_from_slice(&0i32.to_le_bytes());
    // done: drop the 15 saved regs (flags stay on top), restore flags,
    // continue at OEP+consumed
    let done_pos = stub_rva + c.len() as u32;
    c.extend_from_slice(&[0x48, 0x83, 0xC4, 0x78]); // add rsp, 120
    c.push(0x9D);                                   // popfq
    c.push(0xE9); relfix.push((c.len(), R_CONT)); c.extend_from_slice(&0i32.to_le_bytes());

    let d = done_pos as i32 - (stub_rva + j_done as u32 + 4) as i32;
    c[j_done..j_done + 4].copy_from_slice(&d.to_le_bytes());

    // ---- data area: scratch(16), 10 qword slots, table ----
    let align = (16 - (c.len() % 16)) % 16;
    for _ in 0..align { c.push(0x90); }
    let scratch_off = c.len();
    c.extend_from_slice(&[0x90u8; 16]);
    let slots_off = c.len();
    c.extend_from_slice(&[0u8; 80]); // TAB SCR VP KEYB KEY SLOT IDX CNT OUT (+pad)
    let table_off = c.len();
    let slot_rva = |n: usize| stub_rva + slots_off as u32 + (n * 8) as u32;
    let table_rva_abs = stub_rva + table_off as u32;
    let scratch_rva_abs = stub_rva + scratch_off as u32;
    // slot order: 0 TAB, 1 SCR, 2 VP, 3 KEYB, 4 KEY, 5 SLOT, 6 IDX, 7 CNT, 8 OUT
    let abs = |m: u32| -> u32 {
        match m {
            M_TAB => slot_rva(0), M_SCR => slot_rva(1),
            M_KEYB => slot_rva(3), M_KEY => slot_rva(4),
            M_SLOT => slot_rva(5), M_IDX => slot_rva(6), M_CNT => slot_rva(7),
            A_TAB => table_rva_abs, A_SCR => scratch_rva_abs,
            _ => m,
        }
    };
    for (off, marker) in &fix {
        let v = if *marker >= 0xFFFF_FF80 && *marker < 0xFFFF_FFC0 {
            // delta relative to the loop anchor
            let base = abs(*marker - 0x80 + 0x00); // D_x maps to M_x
            base.wrapping_sub(anchor_pos)
        } else {
            abs(*marker)
        };
        c[*off..*off + 4].copy_from_slice(&v.to_le_bytes());
    }
    let scratch_rva_full = stub_rva + scratch_off as u32;
    for (off, marker) in &relfix {
        let target = if *marker == R_SCR { scratch_rva_full } else { oep_rva + consumed };
        let rel = target as i64 - (stub_rva as i64 + *off as i64 + 4);
        c[*off..*off + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    // ---- encrypted table ----
    for (i, it) in items.iter().enumerate() {
        let mut slot = [0x90u8; 16];
        slot[..it.bytes.len()].copy_from_slice(&it.bytes);
        let tail_from = scratch_rva_full + 11;
        let rel = loop_pos as i64 - (tail_from as i64 + 5);
        slot[11] = 0xE9;
        slot[12..16].copy_from_slice(&(rel as i32).to_le_bytes());
        let key = key_base ^ ((((i as u64) + 1).wrapping_mul(0x9E3779B1)) & 0xFFFF_FFFF);
        for q in 0..2 {
            let mut v = u64::from_le_bytes(slot[q * 8..q * 8 + 8].try_into().unwrap());
            v ^= key;
            slot[q * 8..q * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        c.extend_from_slice(&slot);
    }

    let mut injector = PEInjector::new(pe.data.clone())?;
    injector.add_section(".vmx", c, 0xE000_0020)?; // EXECUTE|READ|WRITE (frame slots)
    injector.set_entry_point(stub_rva)?;
    pe.set_data(injector.write());
    println!("  [✓] VM entry: {} entry instructions now execute via the encrypted dispatch table", items.len());
    Ok(true)
}

/// x86 twin: same slot format, same memory-resident frame addressed via a
/// loop-local call/pop anchor (x86 has no RIP-relative addressing, and the
/// emulated instructions may move esp freely).
fn virtualize_entry_x86(pe: &mut PEFile, max_instrs: usize) -> Result<bool> {
    let opt = pe.pe_header_offset + 24;
    let oep_rva = u32::from_le_bytes(pe.data[opt + 16..opt + 20].try_into().unwrap());
    if oep_rva == 0 { return Ok(false) }
    let Some(oep_off) = crate::dotnet::rva_to_file_offset(pe, oep_rva) else {
        println!("  [i] VM entry: OEP rva {oep_rva:#x} unmapped");
        return Ok(false);
    };
    let (items, consumed) = collect_items(pe, oep_rva, oep_off, 32, max_instrs);
    if items.is_empty() {
        println!("  [i] VM entry: no safe entry instructions to virtualize");
        return Ok(false);
    }

    let Some(stub_rva) = crate::advanced_protection::AdvancedProtection::predict_next_section_rva(pe) else { return Ok(false) };

    let key_base: u32 = rand::Rng::gen(&mut crate::obf_rng::rng());
    let mut c: Vec<u8> = Vec::with_capacity(512);
    let mut fix: Vec<(usize, u32)> = Vec::new();
    macro_rules! d32 { ($m:expr) => {{ fix.push((c.len(), $m)); c.extend_from_slice(&0u32.to_le_bytes()); }} }
    const M_TAB: u32 = 0xFFFF_FF00; const M_SCR: u32 = 0xFFFF_FF01;
    const M_VPS: u32 = 0xFFFF_FF02; const M_VP: u32 = 0xFFFF_FF03;
    const M_KEYB: u32 = 0xFFFF_FF04; const M_KEY: u32 = 0xFFFF_FF05;
    const M_SLOT: u32 = 0xFFFF_FF06; const M_IDX: u32 = 0xFFFF_FF07;
    const M_CNT: u32 = 0xFFFF_FF08; const M_OUT: u32 = 0xFFFF_FF09;
    const D_TAB: u32 = 0xFFFF_FF80; const D_SCR: u32 = 0xFFFF_FF81;
    const D_VP: u32 = 0xFFFF_FF83; const D_KEYB: u32 = 0xFFFF_FF84;
    const D_KEY: u32 = 0xFFFF_FF85; const D_SLOT: u32 = 0xFFFF_FF86;
    const D_IDX: u32 = 0xFFFF_FF87; const D_CNT: u32 = 0xFFFF_FF88;
    const D_OUT: u32 = 0xFFFF_FF89;
    const A_TAB: u32 = 0xFFFF_FF0A; const A_SCR: u32 = 0xFFFF_FF0B;
    const R_SCR: u32 = 0xFFFF_FFE0; const R_CONT: u32 = 0xFFFF_FFE1;
    let mut relfix: Vec<(usize, u32)> = Vec::new();

    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call +0
    c.push(0x5B);                              // pop ebx
    c.extend_from_slice(&[0x81, 0xEB]);        // sub ebx, stub_rva+5
    c.extend_from_slice(&(stub_rva + 5).to_le_bytes());
    c.extend_from_slice(&[0x31, 0xC0]);        // xor eax, eax
    c.extend_from_slice(&[0x89, 0x83]); d32!(M_IDX);   // mov [ebx+IDX], eax
    c.extend_from_slice(&[0xB8]);
    c.extend_from_slice(&(items.len() as u32).to_le_bytes());
    c.extend_from_slice(&[0x89, 0x83]); d32!(M_CNT);   // mov [ebx+CNT], eax
    c.extend_from_slice(&[0x8D, 0x83]); d32!(A_TAB);   // lea eax,[ebx+table]
    c.extend_from_slice(&[0x89, 0x83]); d32!(M_TAB);
    c.extend_from_slice(&[0x8D, 0x83]); d32!(A_SCR);   // lea eax,[ebx+scratch]
    c.extend_from_slice(&[0x89, 0x83]); d32!(M_SCR);
    c.extend_from_slice(&[0xB8]);
    c.extend_from_slice(&key_base.to_le_bytes());
    c.extend_from_slice(&[0x89, 0x83]); d32!(M_KEYB);

    let loop_pos = stub_rva + c.len() as u32;
    c.push(0x9C); // pushfd
    c.push(0x60); // pushad
    c.extend_from_slice(&[0xE8, 0, 0, 0, 0]); // call +0
    let anchor_pos = stub_rva + c.len() as u32;
    c.push(0x5B);                              // pop ebx (anchor)
    c.extend_from_slice(&[0x8B, 0x83]); d32!(D_IDX);   // mov eax,[ebx+dIDX]
    c.extend_from_slice(&[0x3B, 0x83]); d32!(D_CNT);   // cmp eax,[ebx+dCNT]
    c.push(0x0F); c.push(0x83); let j_done = c.len(); c.extend_from_slice(&0i32.to_le_bytes());
    c.extend_from_slice(&[0x8D, 0x50, 0x01]);          // lea edx,[eax+1]
    c.extend_from_slice(&[0x69, 0xD2, 0xB1, 0x79, 0x37, 0x9E]);
    c.extend_from_slice(&[0x33, 0x93]); d32!(D_KEYB);  // xor edx,[ebx+dKEYB]
    c.extend_from_slice(&[0x89, 0x93]); d32!(D_KEY);   // mov [ebx+dKEY], edx
    c.extend_from_slice(&[0xC1, 0xE0, 0x04]);          // shl eax,4
    c.extend_from_slice(&[0x03, 0x83]); d32!(D_TAB);   // add eax,[ebx+dTAB]
    c.extend_from_slice(&[0x89, 0x83]); d32!(D_SLOT);  // mov [ebx+dSLOT], eax
    // decrypt 16 bytes into scratch (ebp is pushad-saved scratch here)
    c.extend_from_slice(&[0x8B, 0x83]); d32!(D_SLOT);  // mov eax,[ebx+dSLOT]
    c.extend_from_slice(&[0x8B, 0x8B]); d32!(D_KEY);   // mov ecx,[ebx+dKEY]
    c.extend_from_slice(&[0x8B, 0x93]); d32!(D_SCR);   // mov edx,[ebx+dSCR]
    c.extend_from_slice(&[0x8B, 0x28, 0x31, 0xCD, 0x89, 0x2A]);          // ebp=[eax]^ecx -> [edx]
    c.extend_from_slice(&[0x8B, 0x68, 0x04, 0x31, 0xCD, 0x89, 0x6A, 0x04]);
    c.extend_from_slice(&[0x8B, 0x68, 0x08, 0x31, 0xCD, 0x89, 0x6A, 0x08]);
    c.extend_from_slice(&[0x8B, 0x68, 0x0C, 0x31, 0xCD, 0x89, 0x6A, 0x0C]);
    c.extend_from_slice(&[0xFF, 0x83]); d32!(D_IDX);   // inc dword [ebx+dIDX]
    c.push(0x61); // popad
    c.push(0x9D); // popfd
    c.push(0xE9); relfix.push((c.len(), R_SCR)); c.extend_from_slice(&0i32.to_le_bytes());
    let done_pos = stub_rva + c.len() as u32;
    c.extend_from_slice(&[0x83, 0xC4, 0x20]); // add esp, 32
    c.push(0x9D);                             // popfd
    c.push(0xE9); relfix.push((c.len(), R_CONT)); c.extend_from_slice(&0i32.to_le_bytes());

    let d = done_pos as i32 - (stub_rva + j_done as u32 + 4) as i32;
    c[j_done..j_done + 4].copy_from_slice(&d.to_le_bytes());

    let align = (16 - (c.len() % 16)) % 16;
    for _ in 0..align { c.push(0x90); }
    let scratch_off = c.len();
    c.extend_from_slice(&[0x90u8; 16]);
    let slots_off = c.len();
    c.extend_from_slice(&[0u8; 40]); // 10 dword slots
    let table_off = c.len();
    let slot_rva = |n: usize| stub_rva + slots_off as u32 + (n * 4) as u32;
    let table_rva_abs = stub_rva + table_off as u32;
    let scratch_rva_abs = stub_rva + scratch_off as u32;
    let abs = |m: u32| -> u32 {
        match m {
            M_TAB => slot_rva(0), M_SCR => slot_rva(1),
            M_KEYB => slot_rva(3), M_KEY => slot_rva(4),
            M_SLOT => slot_rva(5), M_IDX => slot_rva(6), M_CNT => slot_rva(7),
            A_TAB => table_rva_abs, A_SCR => scratch_rva_abs,
            _ => m,
        }
    };
    for (off, marker) in &fix {
        let v = if *marker >= 0xFFFF_FF80 && *marker < 0xFFFF_FFC0 {
            let base = abs(*marker - 0x80 + 0x00);
            base.wrapping_sub(anchor_pos)
        } else {
            abs(*marker)
        };
        c[*off..*off + 4].copy_from_slice(&v.to_le_bytes());
    }
    let scratch_rva_full = stub_rva + scratch_off as u32;
    for (off, marker) in &relfix {
        let target = if *marker == R_SCR { scratch_rva_full } else { oep_rva + consumed };
        let rel = target as i64 - (stub_rva as i64 + *off as i64 + 4);
        c[*off..*off + 4].copy_from_slice(&(rel as i32).to_le_bytes());
    }

    for (i, it) in items.iter().enumerate() {
        let mut slot = [0x90u8; 16];
        slot[..it.bytes.len()].copy_from_slice(&it.bytes);
        let tail_from = scratch_rva_full + 11;
        let rel = loop_pos as i64 - (tail_from as i64 + 5);
        slot[11] = 0xE9;
        slot[12..16].copy_from_slice(&(rel as i32).to_le_bytes());
        let key = key_base ^ (((i as u32) + 1).wrapping_mul(0x9E3779B1));
        for q in 0..4 {
            let mut v = u32::from_le_bytes(slot[q * 4..q * 4 + 4].try_into().unwrap());
            v ^= key;
            slot[q * 4..q * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        c.extend_from_slice(&slot);
    }

    let mut injector = PEInjector::new(pe.data.clone())?;
    injector.add_section(".vmx", c, 0xE000_0020)?; // EXECUTE|READ|WRITE (frame slots)
    injector.set_entry_point(stub_rva)?;
    pe.set_data(injector.write());
    println!("  [✓] VM entry (x86): {} entry instructions now execute via the encrypted dispatch table", items.len());
    Ok(true)
}
