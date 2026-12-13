//! x64 interpreter runtime for the native bytecode VM (bytecode format in
//! nvm.rs). One shared runtime per image; entered from the per-region VM
//! stub with rcx = ctx. Callee-saved/APC-proof: rbx = ctx, r12 = register
//! file, r13 = pc, r14 = end. Logical EFLAGS at [r12+128]. Volatile scratch:
//! rax rcx rdx rsi rdi r8-r11. RF[4] = memory-ALU temp.
//!
//! Dispatch is 100% position-independent jump tables: every transfer is
//! `jmp [table + idx*8] + base` where the table stores blob offsets and base
//! is a rip-derived self pointer. No rel32 patching at apply time.
//!
//! REX discipline: r12 is ALWAYS the SIB base in RF accesses, so REX.B=1 in
//! every [r12+idx*8] form (B encodes the SIB base high bit; X encodes idx).

use super::nvm::*;

const W8: u8 = 8; const W4: u8 = 4; const W2: u8 = 2; const W1: u8 = 1;
const WIDTHS: [u8; 4] = [W8, W4, W2, W1];
const OPS: [u8; 17] = [A_ADD, A_OR, A_ADC, A_SBB, A_AND, A_SUB, A_XOR, A_CMP, A_IMUL, A_SHL, A_SHR, A_SAR, A_TEST, A_NEG, A_NOT, A_INC, A_DEC];

struct A {
    b: Vec<u8>,
    labels: Vec<usize>,          // id -> position
    fix8: Vec<(usize, usize)>,   // (disp pos, label id)
    fix32: Vec<(usize, usize)>,  // (disp pos, label id)
    leas: Vec<(usize, usize)>,   // (disp pos, label id) for rip-relative lea
    tables: std::collections::HashMap<usize, Vec<Option<usize>>>, // table label -> entries
    table_order: Vec<usize>,
}
impl A {
    fn new() -> Self { A { b: Vec::with_capacity(16384), labels: Vec::new(), fix8: Vec::new(), fix32: Vec::new(), leas: Vec::new(), tables: std::collections::HashMap::new(), table_order: Vec::new() } }
    fn u8v(&mut self, v: u8) { self.b.push(v); }
    fn raw(&mut self, s: &[u8]) { self.b.extend_from_slice(s); }
    fn here(&self) -> usize { self.b.len() }
    fn imm32(&mut self, v: u32) { self.raw(&v.to_le_bytes()); }
    fn label(&mut self) -> usize { self.labels.push(self.here()); self.labels.len() - 1 }
    fn set_label(&mut self, id: usize) {
        self.labels[id] = self.here();
        if let Some(entries) = self.tables.get(&id).map(|v| v.clone()) {
            for e in &entries {
                let pos = e.map(|li| self.labels[li]).unwrap_or(0);
                self.raw(&(pos as u64).to_le_bytes());
            }
        }
    }
    fn je(&mut self, id: usize) { self.raw(&[0x74, 0]); self.fix8.push((self.b.len() - 1, id)); }
    fn jae(&mut self, id: usize) { self.raw(&[0x73, 0]); self.fix8.push((self.b.len() - 1, id)); }
    fn jae32(&mut self, id: usize) { self.raw(&[0x0F, 0x83]); self.imm32(0); self.fix32.push((self.b.len() - 4, id)); }
    fn je32(&mut self, id: usize) { self.raw(&[0x0F, 0x84]); self.imm32(0); self.fix32.push((self.b.len() - 4, id)); }
    fn jne(&mut self, id: usize) { self.raw(&[0x75, 0]); self.fix8.push((self.b.len() - 1, id)); }
    fn jne32(&mut self, id: usize) { self.raw(&[0x0F, 0x85]); self.imm32(0); self.fix32.push((self.b.len() - 4, id)); }
    fn jmp32(&mut self, id: usize) { self.raw(&[0xE9]); self.imm32(0); self.fix32.push((self.b.len() - 4, id)); }
    fn lea_rip(&mut self, reg: u8, target: usize) -> usize {
        self.raw(&[0x48 | ((reg >= 8) as u8) << 2, 0x8D, 0x05 | ((reg & 7) << 3)]);
        let pos = self.b.len();
        self.imm32(0);
        self.leas.push((pos, target));
        pos
    }
    fn finish(mut self) -> Vec<u8> {
        for (pos, id) in self.fix8.clone() {
            let t = self.labels[id];
            let v = t as i64 - (pos as i64 + 1);
            assert!(v >= -128 && v <= 127, "rel8 to label {id} out of range: {v}");
            self.b[pos] = v as i8 as u8;
        }
        for (pos, id) in self.fix32.clone() {
            let t = self.labels[id];
            let v = (t as i64 - (pos as i64 + 4)) as i32;
            self.b[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
        }
        for (pos, id) in self.leas.clone() {
            let t = self.labels[id];
            let v = (t as i64 - (pos as i64 + 4)) as i32;
            self.b[pos..pos + 4].copy_from_slice(&v.to_le_bytes());
        }
        self.b
    }
    /// mov [r12 + idx*8], reg   (slot offset as disp8; r12 via SIB base+REX.B)
    fn store_r12(&mut self, reg: u8, idx: u8) {
        assert!(idx < 16);
        self.raw(&[0x49 | ((reg >= 8) as u8) << 2,
                   0x89, 0x44 | ((reg & 7) << 3), 0x24, idx << 3]);
    }
    /// mov reg, [r12 + idx*8]
    fn load_r12(&mut self, reg: u8, idx: u8) {
        assert!(idx < 16);
        self.raw(&[0x49 | ((reg >= 8) as u8) << 2,
                   0x8B, 0x44 | ((reg & 7) << 3), 0x24, idx << 3]);
    }
    /// mov [r12+128], reg / mov reg, [r12+128] (flags slot; disp32 like push/pop_flags)
    fn store_flags(&mut self, reg: u8) {
        self.raw(&[0x49 | ((reg >= 8) as u8) << 2, 0x89, 0x84 | ((reg & 7) << 3), 0x24]);
        self.imm32(128);
    }
    fn load_flags(&mut self, reg: u8) {
        self.raw(&[0x49 | ((reg >= 8) as u8) << 2, 0x8B, 0x84 | ((reg & 7) << 3), 0x24]);
        self.imm32(128);
    }
    fn push_flags(&mut self) { self.raw(&[0x41, 0xFF, 0xB4, 0x24, 0x80, 0x00, 0x00, 0x00]); }
    // capture CURRENT rflags into the flags slot: pushfq; pop [r12+128]
    // (a bare pop would drain the stack into the slot instead)
    fn pop_flags(&mut self) { self.raw(&[0x9C, 0x41, 0x8F, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00]); }
    /// inline [b2 base + b3 idx*scale + disp32] -> rax (clobbers rcx rdx rsi)
    fn emit_addr(&mut self, nb: usize, ni: usize) {
        self.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x02]);       // movzx ecx, byte [r13+2]
        self.raw(&[0x31, 0xF6]);                   // xor esi, esi
        self.raw(&[0x80, 0xF9, 0xFF]);             // cmp cl, 0xFF
        self.je(nb);
        self.raw(&[0x49, 0x8B, 0x34, 0xCC]);       // mov rsi, [r12+rcx*8]
        self.set_label(nb);
        self.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x03]);       // movzx ecx, byte [r13+3]
        self.raw(&[0x89, 0xC8]);
        self.raw(&[0xC1, 0xE8, 0x06]);             // eax = scale log
        self.raw(&[0x83, 0xE1, 0x3F]);             // ecx = idx
        self.raw(&[0x31, 0xD2]);                   // xor edx, edx
        self.raw(&[0x83, 0xF9, 0x04]);             // cmp ecx, 4 (none)
        self.je(ni);
        self.raw(&[0x49, 0x8B, 0x14, 0xCC]);       // mov rdx, [r12+rcx*8]
        self.raw(&[0x89, 0xC1]);                   // ecx = scale log
        self.raw(&[0x48, 0xD3, 0xE2]);             // shl rdx, cl
        self.set_label(ni);
        self.raw(&[0x48, 0x01, 0xF2]);             // add rdx, rsi
        self.raw(&[0x49, 0x63, 0x4D, 0x04]);       // movsxd rcx, dword [r13+4]
        self.raw(&[0x48, 0x8D, 0x04, 0x11]);       // lea rax, [rcx+rdx]
    }
    /// width table dispatch: r8d = szlog (1->0,2->1,4->2,8->3) -> jmp
    /// width_table[3 - szlog] (WIDTHS is ordered [8,4,2,1]).
    /// Walk uses rdx/rdi with lea (no flag writes): rax/rcx stay live
    /// (operand values) and EFLAGS survives for adc/sbb carry continuity.
    fn width_dispatch(&mut self, table_label: usize) {
        self.raw(&[0x44, 0x89, 0xC2]);             // mov edx, r8d
        self.raw(&[0x83, 0xF2, 0x03]);             // xor edx, 3  (3 - szlog)
        self.lea_rip(7, table_label);              // lea rdi, [rip+tab]
        self.raw(&[0x48, 0x8B, 0x14, 0xD7]);       // mov rdx, [rdi+rdx*8]
        self.lea_rip(7, 0);                        // lea rdi, [rip+base]
        self.raw(&[0x48, 0x8D, 0x14, 0x3A]);       // lea rdx, [rdx+rdi]
        self.raw(&[0xFF, 0xE2]);                   // jmp rdx
    }
}

/// real instruction for (op2, width) on rax(dst)/rcx(src|count)
fn alu_insn(a: &mut A, w: u8, op2: u8) {
    let wide = w != 1;
    if w == 2 { a.u8v(0x66); }
    if wide { a.u8v(0x48); }
    let opc: u8 = match op2 {
        A_ADD => if wide { 0x01 } else { 0x00 },
        A_OR  => if wide { 0x09 } else { 0x08 },
        A_ADC => if wide { 0x11 } else { 0x10 },
        A_SBB => if wide { 0x19 } else { 0x18 },
        A_AND => if wide { 0x21 } else { 0x20 },
        A_SUB => if wide { 0x29 } else { 0x28 },
        A_XOR => if wide { 0x31 } else { 0x30 },
        A_CMP => if wide { 0x39 } else { 0x38 },
        A_TEST => if wide { 0x85 } else { 0x84 },
        A_IMUL => { if wide { a.u8v(0x0F); } 0xAF }
        A_SHL | A_SHR | A_SAR => if wide { 0xD3 } else { 0xD2 },
        A_NEG => if wide { 0xF7 } else { 0xF6 },
        A_NOT => if wide { 0xF7 } else { 0xF6 },
        A_INC => if wide { 0xFF } else { 0xFE },
        A_DEC => if wide { 0xFF } else { 0xFE },
        _ => 0x90,
    };
    a.u8v(opc);
    let modrm: u8 = match op2 {
        A_ADD | A_OR | A_ADC | A_SBB | A_AND | A_SUB | A_XOR | A_CMP | A_TEST | A_IMUL => 0xC8,
        A_SHL => 0xE0, A_SHR => 0xE8, A_SAR => 0xF8,
        A_NEG => 0xD8, A_NOT => 0xD0, A_INC => 0xC0, A_DEC => 0xC8,
        _ => 0xC8,
    };
    a.u8v(modrm);
}

pub fn emit_vm64(vm_rva: u32) -> Vec<u8> {
    let mut a = A::new();
    let base = a.label(); // label 0: blob start
    a.set_label(base);

    // ---------------- prologue ----------------
    // args: rcx = per-thread frame ctx (rbx), rdx = frame bytecode copy (rsi),
    //       r8 = frame RF base (r12). Host registers are in the caller's
    //       frame: [rsp+8]=r15 .. [rsp+120]=rax, [rsp+128]=EFLAGS.
    //       The stub already holds the region lock.
    a.raw(&[0x48, 0x89, 0xCB]);                 // rbx = frame ctx
    a.raw(&[0x48, 0x89, 0xD6]);                 // rsi = frame bytecode copy
    a.raw(&[0x4D, 0x89, 0xC4]);                 // r12 = r8 (RF base)
    let rf_from_frame: [(u8, u32); 15] = [
        (15, 8), (14, 16), (13, 24), (12, 32), (5, 40), (3, 48), (11, 56),
        (10, 64), (9, 72), (8, 80), (7, 88), (6, 96), (2, 104), (1, 112), (0, 120),
    ];
    for (idx, off) in rf_from_frame {
        a.raw(&[0x48, 0x8B, 0x84, 0x24]); a.imm32(off);
        a.store_r12(0, idx);
    }
    a.raw(&[0x48, 0xC7, 0xC0]); a.imm32(0); a.store_r12(0, 4); // RF[4] = 0
    a.raw(&[0x48, 0x8B, 0x84, 0x24]); a.imm32(128);       // rax = [rsp+128] (flags)
    a.store_flags(0);
    // decrypt the SHARED buffer into the per-thread frame copy (plain-copy
    // when an unwound invocation left plaintext).
    let l_pcs = a.label();
    let l_copy = a.label();
    let decl = a.label();
    // self-derived image base (debugger/layout-proof; no ctx dependency).
    // MUST run after the RF-init loads above (they clobber rax).
    let selfpos = a.here();
    a.raw(&[0xE8, 0, 0, 0, 0]);                 // call $+5
    a.u8v(0x58);                                // pop rax
    a.raw(&[0x48, 0x2D]); a.imm32(vm_rva + selfpos as u32 + 5); // sub rax, (vm rva + blob offset) -> imgbase
    a.raw(&[0x48, 0x8B, 0x7B, 0x30]);           // rdi = shared ctx VA ([rbx+48])
    a.raw(&[0x4C, 0x8B, 0x17]);                 // mov r10, [rdi]     (shared buf rva)
    a.raw(&[0x49, 0x01, 0xC2]);                 // add r10, rax       (+ self-derived imgbase)
    a.raw(&[0x49, 0x8B, 0x12]);                 // mov rdx, [r10]     (leftover check)
    a.raw(&[0x48, 0x3B, 0x93]); a.imm32(192);   // cmp rdx, [rbx+192] (tag)
    a.je32(l_pcs);
    a.raw(&[0x44, 0x8B, 0x4F, 40]);             // r9d = [rdi+40] (shared counter)
    a.raw(&[0x49, 0x69, 0xC9]); a.imm32(0x9E37_79B9);
    a.raw(&[0x4C, 0x33, 0x4B, 24]);             // r9 = state
    a.raw(&[0x8B, 0x4B, 16]);                   // ecx = len
    a.set_label(decl);
    a.raw(&[0x4D, 0x69, 0xC9]); a.imm32(1664525);
    a.raw(&[0x49, 0x81, 0xC1]); a.imm32(1013904223);
    a.raw(&[0x4C, 0x89, 0xC8]);
    a.raw(&[0x48, 0xC1, 0xE8, 0x10]);
    a.raw(&[0x45, 0x8A, 0x1A]);                 // mov r11b, [r10]  (shared cipher)
    a.raw(&[0x44, 0x32, 0xD8]);                 // r11b ^= al
    a.raw(&[0x44, 0x88, 0x1E]);                 // [rsi] = r11b  (frame plaintext)
    a.raw(&[0x49, 0xFF, 0xC2]);                 // inc r10
    a.raw(&[0x48, 0xFF, 0xC6]);                 // inc rsi
    a.raw(&[0xFF, 0xC9]);                       // dec ecx
    a.jne(decl);
    a.jmp32(l_copy);
    a.set_label(l_pcs);                         // leftover: plain-copy
    a.raw(&[0x49, 0x89, 0xD7]);                 // mov rdi, r10 (src)
    a.raw(&[0x8B, 0x4B, 0x10]);                 // ecx = len
    a.raw(&[0xF3, 0xA4]);                       // rep movsb
    a.set_label(l_copy);
    a.raw(&[0x8B, 0x4B, 0x10]);                 // ecx = len
    a.raw(&[0x48, 0x63, 0xC9]);                 // movsxd rcx, ecx
    a.raw(&[0x48, 0x2B, 0xF1]);                 // rsi -= rcx (frame bc base)
    a.raw(&[0x49, 0x89, 0xF5]);                 // r13 = bc base (PC)
    a.raw(&[0x8B, 0x43, 0x10]);                 // eax = len
    a.raw(&[0x4C, 0x8D, 0x34, 0x06]);           // r14 = rsi + rax (end)


    // ---------------- dispatch ----------------
    let l_dispatch = a.label();
    a.set_label(l_dispatch);
    let l_done = a.label();
    a.raw(&[0x4D, 0x39, 0xF5]);                 // cmp r13, r14
    a.jae32(l_done);
    a.raw(&[0x41, 0x0F, 0xB6, 0x45, 0x00]);           // movzx eax, byte [r13]
    let l_optable = a.label();
    a.lea_rip(1, l_optable);
    a.raw(&[0x48, 0x8B, 0x04, 0xC1]);           // mov rax, [rcx+rax*8]
    a.lea_rip(1, base);
    a.raw(&[0x48, 0x01, 0xC8]);                 // add rax, rcx (blob base VA)
    a.raw(&[0xFF, 0xE0]);                       // jmp rax

    // case labels
    let l_nop = a.label(); let l_ret = a.label();
    let l_mri = a.label(); let l_mrr = a.label(); let l_mmi = a.label();
    let l_mzx = a.label(); let l_msx = a.label();
    let l_lea = a.label(); let l_load = a.label(); let l_store = a.label();
    let l_alur = a.label(); let l_alui = a.label();
    let case_of = |op: u8| -> usize {
        match op {
            OP_NOP => l_nop, OP_RET => l_ret, OP_MOV_RI => l_mri, OP_MOV_RR => l_mrr,
            OP_MOV_MI => l_mmi, OP_MOVZX_R => l_mzx, OP_MOVSX_R => l_msx, OP_LEA => l_lea,
            OP_LOAD => l_load, OP_STORE => l_store, OP_ALU_R => l_alur, OP_ALU_I => l_alui,
            _ => l_done,
        }
    };

    // ---- NOP / RET ----
    a.set_label(l_nop);
    a.raw(&[0x49, 0x83, 0xC5, 0x10]);
    a.jmp32(l_dispatch);
    a.set_label(l_ret);
    a.jmp32(l_done);

    // ---- MOV_RI ----
    a.set_label(l_mri);
    let l_mri_t = a.label();
    emit_b1(&mut a);
    a.width_dispatch(l_mri_t);
    for (i, w) in WIDTHS.iter().enumerate() {
        let li = a.label();
        a.set_label(li);
        match w { 8 => a.raw(&[0x49, 0x8B, 0x45, 0x08]), 4 => a.raw(&[0x41, 0x8B, 0x45, 0x08]),
                  2 => a.raw(&[0x41, 0x0F, 0xB7, 0x45, 0x08]), _ => a.raw(&[0x41, 0x0F, 0xB6, 0x45, 0x08]) }
        a.raw(&[0x4B, 0x89, 0x04, 0xCC]);       // mov [r12+r9*8], rax
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
        a.table_slot(l_mri_t, i, li);
    }

    // ---- MOV_RR ----
    a.set_label(l_mrr);
    let l_mrr_t = a.label();
    emit_b1(&mut a);
    a.raw(&[0x41, 0x0F, 0xB6, 0x45, 0x02]);           // movzx eax, b2 (src idx)
    a.width_dispatch(l_mrr_t);
    for (i, w) in WIDTHS.iter().enumerate() {
        let li = a.label();
        a.set_label(li);
        match w {
            8 => { a.raw(&[0x49, 0x8B, 0x04, 0xC4]); a.raw(&[0x4B, 0x89, 0x04, 0xCC]); }
            4 => { a.raw(&[0x49, 0x8B, 0x04, 0xC4]); a.raw(&[0x4B, 0x89, 0x04, 0xCC]); }
            2 => { a.raw(&[0x49, 0x8B, 0x04, 0xC4]); a.raw(&[0x4B, 0x8B, 0x14, 0xCC]);
                   a.raw(&[0x66, 0x89, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
            _ => { a.raw(&[0x49, 0x8B, 0x04, 0xC4]); a.raw(&[0x4B, 0x8B, 0x14, 0xCC]);
                   a.raw(&[0x88, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
        }
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
        a.table_slot(l_mrr_t, i, li);
    }

    // ---- MOVZX_R / MOVSX_R ----
    for (case, sx) in [(l_mzx, false), (l_msx, true)] {
        a.set_label(case);
        let l_tab = a.label();
        a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x01]);
        a.raw(&[0x83, 0xE1, 0x3F]);             // ecx = dst
        a.raw(&[0x41, 0x0F, 0xB6, 0x45, 0x02]);       // eax = src idx
        a.raw(&[0x49, 0x8B, 0x04, 0xC4]);       // rax = rf[src]
        a.raw(&[0x41, 0x0F, 0xB6, 0x55, 0x03]); // edx = szlog
        a.lea_rip(7, l_tab);                    // lea rdi, [rip+tab]
        a.raw(&[0x48, 0x8B, 0x14, 0xD7]);       // mov rdx, [rdi+rdx*8]
        a.lea_rip(7, base);                     // lea rdi, [rip+base]
        a.raw(&[0x48, 0x8D, 0x14, 0x3A]);       // lea rdx, [rdx+rdi]
        a.raw(&[0xFF, 0xE2]);                   // jmp rdx
        for szl in 0..4u8 {
            let li = a.label();
            a.set_label(li);
            match (sx, szl) {
                (false, 0) => a.raw(&[0x0F, 0xB6, 0xC0]),
                (false, 1) => a.raw(&[0x0F, 0xB7, 0xC0]),
                (false, 2) => a.raw(&[0x89, 0xC0]),
                (true, 0) => a.raw(&[0x48, 0x0F, 0xBE, 0xC0]),
                (true, 1) => a.raw(&[0x48, 0x0F, 0xBF, 0xC0]),
                (true, 2) => a.raw(&[0x48, 0x63, 0xC0]),
                _ => {} // qword: plain
            }
            a.raw(&[0x49, 0x89, 0x04, 0xCC]);   // mov [r12+rcx*8], rax
            a.raw(&[0x49, 0x83, 0xC5, 0x10]);
            a.jmp32(l_dispatch);
            a.table_slot(l_tab, szl as usize, li);
        }
    }

    // ---- LEA ----
    a.set_label(l_lea);
    let nb = a.label(); let ni = a.label();
    a.emit_addr(nb, ni);
    a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x01]);
    a.raw(&[0x83, 0xE1, 0x3F]);
    a.raw(&[0x49, 0x89, 0x04, 0xCC]);           // mov [r12+rcx*8], rax
    a.raw(&[0x49, 0x83, 0xC5, 0x10]);
    a.jmp32(l_dispatch);

    // ---- LOAD ----
    a.set_label(l_load);
    let l_ldt = a.label();
    let nb = a.label(); let ni = a.label();
    a.emit_addr(nb, ni);
    emit_b1(&mut a);
    a.width_dispatch(l_ldt);
    for (i, w) in WIDTHS.iter().enumerate() {
        let li = a.label();
        a.set_label(li);
        match w { 8 => a.raw(&[0x48, 0x8B, 0x00]), 4 => a.raw(&[0x8B, 0x00]),
                  2 => a.raw(&[0x0F, 0xB7, 0x00]), _ => a.raw(&[0x0F, 0xB6, 0x00]) }
        a.raw(&[0x4B, 0x89, 0x04, 0xCC]);
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
        a.table_slot(l_ldt, i, li);
    }

    // ---- STORE ----
    a.set_label(l_store);
    let l_stt = a.label();
    let nb = a.label(); let ni = a.label();
    a.emit_addr(nb, ni);
    emit_b1(&mut a);                            // r9d = src idx
    a.width_dispatch(l_stt);
    for (i, w) in WIDTHS.iter().enumerate() {
        let li = a.label();
        a.set_label(li);
        match w {
            8 => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x48, 0x89, 0x10]); }
            4 => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x89, 0x10]); }
            2 => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x66, 0x89, 0x10]); }
            _ => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x88, 0x10]); }
        }
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
        a.table_slot(l_stt, i, li);
    }

    // ---- MOV_MI ----
    a.set_label(l_mmi);
    let l_mmit = a.label();
    let nb = a.label(); let ni = a.label();
    a.emit_addr(nb, ni);                        // rax = address
    a.raw(&[0x49, 0x89, 0xC2]);                 // mov r10, rax (keep dest across the jump-table dispatch)
    a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x01]);
    a.raw(&[0xC1, 0xE9, 0x06]);                 // ecx = szlog
    a.raw(&[0x41, 0x89, 0xC8]);                 // r8d = szlog (dispatch input)
    a.raw(&[0x89, 0xC8]);                       // eax = szlog
    a.lea_rip(1, l_mmit);
    a.raw(&[0x48, 0x8B, 0x04, 0xC1]);
    a.lea_rip(1, base);
    a.raw(&[0x48, 0x01, 0xC8]);
    a.raw(&[0xFF, 0xE0]);
    for (i, w) in WIDTHS.iter().enumerate() {
        let li = a.label();
        a.set_label(li);
        match w {
            8 => { a.raw(&[0x49, 0x8B, 0x55, 0x08]); a.raw(&[0x49, 0x89, 0x12]); }
            4 => { a.raw(&[0x41, 0x8B, 0x55, 0x08]); a.raw(&[0x41, 0x89, 0x12]); }
            2 => { a.raw(&[0x41, 0x8B, 0x55, 0x08]); a.raw(&[0x66, 0x41, 0x89, 0x12]); }
            _ => { a.raw(&[0x41, 0x8B, 0x55, 0x08]); a.raw(&[0x41, 0x88, 0x12]); }
        }
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
        a.table_slot(l_mmit, i, li);
    }

    // ---- ALU_R / ALU_I ----
    for (case, is_imm) in [(l_alur, false), (l_alui, true)] {
        a.set_label(case);
        let l_cap = a.label();                  // capture-flags + advance + dispatch
        let l_wtab = a.label();                 // width table
        let l_otabs: Vec<usize> = (0..4).map(|_| a.label()).collect(); // op2 tables per width
        let l_notw = a.label();                 // NOT width table
        let l_notcode = a.label();              // NOT path code
        let l_flag = a.label();
        a.raw(&[0x45, 0x0F, 0xB6, 0x5D, 0x02]); // movzx r11d, byte [r13+2] (op2)
        if is_imm {
            // imul r, src, imm: 3-operand form needs the source register -
            // computed as imm*src per width with exact width flags, then the
            // generic ALU_I path is skipped entirely for this op2
            let l_gen = a.label();
            let l_imt = a.label();
            a.raw(&[0x41, 0x83, 0xFB, A_IMUL]);
            a.jne32(l_gen);
            // push logical flags (imul writes OF/CF); popfq first
            a.push_flags();
            a.raw(&[0x9D]);
            emit_b1(&mut a);                    // r9d = dst, r8d = szlog
            a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x03]);   // ecx = src idx (b3)
            a.raw(&[0x89, 0xCA]);               // edx = ecx
            a.raw(&[0x49, 0x8B, 0x0C, 0xD4]);   // rcx = rf[src]
            a.width_dispatch(l_imt);
            for (i, w) in WIDTHS.iter().enumerate() {
                let li = a.label();
                a.set_label(li);
                // width-specific: load imm at width, imul with src at width
                match w {
                    8 => { a.raw(&[0x49, 0x8B, 0x45, 0x08]); a.raw(&[0x48, 0x0F, 0xAF, 0xC8]); } // mov rax,[r13+8]; imul rax,rcx
                    4 => { a.raw(&[0x41, 0x8B, 0x45, 0x08]); a.raw(&[0x0F, 0xAF, 0xC8]); }
                    2 => { a.raw(&[0x66, 0x8B, 0x45, 0x08]); a.raw(&[0x66, 0x0F, 0xAF, 0xC8]); }
                    _ => { a.raw(&[0x41, 0x0F, 0xB6, 0x45, 0x08]); a.raw(&[0x0F, 0xAF, 0xC8]); } // unreachable (no r8 imul)
                }
                // writeback
                match w {
                    8 | 4 => a.raw(&[0x4B, 0x89, 0x04, 0xCC]),
                    2 => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x66, 0x89, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
                    _ => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x88, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
                }
                a.pop_flags();
                a.raw(&[0x49, 0x83, 0xC5, 0x10]);
                a.jmp32(l_dispatch);
                a.table_slot(l_imt, i, li);
            }
            a.set_label(l_gen);
        }
        a.raw(&[0x41, 0x83, 0xFB, A_NOT]);
        a.jne32(l_flag);                        // NOT path is inline next
        // NOT path (no flag traffic); ends in a table dispatch, never falls through
        a.set_label(l_notcode);
        emit_b1(&mut a);
        a.raw(&[0x49, 0x8B, 0x04, 0xCC]);           // mov rax, [r12+r9*8] rf[dst]
        a.width_dispatch(l_notw);
        for (i, w) in WIDTHS.iter().enumerate() {
            let li = a.label();
            a.set_label(li);
            match w {
                8 => { a.raw(&[0x48, 0xF7, 0xD0]); a.raw(&[0x4B, 0x89, 0x04, 0xCC]); }
                4 => { a.raw(&[0xF7, 0xD0]); a.raw(&[0x4B, 0x89, 0x04, 0xCC]); }
                2 => { a.raw(&[0x66, 0xF7, 0xD0]); a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x66, 0x89, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
                _ => { a.raw(&[0xF6, 0xD0]); a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x88, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
            }
            a.raw(&[0x49, 0x83, 0xC5, 0x10]);
            a.jmp32(l_dispatch);
            a.table_slot(l_notw, i, li);
        }
        // flag-writing path
        a.set_label(l_flag);
        a.push_flags();
        a.raw(&[0x9D]);                         // popfq (logical flags)
        emit_b1(&mut a);                        // r9d = dst, r8d = szlog
        a.raw(&[0x49, 0x8B, 0x04, 0xCC]);       // mov rax, [r12+r9*8] rf[dst]
        if is_imm {
            a.raw(&[0x49, 0x8B, 0x4D, 0x08]);   // rcx = imm64
        } else {
            a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x03]);   // ecx = src2 idx
            a.raw(&[0x89, 0xCA]);               // edx = ecx
            a.raw(&[0x49, 0x8B, 0x0C, 0xD4]);   // mov rcx, [r12+rdx*8]
        }
        // width dispatch -> width block; each width block: op2 table dispatch
        a.width_dispatch(l_wtab);
        for (wi, w) in WIDTHS.iter().enumerate() {
            let l_wblk = a.label();
            a.set_label(l_wblk);
            a.table_slot(l_wtab, wi, l_wblk);
            // op2 dispatch via table: r11d (rdx/rdi walk: rax/rcx live, no flag writes)
            a.raw(&[0x44, 0x89, 0xDA]);         // mov edx, r11d
            a.lea_rip(7, l_otabs[wi]);          // lea rdi, [rip+otab]
            a.raw(&[0x48, 0x8B, 0x14, 0xD7]);   // mov rdx, [rdi+rdx*8]
            a.lea_rip(7, base);                 // lea rdi, [rip+base]
            a.raw(&[0x48, 0x8D, 0x14, 0x3A]);   // lea rdx, [rdx+rdi]
            a.raw(&[0xFF, 0xE2]);               // jmp rdx
            for (oi, op2) in OPS.iter().enumerate() {
                let l_oblk = a.label();
                a.set_label(l_oblk);
                a.table_slot(l_otabs[wi], oi, l_oblk);
                alu_insn(&mut a, *w, *op2);
                let no_wb = *op2 == A_CMP || *op2 == A_TEST;
                if !no_wb {
                    match w {
                        8 | 4 => a.raw(&[0x4B, 0x89, 0x04, 0xCC]),
                        2 => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x66, 0x89, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
                        _ => { a.raw(&[0x4B, 0x8B, 0x14, 0xCC]); a.raw(&[0x88, 0xC2]); a.raw(&[0x4B, 0x89, 0x14, 0xCC]); }
                    }
                }
                a.jmp32(l_cap);
            }
            // unknown op2: capture + advance (defensive)
            a.jmp32(l_cap);
        }
        a.set_label(l_cap);
        a.pop_flags();
        a.raw(&[0x49, 0x83, 0xC5, 0x10]);
        a.jmp32(l_dispatch);
    }

    // ---------------- done ----------------
    a.set_label(l_done);
    // re-encrypt the SHARED buffer FROM the per-thread plaintext copy with
    // salt(counter+1); bump the SHARED counter; release the lock.
    // re-derive the image base (handlers clobbered rax's copy)
    let reself = a.here();
    a.raw(&[0xE8, 0, 0, 0, 0]);                 // call $+5
    a.u8v(0x58);                                // pop rax
    a.raw(&[0x48, 0x2D]); a.imm32(vm_rva + reself as u32 + 5);
    a.raw(&[0x48, 0x8B, 0x7B, 0x30]);           // rdi = shared ctx VA ([rbx+48])
    a.raw(&[0x4C, 0x8B, 0x17]);                 // r10 = [rdi]      (shared buf rva)
    a.raw(&[0x49, 0x01, 0xC2]);                 // add r10, rax     (+ re-derived imgbase)
    a.raw(&[0x48, 0x8B, 0x43, 0x10]);           // rax = len
    a.raw(&[0x4C, 0x89, 0xF6]);                 // rsi = r14
    a.raw(&[0x48, 0x2B, 0xF0]);                 // rsi -= rax (frame bc base)
    a.raw(&[0x44, 0x8B, 0x4F, 40]);             // r9d = shared counter
    a.raw(&[0x49, 0xFF, 0xC1]);                 // inc r9
    a.raw(&[0x49, 0x69, 0xC9]); a.imm32(0x9E37_79B9);
    a.raw(&[0x4C, 0x33, 0x4B, 24]);             // r9 ^= key
    a.raw(&[0x8B, 0x4B, 0x10]);                 // ecx = len
    let encl = a.label();
    a.set_label(encl);
    a.raw(&[0x4D, 0x69, 0xC9]); a.imm32(1664525);
    a.raw(&[0x49, 0x81, 0xC1]); a.imm32(1013904223);
    a.raw(&[0x4C, 0x89, 0xC8]);
    a.raw(&[0x48, 0xC1, 0xE8, 0x10]);
    a.raw(&[0x44, 0x8A, 0x1E]);                 // r11b = [rsi]  (frame plaintext)
    a.raw(&[0x44, 0x32, 0xD8]);                 // r11b ^= al
    a.raw(&[0x45, 0x88, 0x1A]);                 // mov [r10], r11b  (shared cipher)
    a.raw(&[0x48, 0xFF, 0xC6]);
    a.raw(&[0x49, 0xFF, 0xC2]);
    a.raw(&[0xFF, 0xC9]);
    a.jne(encl);
    a.raw(&[0x48, 0xFF, 0x47, 40]);             // inc shared counter
    a.raw(&[0xC7, 0x47, 32]); a.imm32(0);       // release lock

    // outputs: RF -> the per-thread frame register slots, then restore all
    // registers + flags from those slots (the stub does no restoration).
    let frame_slots: [(u8, u32); 16] = [
        (15, 8), (14, 16), (13, 24), (12, 32), (5, 40), (3, 48), (11, 56),
        (10, 64), (9, 72), (8, 80), (7, 88), (6, 96), (2, 104), (1, 112),
        (0, 120), (4, 128), // idx 4 unused; slot 128 = flags
    ];
    for (idx, off) in frame_slots {
        if idx == 4 {
            a.raw(&[0x49, 0x8B, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00]); // rax = [r12+128]
        } else {
            a.load_r12(0, idx);
        }
        a.raw(&[0x48, 0x89, 0x84, 0x24]); a.imm32(off);
    }
    a.raw(&[0x48, 0x8B, 0x84, 0x24]); a.imm32(128);   // rax = [rsp+128] (flags)
    a.raw(&[0x50]);                                   // push rax
    a.raw(&[0x9D]);                                   // popfq  (flags first:
    let restores: [(u8, u32); 15] = [                 // the loop below re-loads rax)
        (15, 8), (14, 16), (13, 24), (12, 32), (5, 40), (3, 48), (11, 56),
        (10, 64), (9, 72), (8, 80), (7, 88), (6, 96), (2, 104), (1, 112), (0, 120),
    ];
    for (reg, off) in restores {
        let rex: u8 = 0x48 | ((reg >= 8) as u8) << 2;
        a.raw(&[rex, 0x8B, 0x84 | ((reg & 7) << 3), 0x24]); a.imm32(off);
    }
    a.raw(&[0xC3]);                                   // ret




    // ---------------- tables ----------------
    for op in 0..16u8 {
        a.table_slot(l_optable, op as usize, case_of(op));
    }
    for tab in a.table_order.clone() {
        a.set_label(tab);
    }

    a.finish()
}

fn emit_b1(a: &mut A) {
    a.raw(&[0x41, 0x0F, 0xB6, 0x4D, 0x01]);           // movzx ecx, byte [r13+1]
    a.raw(&[0x41, 0x89, 0xC9]);                 // mov r9d, ecx
    a.raw(&[0x45, 0x89, 0xC8]);                 // r8d = r9d
    a.raw(&[0x41, 0xC1, 0xE8, 0x06]);           // r8d = szlog
    a.raw(&[0x41, 0x83, 0xE1, 0x3F]);           // r9d = dst
}

impl A {
    /// record a table slot: table label `tab` entry `i` = label `li`.
    /// The table body (u64 label positions) is emitted when set_label(tab)
    /// runs - all slots must be recorded before that.
    fn table_slot(&mut self, tab: usize, i: usize, li: usize) {
        let e = self.tables.entry(tab).or_insert_with(|| { self.table_order.push(tab); Vec::new() });
        while e.len() <= i { e.push(None); }
        e[i] = Some(li);
    }
}
