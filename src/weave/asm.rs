//! Tiny IL assembler: label-based emission with branch fixups. Used to emit
//! the weave interpreter (a real method body, byte-for-byte) without
//! hand-computing a single displacement.

pub struct Asm {
    pub code: Vec<u8>,
    labels: Vec<Option<usize>>,          // label id -> byte offset
    fixups: Vec<(usize, usize, bool)>,   // (operand_pos, label, short)
    switch_fixups: Vec<(usize, usize, usize)>, // (operand_pos, label, base)
}

impl Asm {
    pub fn new() -> Self {
        Asm { code: Vec::new(), labels: Vec::new(), fixups: Vec::new(), switch_fixups: Vec::new() }
    }

    pub fn label(&mut self) -> usize {
        self.labels.push(None);
        self.labels.len() - 1
    }

    /// Bind a label to the current position.
    pub fn at(&mut self, l: usize) {
        self.labels[l] = Some(self.code.len());
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.code.extend_from_slice(bytes);
    }

    /// One-byte opcode.
    pub fn op(&mut self, op: u8) {
        self.code.push(op);
    }

    /// Two-byte (0xFE-prefixed) opcode.
    pub fn op2(&mut self, op: u8) {
        self.code.push(0xFE);
        self.code.push(op);
    }

    pub fn ldc_i4(&mut self, v: i32) {
        self.code.push(0x20);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    pub fn ldc_i8(&mut self, v: i64) {
        self.code.push(0x21);
        self.code.extend_from_slice(&v.to_le_bytes());
    }

    pub fn ldloc(&mut self, n: u16) {
        if n < 4 { self.code.push(0x06 + n as u8) }
        else { self.op2(0x0C); self.code.extend_from_slice(&n.to_le_bytes()) }
    }

    pub fn stloc(&mut self, n: u16) {
        if n < 4 { self.code.push(0x0A + n as u8) }
        else { self.op2(0x0E); self.code.extend_from_slice(&n.to_le_bytes()) }
    }

    pub fn ldloca(&mut self, n: u16) {
        self.op2(0x0D);
        self.code.extend_from_slice(&n.to_le_bytes());
    }

    pub fn ldarg(&mut self, n: u16) {
        if n < 4 { self.code.push(0x02 + n as u8) }
        else { self.op2(0x09); self.code.extend_from_slice(&n.to_le_bytes()) }
    }

    /// Unconditional branch (long form, fixup applied at finish).
    pub fn br(&mut self, l: usize) {
        self.code.push(0x38);
        self.fixups.push((self.code.len(), l, false));
        self.code.extend_from_slice(&[0; 4]);
    }

    /// Long-form branch with an explicit opcode (bge 0x3C, blt 0x3F, ...).
    pub fn br_op(&mut self, opcode: u8, l: usize) {
        self.code.push(opcode);
        self.fixups.push((self.code.len(), l, false));
        self.code.extend_from_slice(&[0; 4]);
    }

    /// switch: all targets are relative to the END of the instruction.
    pub fn switch(&mut self, labels: &[usize]) {
        self.code.push(0x45);
        self.code.extend_from_slice(&(labels.len() as u32).to_le_bytes());
        let base = self.code.len() + 4 * labels.len();
        for &l in labels {
            self.switch_fixups.push((self.code.len(), l, base));
            self.code.extend_from_slice(&[0; 4]);
        }
    }

    pub fn brfalse(&mut self, l: usize) {
        self.code.push(0x39);
        self.fixups.push((self.code.len(), l, false));
        self.code.extend_from_slice(&[0; 4]);
    }

    pub fn brtrue(&mut self, l: usize) {
        self.code.push(0x3A);
        self.fixups.push((self.code.len(), l, false));
        self.code.extend_from_slice(&[0; 4]);
    }

    /// call/callvirt/newobj etc: opcode + 4-byte token.
    pub fn tok(&mut self, opcode: u8, token: u32) {
        self.code.push(opcode);
        self.code.extend_from_slice(&token.to_le_bytes());
    }

    /// Resolve fixups. Call once after all code is emitted.
    pub fn finish(mut self) -> Vec<u8> {
        for (pos, l, base) in self.switch_fixups.drain(..) {
            let target = self.labels[l].expect("unbound switch label");
            let rel = target as i64 - base as i64;
            self.code[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
        }
        for (pos, l, short) in self.fixups.drain(..) {
            let target = self.labels[l].expect("unbound label");
            let base = pos + if short { 1 } else { 4 };
            let rel = target as i64 - base as i64;
            if short {
                self.code[pos] = rel as i8 as u8;
            } else {
                self.code[pos..pos + 4].copy_from_slice(&(rel as i32).to_le_bytes());
            }
        }
        self.code
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_fixup() {
        let mut a = Asm::new();
        let l = a.label();
        a.ldc_i4(1);       // @0..5
        a.brfalse(l);      // @5..10, target @10
        a.at(l);
        a.op(0x2A);        // ret @10
        let code = a.finish();
        // brfalse at 5, operand at 6, base 10, target 10 -> rel 0
        assert_eq!(&code[5..10], &[0x39, 0, 0, 0, 0]);
        assert_eq!(code[10], 0x2A);
    }

    #[test]
    fn backward_branch() {
        let mut a = Asm::new();
        let top = a.label();
        a.at(top);         // @0
        a.op(0x00);        // nop @0
        a.br(top);         // @1..6, rel = 0 - 6 = -6
        let code = a.finish();
        assert_eq!(&code[1..6], &[0x38, 0xFA, 0xFF, 0xFF, 0xFF]);
    }
}
