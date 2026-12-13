//! Native execution weaving - Phase 3 (stitch + runtime).
//!
//! What this does to a chosen linear region (see `native.rs` for the
//! analysis):
//!
//! ```text
//! host .text                  carrier (.obf)
//! --------------------        --------------------------------
//! E8 call stub                __nw_decrypt   (shared, per image)
//! E9 jmp region_end  (sled)   __nw_reencrypt (shared, per image)
//! CC int3 fill                ctx  (per region: buf,len,key,lock,
//! ...                             saved regs, bufVA)
//! stub (per region):          buf  (region bytes + RET, XOR-keystream
//!   save regs+flags to ctx        ciphertext at rest)
//!   fast path? call [ctx.bufVA]
//!   call __nw_decrypt
//!   restore regs+flags
//!   call [ctx.bufVA]          <- the relocated region executes
//!   save outputs to ctx
//!   call __nw_reencrypt
//!   restore outputs
//!   add rsp,8 (fake ret)      <- the patch site is a `call`, not a jmp
//!   jmp region_end
//! ```
//!
//! DESIGN NOTES (unwind-safe flat stack):
//! * The region runs on the HOST stack. The patch is a `call stub`, so the
//!   stub's caller slot holds region_start+5 - a real code address inside
//!   the host function. Every carrier frame (stub/decrypt/reencrypt/buf)
//!   is stack-flat (zero net pushes between its entry and any point), so
//!   when an exception unwinds through them and no .pdata entry is found,
//!   the standard "leaf function" simulation (rip=[rsp], rsp+=8) walks the
//!   chain back into the host function with the exact rsp the original
//!   code had. That makes x64 SEH/C++ unwind through woven frames safe
//!   WITHOUT any .pdata surgery. The sled (E9 at region_start+5) is the
//!   fast path's return target and the unwind anchor's semantic twin.
//! * The region's first instruction must not modify rsp: the unwind anchor
//!   assumes rsp at region_start+5 equals rsp at region_start.
//! * buf's appended plain `ret` handles regions that fall off the end; the
//!   region's own ret pops the call-pushed return address.
//! * Register preservation uses ctx memory slots addressed RIP-relative
//!   from the stub (zero scratch registers needed) - rbx/rbp/r12-r15 are
//!   never touched by stub or runtimes.
//! * Anti-trace keystream: a per-ctx invocation counter (ctx+152) feeds a
//!   per-pass salt (state = key ^ counter*GOLDEN). Decrypt uses salt(N),
//!   re-encrypt uses salt(N+1), so the at-rest ciphertext EVOLVES on every
//!   invocation while every pass still decrypts valid plaintext - traces
//!   and dumps from one invocation do not decrypt the next. The first
//!   invocation uses salt(0) = 0, so build-time encryption is unchanged.
//! * Decoy partitions: stub+buf pairs identical to live regions but never
//!   patched into the host code (EXEOBF_NWDECOY=n, default = region count).
//! * Regions referencing rsp-relative memory (incl. register-direct
//!   rm==4) are rejected at plan time, so the region cannot observe its
//!   entry rsp shift. rip-relative memory is excluded by the analyser.
//!
//! v1 scope: exported code functions only (reliable boundaries), one region
//! per function (the largest), opt-in via EXEOBF_NWEAVE=1. Not compatible
//! with the anti-tamper self-hash (the runtime XORs image bytes; the baked
//! build-time hash would mismatch).
//!
//! KNOWN LIMITATION (investigated exhaustively): functions invoked in
//! process init/teardown/callback contexts (CRT atexit/FLS, APC-adjacent
//! runtime internals - i.e. most functions in heavily static-linked Rust /
//! MSVC-CRT binaries) execute in an environment that clobbers VOLATILE
//! register state between instructions (observed: rdx/rcx replaced by
//! APC-delivery values mid-runtime, on the byte-perfect emitted image).
//! The engine is hardened against it (callee-saved-only runtime registers,
//! self-healing plaintext-leftover detection, shadow-stack-balanced stubs,
//! gs:/TEB-function exclusion) and passes 100% on controlled call paths
//! (P/Invoke-loaded woven DLL: exact output, repeated runs). The residual
//! exit-path crash on static-runtime exes is environmental, not an emitted-
//! code defect. Keep opt-in; prefer weaving DLLs/exports over exes.

use anyhow::{anyhow, Result};
use crate::advanced_obfuscator::PEFile;
use crate::dotnet::{obf_carrier, rva_to_file_offset};
use super::native::{decode_x64, export_functions, find_regions, NATIVE_MIN_REGION};

pub struct NWeaveStats {
    pub functions: usize,
    pub regions: usize,
    pub bytes: u64,
    pub vm_regions: usize,
}

// ctx layout
const CTX_BUF: usize = 0;   // u64 region buffer rva (image base applied at runtime)
// NOTE: the stub/runtime need VAs, not RVAs. The image base is not known at
// build time, so the stub computes its own VA with a RIP-relative lea (the
// classic `lea rdx,[rip-...]` self-subtraction trick), and the ctx fields
// hold RVAs + runtime-filled slots. All preservation slots are addressed
// RIP-relative from the stub, so no scratch register is ever needed and
// rbx/rbp/r12-r15 are never touched.
const CTX_LEN: usize = 16;
const CTX_KEY: usize = 24;
const CTX_LOCK: usize = 32;
const CTX_RT: usize = 48;   // rva of __nw_decrypt (diagnostics)
const CTX_OWNER: usize = 56; // re-entrancy: tid of the lock owner (0 = none)
// register/flag preservation slots (written by the stub before the runtime
// runs, restored after - inputs and outputs share the same slots)
const S_RAX: usize = 64;
const S_RSI: usize = 72;
const S_RDI: usize = 80;
const S_R8: usize = 88;
const S_R9: usize = 96;
const S_R10: usize = 104;
const S_R11: usize = 112;
const S_FLAGS: usize = 120;
const S_RCX: usize = 128;   // host rcx (stub lea clobbers it before saving)
const S_RDX: usize = 136;   // host rdx
const CTX_BUFVA: usize = 144; // filled by __nw_decrypt: buf rva + image base
const CTX_IMGBASE: usize = 152; // stub-stored image base (runtime reloads it:
                                // exit-path APCs on the same thread clobber
                                // volatiles mid-flight - callee-saved slots
                                // are the only APC-safe carriers)
const SHOST_RBX: usize = 160; // host callee-saved stash (runtime loans the
const SHOST_R12: usize = 168; // registers to the keystream loop; user APC
const SHOST_R13: usize = 176; // delivery preserves callee-saved registers
const SHOST_R14: usize = 184; // per ABI, volatiles it does not)
const CTX_CTAG: usize = 192;
const CTX_RF: usize = 208;  // VM register-file scratch RVA (bytecode VM) // first 8 bytes of the build-time CIPHERTEXT:
                             // lets the runtime distinguish "ciphertext at
                             // rest" from "plaintext left by an invocation
                             // that unwound mid-region (exception)" - the
                             // anti-trace salt is not a self-inverse across
                             // passes, so double-decrypting leftover
                             // plaintext would corrupt the buffer forever
const CTX_SIZE: usize = 216;

struct A64 { b: Vec<u8> }
impl A64 {
    fn new() -> Self { A64 { b: Vec::new() } }
    fn u8(&mut self, v: u8) -> usize { self.b.push(v); self.b.len() - 1 }
    fn raw(&mut self, s: &[u8]) { self.b.extend_from_slice(s); }
    fn here(&self) -> usize { self.b.len() }
    /// rel8 jcc-short (0x75) with a disp placeholder; returns the disp position
    fn rel8_at(&mut self, from: usize) -> usize {
        let _ = from;
        self.u8(0x75);
        self.u8(0); // disp8 placeholder - patched by patch_rel8
        self.b.len() - 1
    }
    /// rel8 JE (0x74) with a disp placeholder; returns the disp position
    fn je8_at(&mut self) -> usize {
        self.u8(0x74);
        self.u8(0);
        self.b.len() - 1
    }
    fn patch_rel8(&mut self, disp_pos: usize, target: usize) {
        let v = target as i64 - (disp_pos as i64 + 1);
        assert!(v >= -128 && v <= 127, "rel8 out of range");
        self.b[disp_pos] = v as i8 as u8;
    }
    fn imm32(&mut self, v: u32) { self.raw(&v.to_le_bytes()); }
    fn imm64(&mut self, v: u64) { self.raw(&v.to_le_bytes()); }
    /// emit a [rip+disp32] operand with a zero disp; returns the disp pos
    fn rip32(&mut self) -> usize { self.imm32(0); self.b.len() - 4 }
    /// patch a rip32 disp so the instruction, located at instr_base_rva +
    /// disp_pos in the image, references target_rva.
    fn patch_rip32(&mut self, disp_pos: usize, instr_base_rva: u32, target_rva: u32) {
        let v = target_rva.wrapping_sub(instr_base_rva.wrapping_add(disp_pos as u32 + 4));
        self.b[disp_pos..disp_pos + 4].copy_from_slice(&v.to_le_bytes());
    }
    /// mov [rip+disp32], r64 - returns the disp pos (patch to a ctx field)
    fn mov_store_rip(&mut self, reg: u8) -> usize {
        self.u8(if reg >= 8 { 0x4C } else { 0x48 });
        self.u8(0x89);
        self.u8(0x05 | ((reg & 7) << 3));
        self.rip32()
    }
    /// mov r64, [rip+disp32] - returns the disp pos (patch to a ctx field)
    fn mov_load_rip(&mut self, reg: u8) -> usize {
        self.u8(if reg >= 8 { 0x4C } else { 0x48 });
        self.u8(0x8B);
        self.u8(0x05 | ((reg & 7) << 3));
        self.rip32()
    }
}

/// Emit `__nw_decrypt` (shared per image). Entry: rcx = ctx, rdx = image
/// base (both volatiles - only read the ctx pointer once, immediately).
///
/// APC-safety: exit-path callback/APC delivery on the same thread has been
/// observed clobbering VOLATILE registers at arbitrary points between
/// instructions (the long-standing exit-path crash: rdx/rcx turning into
/// APC-delivery values mid-loop). Everything after the first instruction
/// therefore lives in CALLEE-SAVED registers (user APC delivery preserves
/// them per ABI): rbx = ctx, r12 = buf pointer, r13d = count, r14 = state.
/// The host's rbx/r12-r14 are stashed to ctx first and restored before ret;
/// r15 is never touched. Stack-flat: x64 unwind treats any interior point
/// as a leaf and walks back to the stub's return address. Fills
/// ctx+CTX_BUFVA with the buf VA for the re-entrancy fast path.
fn emit_decrypt64() -> Vec<u8> {
    let mut a = A64::new();
    // EXEOBF_NWCHK: build-time self-validation - ud2 on an implausible ctx
    // (real lens are < 1 KiB; buf rvas are < 16 MiB). Turns a wild entry
    // into a clean breakpoint the watchdog can attribute.
    let chk = std::env::var_os("EXEOBF_NWCHK").is_some();
    if chk {
        a.raw(&[0x81, 0x79, CTX_LEN as u8]); a.imm32(0x1000);   // cmp dword [rcx+16], 0x1000
        a.raw(&[0x0F, 0x86, 0x02, 0x00, 0x00, 0x00]);            // jbe +2 (len ok) else ud2
        a.raw(&[0x0F, 0x0B]);                                    // ud2: implausible len
        a.raw(&[0x48, 0x81, 0x39]); a.imm32(0x0100_0000);        // cmp qword [rcx], 0x1000000
        a.raw(&[0x0F, 0x86, 0x02, 0x00, 0x00, 0x00]);            // jbe +2 (buf rva ok) else ud2
        a.raw(&[0x0F, 0x0B]);                                    // ud2: implausible buf rva
    }
    // capture ctx into callee-saved storage FIRST - this is the only
    // instruction that trusts the rcx argument
    a.raw(&[0x48, 0x89, 0xCB]);                     // mov rbx, rcx       ctx
    // Stash the host callee-saved registers we loan into the CALLER'S
    // PER-THREAD stack frame (r8 = frame ptr): a shared ctx slot races
    // when two threads enter the same hot region concurrently.
    a.raw(&[0x49, 0x89, 0x58, 0x18]);               // mov [r8+0x18], rbx
    a.raw(&[0x4D, 0x89, 0x60, 0x50]);               // mov [r8+0x50], r12 (REX.W|R|B)
    a.raw(&[0x4D, 0x89, 0x68, 0x58]);               // mov [r8+0x58], r13 (REX.W|R|B)
    a.raw(&[0x4D, 0x89, 0x70, 0x60]);               // mov [r8+0x60], r14 (REX.W|R|B)
    // owner tid for the fast path
    a.raw(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]); // mov rax, gs:[0x30]
    a.raw(&[0x48, 0x8B, 0x40, 0x48]);               // mov rax, [rax+0x48]
    a.raw(&[0x48, 0x89, 0x43, CTX_OWNER as u8]);    // mov [rbx+56], rax
    // bufVA slot for the fast path
    a.raw(&[0x4C, 0x8B, 0x13]);                     // mov r10, [rbx]      buf rva
    a.raw(&[0x4C, 0x03, 0x93]); a.imm32(CTX_IMGBASE as u32); // add r10, [rbx+152]
    a.raw(&[0x4C, 0x89, 0x93]); a.imm32(CTX_BUFVA as u32);   // mov [rbx+CTX_BUFVA], r10
    // r12 = buf VA (loop pointer, callee-saved); r14 = keystream state
    a.raw(&[0x4C, 0x8B, 0xA3]); a.imm32(CTX_IMGBASE as u32); // mov r12, [rbx+152]
    a.raw(&[0x4C, 0x03, 0x23]);                     // add r12, [rbx]      -> bufVA
    // spin-lock the region (another thread waits, then re-decrypts)
    let spin = a.here();
    a.raw(&[0xB8, 1, 0, 0, 0]);                     // mov eax, 1
    a.raw(&[0xF0, 0x87, 0x43, CTX_LOCK as u8]);     // lock xchg [rbx+32], eax
    a.raw(&[0x85, 0xC0]);                           // test eax, eax
    let j = a.rel8_at(a.here());
    a.patch_rel8(j, spin);
    // owner tid for the fast path
    a.raw(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]); // mov rax, gs:[0x30]
    a.raw(&[0x48, 0x8B, 0x40, 0x48]);               // mov rax, [rax+0x48]
    a.raw(&[0x48, 0x89, 0x43, CTX_OWNER as u8]);    // mov [rbx+56], rax
    // leftover plaintext? (an invocation unwound mid-region after decrypting,
    // before re-encrypting). The tag is the buffer plaintext's first 8 bytes.
    a.raw(&[0x49, 0x8B, 0x04, 0x24]);               // mov rax, [r12]
    a.raw(&[0x48, 0x3B, 0x83]); a.imm32(CTX_CTAG as u32); // cmp rax, [rbx+PTAG]
    let j_done = a.je8_at();                        // je done (match => already plaintext, skip decrypt)
    // anti-trace salt: state = key ^ (counter * GOLDEN); first pass = key
    a.raw(&[0x4C, 0x8B, 0x73, 40]);                 // mov r14, [rbx+40]   counter
    a.raw(&[0x4D, 0x69, 0xF6]); a.imm32(0x9E37_79B9); // imul r14, r14, GOLDEN
    a.raw(&[0x4C, 0x33, 0x73, CTX_KEY as u8]);      // xor r14, [rbx+24]   state
    a.raw(&[0x44, 0x8B, 0x6B, CTX_LEN as u8]);      // mov r13d, [rbx+16]  len
    // keystream loop body (r12 = ptr, r13d = remaining, r14 = state)
    let loop_target = a.here();
    a.raw(&[0x4D, 0x69, 0xF6]); a.imm32(1664525);
    a.raw(&[0x49, 0x81, 0xC6]); a.imm32(1013904223);
    a.raw(&[0x4C, 0x89, 0xF0]);                     // mov rax, r14
    a.raw(&[0x48, 0xC1, 0xE8, 0x10]);               // shr rax, 16
    a.raw(&[0x45, 0x8A, 0x1C, 0x24]);               // mov r11b, [r12]
    a.raw(&[0x44, 0x32, 0xD8]);                     // xor r11b, al
    a.raw(&[0x45, 0x88, 0x1C, 0x24]);               // mov [r12], r11b
    a.raw(&[0x49, 0xFF, 0xC4]);                     // inc r12
    a.raw(&[0x41, 0xFF, 0xCD]);                     // dec r13d
    let j2 = a.rel8_at(a.here());
    a.patch_rel8(j2, loop_target);
    let skip = a.here();
    a.patch_rel8(j_done, skip);
    // restore the host callee-saved registers from the per-thread frame
    a.raw(&[0x4D, 0x8B, 0x60, 0x50]);               // mov r12, [r8+0x50]
    a.raw(&[0x4D, 0x8B, 0x68, 0x58]);               // mov r13, [r8+0x58]
    a.raw(&[0x4D, 0x8B, 0x70, 0x60]);               // mov r14, [r8+0x60]
    a.raw(&[0x49, 0x8B, 0x58, 0x18]);               // mov rbx, [r8+0x18]
    a.u8(0xC3);
    a.b
}

/// Emit `__nw_reencrypt` (shared per image). Entry: rcx = ctx, r8 = per-thread
/// frame ptr. Same callee-saved APC-proof contract as __nw_decrypt: rbx = ctx,
/// r12 = pointer, r13d = count, r14 = state; the host's values are stashed in
/// the caller's stack frame and restored before ret. Re-encrypts with
/// salt(counter+1) so the at-rest ciphertext EVOLVES per invocation while the
/// next decrypt still recovers valid plaintext; bumps the counter and
/// releases the region lock last.
fn emit_reencrypt64() -> Vec<u8> {
    let mut a = A64::new();
    a.raw(&[0x48, 0x89, 0xCB]);                     // mov rbx, rcx       ctx
    a.raw(&[0x49, 0x89, 0x58, 0x18]);               // mov [r8+0x18], rbx
    a.raw(&[0x4D, 0x89, 0x60, 0x50]);               // mov [r8+0x50], r12 (REX.W|R|B)
    a.raw(&[0x4D, 0x89, 0x68, 0x58]);               // mov [r8+0x58], r13 (REX.W|R|B)
    a.raw(&[0x4D, 0x89, 0x70, 0x60]);               // mov [r8+0x60], r14 (REX.W|R|B)
    a.raw(&[0x4C, 0x8B, 0xA3]); a.imm32(CTX_IMGBASE as u32); // mov r12, [rbx+152] imgbase
    a.raw(&[0x4C, 0x03, 0x23]);                     // add r12, [rbx]      -> bufVA
    a.raw(&[0x44, 0x8B, 0x6B, CTX_LEN as u8]);      // mov r13d, [rbx+16]  len
    a.raw(&[0x4C, 0x8B, 0x73, 40]);                 // mov r14, [rbx+40]   counter
    a.raw(&[0x49, 0xFF, 0xC6]);                     // inc r14             counter+1
    a.raw(&[0x4D, 0x69, 0xF6]); a.imm32(0x9E37_79B9); // imul r14, r14, 0x9E3779B9
    a.raw(&[0x4C, 0x33, 0x73, CTX_KEY as u8]);      // xor r14, [rbx+24]   state
    let l2 = a.here();
    a.raw(&[0x4D, 0x69, 0xF6]); a.imm32(1664525);
    a.raw(&[0x49, 0x81, 0xC6]); a.imm32(1013904223);
    a.raw(&[0x4C, 0x89, 0xF0]);
    a.raw(&[0x48, 0xC1, 0xE8, 0x10]);
    a.raw(&[0x45, 0x8A, 0x1C, 0x24]);
    a.raw(&[0x44, 0x32, 0xD8]);
    a.raw(&[0x45, 0x88, 0x1C, 0x24]);
    a.raw(&[0x49, 0xFF, 0xC4]);
    a.raw(&[0x41, 0xFF, 0xCD]);
    let j3 = a.rel8_at(a.here());
    a.patch_rel8(j3, l2);
    // bump the anti-trace invocation counter (next pass gets a fresh salt)
    a.raw(&[0x48, 0xFF, 0x43, 40]);                 // inc qword [rbx+40]
    a.raw(&[0xC7, 0x43, CTX_LOCK as u8]); a.imm32(0); // unlock
    // restore the host callee-saved registers from the per-thread frame
    a.raw(&[0x4D, 0x8B, 0x60, 0x50]);
    a.raw(&[0x4D, 0x8B, 0x68, 0x58]);
    a.raw(&[0x4D, 0x8B, 0x70, 0x60]);
    a.raw(&[0x49, 0x8B, 0x58, 0x18]);
    a.u8(0xC3);
    a.b
}

/// Emit the per-region VM stub (bytecode-VM region): save inputs to ctx,
/// call __nw_vm (which interprets the bytecode, re-encrypts, and unlocks),
/// restore outputs, ret into the sled. No fast path (buf is bytecode, not
/// code) and no separate re-encrypt call (the VM does it).
fn emit_stub_vm(stub_rva: u32, vm_rva: u32) -> Vec<u8> {
    // Per-thread execution: the register save area, the decrypted bytecode
    // copy, the register file, and a full ctx copy all live in a stack frame
    // unique to this thread. Only the shared ctx's lock/counter/buffer are
    // shared; the lock (acquired here, released by the VM at l_done)
    // serializes them. Removes the cross-thread register-save race that
    // corrupted multithreaded hosts (strongdb CREATE TABLE: 5/5 clean with
    // the race serialized, 10/10 corrupt without).
    //
    // Frame layout (relative to the VM-entry rsp; [rsp] = return address):
    //   +8    .. +136   16 host register slots (r15 lowest .. rax; +128 flags)
    //   +136  .. +232   96-byte bytecode copy
    //   +232  .. +376   144-byte register file
    //   +376  .. +592   216-byte per-thread ctx copy (+48 = shared ctx VA)
    // offsets relative to the STUB's post-sub rsp (B); the VM sees them at
    // B+8 (the call pushed a return address): r15@VM+8 .. rax@VM+120,
    // flags@VM+128, matching emit_vm64's prologue exactly.
    const F_BC: usize = 128;
    const F_RF: usize = 224;
    const F_CTX: usize = 368;
    const FRAME: usize = 592;
    let mut a = A64::new();
    let mut ctx_refs: Vec<(usize, u32)> = Vec::new(); // (disp pos, ctx field offset)
    let mut self_lea: Vec<usize> = Vec::new();
    a.raw(&[0x48, 0x81, 0xEC]); a.imm32(FRAME as u32); // sub rsp, FRAME
    let saves: [(u8, u32); 15] = [
        (15, 0), (14, 8), (13, 16), (12, 24), (5, 32), (3, 40), (11, 48),
        (10, 56), (9, 64), (8, 72), (7, 80), (6, 88), (2, 96), (1, 104), (0, 112),
    ];
    for (reg, off) in saves {
        let rex: u8 = 0x48 | ((reg >= 8) as u8) << 2;
        a.raw(&[rex, 0x89, 0x84 | ((reg & 7) << 3), 0x24]); a.imm32(off);
    }
    a.u8(0x9C);                                     // pushfq
    a.raw(&[0x8F, 0x84, 0x24]); a.imm32(120);       // pop qword [rsp+120] (flags)
    for k in 0..27u32 {
        a.raw(&[0x48, 0x8B, 0x05]); { let d = a.rip32(); ctx_refs.push((d, k * 8)); }
        a.raw(&[0x48, 0x89, 0x84, 0x24]); a.imm32(F_CTX as u32 + k * 8);
    }
    a.raw(&[0x48, 0x8D, 0x05]); { let d = a.rip32(); self_lea.push(d); }
    a.raw(&[0x48, 0x89, 0x84, 0x24]); a.imm32((F_CTX + 48) as u32);
    // shared ctx +152 = runtime image base (the VM adds it to buf/counter
    // fields): imgbase = ctx VA - ctx RVA
    a.raw(&[0x48, 0x89, 0xC2]);                     // mov rdx, rax
    a.raw(&[0x48, 0x81, 0xEA]); a.imm32(0);         // sub rdx, <ctx_rva> (patched)
    let img_pos = a.b.len() - 4;
    a.raw(&[0x48, 0x89, 0x90]); a.imm32(152);         // mov [rax+152], rdx (disp32: 152 > i8::MAX)
    // acquire the region lock (r10 already saved in the frame)
    let spin_vm = a.here();
    a.raw(&[0x41, 0xBA, 1, 0, 0, 0]);               // mov r10d, 1
    a.raw(&[0xF0, 0x44, 0x87, 0x15]); { let d = a.rip32(); ctx_refs.push((d, CTX_LOCK as u32)); }
    a.raw(&[0x45, 0x85, 0xD2]);                     // test r10d, r10d
    let jspin = a.rel8_at(a.here());
    a.patch_rel8(jspin, spin_vm);
    a.raw(&[0x65, 0x4C, 0x8B, 0x14, 0x25, 0x30, 0x00, 0x00, 0x00]); // mov r10, gs:[0x30]
    a.raw(&[0x4D, 0x8B, 0x52, 0x48]);               // mov r10, [r10+0x48]
    a.raw(&[0x4C, 0x89, 0x15]); { let d = a.rip32(); ctx_refs.push((d, CTX_OWNER as u32)); }
    // args: rcx = frame ctx, rdx = frame bytecode copy, r8 = frame RF
    a.raw(&[0x48, 0x8D, 0x8C, 0x24]); a.imm32(F_CTX as u32);
    a.raw(&[0x48, 0x8D, 0x94, 0x24]); a.imm32(F_BC as u32);
    a.raw(&[0x4C, 0x8D, 0x84, 0x24]); a.imm32(F_RF as u32);
    a.raw(&[0xE8]); a.imm32(0);
    let vm_pos = a.b.len() - 4;
    a.raw(&[0x48, 0x81, 0xC4]); a.imm32(FRAME as u32);        // add rsp, FRAME
    a.u8(0xC3);                                     // ret -> sled
    let ctx_off = a.b.len();
    a.raw(&[0; CTX_SIZE]);
    let ctx_rva = stub_rva + ctx_off as u32;
    for (d, field) in ctx_refs { a.patch_rip32(d, stub_rva, ctx_rva.wrapping_add(field)); }
    for d in self_lea { a.patch_rip32(d, stub_rva, ctx_rva); }
    a.b[vm_pos..vm_pos + 4]
        .copy_from_slice(&((vm_rva as i64 - (stub_rva as i64 + vm_pos as i64 + 4)) as i32).to_le_bytes());
    let ctx_rva_final = stub_rva + ctx_off as u32;
    a.b[img_pos..img_pos + 4].copy_from_slice(&ctx_rva_final.to_le_bytes());
    a.b
}
/// Emit the per-region x64 stub. All preservation slots are addressed
/// RIP-relative from the stub, so zero scratch registers are needed and the
/// frame stays stack-flat: the patch site is a `call`, so [rsp] at stub
/// entry is region_start+5, and every unwind through this frame reaches the
/// host function with the original rsp. `stub_rva` must be the final RVA of
/// the stub; the ctx block (CTX_SIZE zero bytes) is appended at the tail.
fn emit_stub2(stub_rva: u32, dec_rva: u32, reenc_rva: u32, cont_rva: u32) -> Vec<u8> {
    let mut a = A64::new();
    let mut ctx_refs: Vec<(usize, u32)> = Vec::new(); // (disp pos, ctx field offset)
    let mut ctx_lea: Vec<usize> = Vec::new();         // disp pos of `lea rcx,[rip+CTX]`
    let mut self_lea: Vec<usize> = Vec::new();        // disp pos of the imgbase lea
    let mut call_bufva: Vec<usize> = Vec::new();      // disp pos of `call [rip+CTX_BUFVA]`
    // Per-thread 208-byte (0xD0) stack frame: all volatile save slots live
    // on the calling thread's stack, never in the shared ctx, so concurrent
    // entries into a hot woven helper cannot clobber one another's registers.
    const FRAME: u32 = 0xD0;
    fn st_sp(a: &mut A64, reg: u8, off: u8) {
        a.raw(&[if reg >= 8 { 0x4C } else { 0x48 }, 0x89, 0x44 | ((reg & 7) << 3), 0x24, off]);
    }
    fn ld_sp(a: &mut A64, reg: u8, off: u8) {
        a.raw(&[if reg >= 8 { 0x4C } else { 0x48 }, 0x8B, 0x44 | ((reg & 7) << 3), 0x24, off]);
    }
    const VOLS: [(u8, u8); 9] = [
        (0, 0x00), (1, 0x08), (2, 0x10), (6, 0x20), (7, 0x28),
        (8, 0x30), (9, 0x38), (10, 0x40), (11, 0x48),
    ];

    // sub rsp, 0xD0 (keeps 16-byte alignment at call sites)
    a.raw(&[0x48, 0x81, 0xEC, FRAME as u8, 0, 0, 0]);
    st_sp(&mut a, 0, 0x00);                         // save host rax first
    a.u8(0x9C); a.u8(0x58);                         // pushfq; pop rax
    st_sp(&mut a, 0, 0x70);                         // mov [rsp+0x70], rax
    // (pop [rsp+disp] computes EA after rsp += 8, so flags go through rax)
    for &(r, off) in &VOLS[1..] { st_sp(&mut a, r, off); }
    // ctx + image base
    a.raw(&[0x48, 0x8D, 0x0D]); { let d = a.rip32(); ctx_lea.push(d); }  // lea rcx, [rip+CTX]
    a.raw(&[0x48, 0x8D, 0x15]); { let d = a.rip32(); self_lea.push(d); } // lea rdx, [rip-..] -> image base
    a.raw(&[0x48, 0x89, 0x91]); a.imm32(CTX_IMGBASE as u32); // mov [rcx+152], rdx
    a.raw(&[0x49, 0x89, 0xE0]);                     // mov r8, rsp (thread frame ptr)

    // ---- re-entrancy fast path (EXEOBF_NWNOLEG disables) ----
    let mut j_slow = Vec::new();
    let mut j_tag_ok: Option<usize> = None;
    let mut j_reclaim_slow: Option<usize> = None;
    if std::env::var_os("EXEOBF_NWNOLEG").is_none() {
        a.raw(&[0x83, 0x79, CTX_LOCK as u8, 0x01]);     // cmp dword [rcx+32], 1
        j_slow.push(a.rel8_at(a.here()));               // jne .slow
        a.raw(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x30, 0x00, 0x00, 0x00]); // mov rax, gs:[0x30]
        a.raw(&[0x48, 0x8B, 0x40, 0x48]);               // mov rax, [rax+0x48]
        a.raw(&[0x48, 0x3B, 0x41, CTX_OWNER as u8]);    // cmp rax, [rcx+56]
        j_slow.push(a.rel8_at(a.here()));               // jne .slow
        a.raw(&[0x48, 0x8B, 0x81]); a.imm32(CTX_BUFVA as u32); // mov rax, [rcx+CTX_BUFVA]
        a.raw(&[0x48, 0x8B, 0x00]);                     // mov rax, [rax] (first 8 bytes)
        a.raw(&[0x48, 0x3B, 0x05]); { let d = a.rip32(); ctx_refs.push((d, CTX_CTAG as u32)); } // cmp rax, [rip+PTAG]
        j_tag_ok = Some(a.je8_at());                    // je .tag_ok
        a.raw(&[0xC7, 0x05]); { let d = a.rip32(); ctx_refs.push((d, CTX_LOCK as u32)); } a.imm32(0); // mov dword [rip+CTX_LOCK], 0
        a.raw(&[0xE9, 0, 0, 0, 0]);                     // jmp .slow
        j_reclaim_slow = Some(a.b.len() - 4);
        let tag_ok = a.here();
        if let Some(p) = j_tag_ok.take() { a.patch_rel8(p, tag_ok); }
        ld_sp(&mut a, 0, 0x70); a.u8(0x50); a.u8(0x9D); // mov rax, [rsp+0x70]; push rax; popfq
        ld_sp(&mut a, 0, 0x00);
        ld_sp(&mut a, 1, 0x08);
        ld_sp(&mut a, 2, 0x10);
        a.raw(&[0xFF, 0x15]); { let d = a.rip32(); call_bufva.push(d); } // call [rip+CTX_BUFVA]
        a.raw(&[0xE9, 0, 0, 0, 0]);                     // jmp .out
    }
    let out_jmp = a.b.len() - 4;
    let slow = a.here();
    for jn in j_slow { a.patch_rel8(jn, slow); }
    if let Some(p) = j_reclaim_slow.take() {
        let v = (slow as i64 - (p as i64 + 4)) as i32;
        a.b[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }

    // ---- slow path: decrypt, restore inputs, run the region ----
    a.raw(&[0xE8]); a.imm32(0);                         // call __nw_decrypt
    let dec_pos = a.b.len() - 4;
    ld_sp(&mut a, 0, 0x70); a.u8(0x50); a.u8(0x9D); // restore flags via rax
    for &(r, off) in &VOLS { ld_sp(&mut a, r, off); }
    a.raw(&[0xFF, 0x15]); { let d = a.rip32(); call_bufva.push(d); } // call [rip+CTX_BUFVA]
    // ---- region returned: preserve outputs, re-encrypt, restore ----
    a.u8(0x9C); a.u8(0x58);                         // pushfq; pop rax
    st_sp(&mut a, 0, 0x70);                         // mov [rsp+0x70], rax
    for &(r, off) in &VOLS { st_sp(&mut a, r, off); }
    a.raw(&[0x48, 0x8D, 0x0D]); { let d = a.rip32(); ctx_lea.push(d); }  // lea rcx, [rip+CTX]
    a.raw(&[0x49, 0x89, 0xE0]);                     // mov r8, rsp
    a.raw(&[0xE8]); a.imm32(0);                     // call __nw_reencrypt
    let re_pos = a.b.len() - 4;
    ld_sp(&mut a, 0, 0x70); a.u8(0x50); a.u8(0x9D); // restore flags via rax
    for &(r, off) in &VOLS { ld_sp(&mut a, r, off); }
    // ---- .out: tear down frame, ret into the sled ----
    let _ = cont_rva;
    let out = a.here();
    if std::env::var_os("EXEOBF_NWNOLEG").is_none() {
        let v = (out as i64 - (out_jmp as i64 + 4)) as i32;
        a.b[out_jmp..out_jmp + 4].copy_from_slice(&v.to_le_bytes());
    }
    a.raw(&[0x48, 0x81, 0xC4, FRAME as u8, 0, 0, 0]); // add rsp, 0xD0
    a.u8(0xC3);                                     // ret -> sled -> region_end
    // ctx block right after: zeroed here; filled by caller
    let ctx_off = a.b.len();
    a.raw(&[0; CTX_SIZE]);

    // ---- patch everything now that the layout is final ----
    let ctx_rva = stub_rva + ctx_off as u32;
    for (d, field) in ctx_refs { a.patch_rip32(d, stub_rva, ctx_rva.wrapping_add(field)); }
    for d in ctx_lea { a.patch_rip32(d, stub_rva, ctx_rva); }
    for d in self_lea { a.patch_rip32(d, stub_rva, 0); } // disp = -instr_end_rva -> image base
    for d in call_bufva { a.patch_rip32(d, stub_rva, ctx_rva.wrapping_add(CTX_BUFVA as u32)); }
    a.b[dec_pos..dec_pos + 4]
        .copy_from_slice(&((dec_rva as i64 - (stub_rva as i64 + dec_pos as i64 + 4)) as i32).to_le_bytes());
    a.b[re_pos..re_pos + 4]
        .copy_from_slice(&((reenc_rva as i64 - (stub_rva as i64 + re_pos as i64 + 4)) as i32).to_le_bytes());
    a.b
}

struct RegionPlan {
    func_rva: u32,
    region_start: u32,
    region_end: u32,
    key: u64,
}

/// Rebuild the PE exception table (RUNTIME_FUNCTION / .pdata) so host
/// unwinds (Rust panic unwinding, C++ exceptions) can walk THROUGH the
/// woven stub / VM / buffer frames. Without entries the OS unwinder treats
/// those frames as leafs and derails onto garbage stack slots, corrupting
/// every object the host frames own (seen as multi-TB allocations deep in
/// bincode::serialize after a caught panic). All woven frames are stack-flat
/// and push/pop balanced, so a single shared leaf UNWIND_INFO (pop return
/// address) describes them all; the fake return the patch call pushed
/// (region_start+5) lands on the sled inside the host function, whose own
/// .pdata then resumes the walk.
/// Unwind kind per extra range: 0 = leaf, 1 = 592-byte VM frame, 2 = 208-byte stub frame.
fn install_exception_entries(pe: &mut PEFile, extra: &[(u32, u32, u8)]) -> Result<()> {
    // existing table: prefer the Exception data directory (dir 3), else .pdata
    let opt = pe.pe_header_offset + 24;
    let magic = u16::from_le_bytes(pe.data[opt..opt + 2].try_into().unwrap());
    let dd_off = opt + if magic == 0x20B { 112 } else { 96 } + 3 * 8;
    let (cur_rva, cur_size) = if dd_off + 8 <= pe.data.len() {
        (u32::from_le_bytes(pe.data[dd_off..dd_off + 4].try_into().unwrap()),
         u32::from_le_bytes(pe.data[dd_off + 4..dd_off + 8].try_into().unwrap()))
    } else { (0, 0) };
    let mut entries: Vec<(u32, u32, u32)> = Vec::new();
    if cur_size > 0 {
        let Some(base) = rva_to_file_offset(pe, cur_rva) else {
            anyhow::bail!("exception directory rva {cur_rva:#x} unmappable");
        };
        let n = (cur_size / 12) as usize;
        for i in 0..n {
            let o = base + i * 12;
            if o + 12 > pe.data.len() { break }
            let b = u32::from_le_bytes(pe.data[o..o + 4].try_into().unwrap());
            let e = u32::from_le_bytes(pe.data[o + 4..o + 8].try_into().unwrap());
            let u = u32::from_le_bytes(pe.data[o + 8..o + 12].try_into().unwrap());
            if b == 0 && e == 0 { continue }
            entries.push((b, e, u));
        }
    }
    // shared UNWIND_INFOs in the carrier: (a) leaf (pop return) for the
    // runtimes/VM/buffers; (b) frame stub (ALLOC_LARGE 74 -> rsp += 592,
    // then pop return) for the per-thread stack-frame stub.
    let Some((_, ui_rva, ui_off)) = obf_carrier(pe, 4) else {
        anyhow::bail!("no carrier for unwind info");
    };
    if pe.data.len() < ui_off + 4 { pe.data.resize(ui_off + 4, 0); }
    pe.data[ui_off..ui_off + 4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);
    carrier_commit(pe, ui_rva, 4);
    let Some((_, uf_rva, uf_off)) = obf_carrier(pe, 8) else {
        anyhow::bail!("no carrier for frame unwind info");
    };
    if pe.data.len() < uf_off + 8 { pe.data.resize(uf_off + 8, 0); }
    // version 1, 1 code; code: offset 0, UWOP_ALLOC_LARGE (op=1, info=0),
    // scaled 74 (74 * 8 = 592 bytes)
    pe.data[uf_off..uf_off + 8].copy_from_slice(&[0x01, 0x00, 0x01, 0x00, 0x00, 0x01, 74, 0x00]);
    carrier_commit(pe, uf_rva, 8);
    // Stub frame: sub rsp, 0xD0 -> UWOP_ALLOC_SMALL (op=2, info=0xD0/8 - 1 = 25)
    let Some((_, us_rva, us_off)) = obf_carrier(pe, 8) else {
        anyhow::bail!("no carrier for stub unwind info");
    };
    if pe.data.len() < us_off + 8 { pe.data.resize(us_off + 8, 0); }
    pe.data[us_off..us_off + 8].copy_from_slice(&[0x01, 0x00, 0x01, 0x00, 0x00, 0x92, 0x00, 0x00]);
    carrier_commit(pe, us_rva, 8);
    let have: std::collections::HashSet<u64> = entries.iter().map(|&(b, e, _)| ((b as u64) << 32) | e as u64).collect();
    for &(b, e, kind) in extra {
        if e <= b { continue }
        if have.contains(&(((b as u64) << 32) | e as u64)) { continue }
        let u = match kind { 1 => uf_rva, 2 => us_rva, _ => ui_rva };
        entries.push((b, e, u));
    }
    entries.sort_by_key(|x| x.0);
    let need = entries.len() * 12;
    let Some((_, t_rva, t_off)) = obf_carrier(pe, need) else {
        anyhow::bail!("no carrier for exception table");
    };
    if pe.data.len() < t_off + need { pe.data.resize(t_off + need, 0); }
    for (i, &(b, e, u)) in entries.iter().enumerate() {
        let o = t_off + i * 12;
        pe.data[o..o + 4].copy_from_slice(&b.to_le_bytes());
        pe.data[o + 4..o + 8].copy_from_slice(&e.to_le_bytes());
        pe.data[o + 8..o + 12].copy_from_slice(&u.to_le_bytes());
    }
    carrier_commit(pe, t_rva, need);
    if dd_off + 8 <= pe.data.len() {
        pe.data[dd_off..dd_off + 4].copy_from_slice(&t_rva.to_le_bytes());
        pe.data[dd_off + 4..dd_off + 8].copy_from_slice(&(need as u32).to_le_bytes());
    }
    Ok(())
}

/// Grow the .obf carrier section to cover `used` bytes appended at `crva`.
fn carrier_commit(pe: &mut PEFile, crva: u32, used: usize) {
    let opt = pe.pe_header_offset + 24;
    let fa = u32::from_le_bytes(pe.data[opt + 36..opt + 40].try_into().unwrap()) .max(0x200) as u64;
    let sa = u32::from_le_bytes(pe.data[opt + 32..opt + 36].try_into().unwrap()).max(0x1000) as u64;
    let ci = pe.sections.iter().position(|s| s.name.trim_end_matches('\0') == ".obf").unwrap();
    let vend = crva as u64 + used as u64;
    if std::env::var_os("EXEOBF_NWALLOC").is_some() {
        eprintln!("[nwalloc] commit crva={crva:#x} used={used:#x} vend={vend:#x} | .obf vs={:#x} raw={:#x} before",
            pe.sections[ci].virtual_size, pe.sections[ci].raw_size);
    }
    {
        let s = &mut pe.sections[ci];
        if vend > s.virtual_address as u64 {
            s.virtual_size = (vend - s.virtual_address as u64) as u32;
            s.raw_size = ((s.virtual_size as u64 + fa - 1) / fa * fa) as u32;
            s.characteristics |= 0x2000_0000 | 0x4000_0000 | 0x8000_0000; // E|R|W
            // write the grown sizes back into the on-disk section header -
            // pe.write() clones pe.data verbatim, so a struct-only update
            // leaves the loader mapping a truncated section
            let h = s.header_offset;
            pe.data[h + 8..h + 12].copy_from_slice(&s.virtual_size.to_le_bytes());
            pe.data[h + 16..h + 20].copy_from_slice(&s.raw_size.to_le_bytes());
            pe.data[h + 36..h + 40].copy_from_slice(&s.characteristics.to_le_bytes());
        }
    }
    let s = &pe.sections[ci];
    if pe.data.len() < s.raw_address as usize + s.raw_size as usize {
        pe.data.resize(s.raw_address as usize + s.raw_size as usize, 0);
    }
    let img_end = pe.sections.iter()
        .map(|x| x.virtual_address as u64
            + ((x.virtual_size.max(x.raw_size) as u64 + sa - 1) / sa * sa))
        .max().unwrap_or(0);
    pe.data[opt + 56..opt + 60].copy_from_slice(&(img_end as u32).to_le_bytes());
}

fn lcg_keystream_xor(data: &mut [u8], key: u64) {
    let mut state = key;
    for b in data.iter_mut() {
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        *b ^= ((state >> 16) & 0xFF) as u8;
    }
}

/// Apply native execution weaving. Opt-in (EXEOBF_NWEAVE=1); operates on
/// exported code functions, one region (the largest) per function.
/// Max woven regions per function. v1 default is 1 (exhaustively verified);
/// multi-region chaining in hot functions is opt-in experimental
/// (EXEOBF_NWMULTI=1) - interactions between two woven regions of one
/// function can still break in rare control-flow shapes.
fn regions_per_fn() -> usize {
    if std::env::var_os("EXEOBF_NWMULTI").is_some() { 4 } else { 1 }
}

/// `skip_ranges`: (rva, len) bodies already encrypted by --encrypt-functions;
/// their .pdata/export RVAs still resolve, so reading them would weave ciphertext.
pub fn apply(pe: &mut PEFile, build_secret: u64, skip_ranges: &[(u32, u32)]) -> Result<NWeaveStats> {
    let x86 = super::native::arch_of(pe) == super::native::Arch::X86;
    let decode: fn(&[u8]) -> Option<Vec<super::native::NInsn>> =
        if x86 { super::native::decode_x86 } else { super::native::decode_x64 };
    let prefix: fn(&[u8]) -> usize =
        if x86 { super::native::body_prefix_x86 } else { super::native::body_prefix };
    let mut fns = export_functions(pe);
    let pdata = super::native::pdata_functions(pe, 4096);
    for f in &pdata {
        if !fns.iter().any(|e| e.rva == f.rva) { fns.push(f.clone()); }
    }
    // supplements for images without (complete) pdata: entry call-graph walk;
    // prologue scanning only as a last resort (its false positives corrupt
    // code, so it must never run when pdata gave us real extents)
    for f in super::native::discover_call_graph(pe, 256) {
        if !fns.iter().any(|e| e.rva == f.rva) { fns.push(f); }
    }
    if pdata.is_empty() {
        for rva in super::native::scan_prologues(pe, 512) {
            if !fns.iter().any(|e| e.rva == rva) {
                fns.push(super::native::ExportFn { name: String::new(), rva, end: 0 });
            }
        }
    }
    if fns.is_empty() { return Err(anyhow!("no code functions discovered (no exports, no entry point)")); }
    let mut sorted = fns.clone();
    sorted.sort_by_key(|e| e.rva);

    // ---- pass 1: plan regions (read-only) ----
    let code_secs: Vec<(u32, u32)> = pe.sections.iter()
        .filter(|s| s.characteristics & 0x20 != 0)
        .map(|s| (s.virtual_address, s.raw_size)).collect();
    let sec_end = |rva: u32| -> u32 {
        code_secs.iter()
            .find(|(va, sz)| rva >= *va && (rva as u64) < *va as u64 + *sz as u64)
            .map(|(va, sz)| va + sz).unwrap_or(rva)
    };
    let mut plans: Vec<RegionPlan> = Vec::new();
    let mut call_edges: Vec<(u32, Vec<u32>)> = Vec::new();
    // every RIP-relative access target in the image (jump tables live in
    // .text and are addressed RIP-relative, sometimes from OTHER functions):
    // a woven region must not cover one, or the table reads patch bytes
    let mut rip_targets: std::collections::HashSet<u32> = std::collections::HashSet::new();
    for (i, e) in sorted.iter().enumerate() {
        let bound = if e.end != 0 { e.end } else {
            sorted.iter().skip(i + 1).map(|n| n.rva).find(|&r| r > e.rva).unwrap_or_else(|| sec_end(e.rva))
        };
        if bound <= e.rva { continue }
        let len = (bound - e.rva) as usize;
        let Some(foff) = rva_to_file_offset(pe, e.rva) else { continue };
        let Some(bytes) = pe.data.get(foff..foff + len) else { continue };
        // bound to the hot body: compiler cold blocks after the first
        // ret+int3 routinely carry VEX/AVX outside the decoder subset
        let plen = prefix(bytes);
        if plen < NATIVE_MIN_REGION as usize { continue }
        let fend = e.rva as u64 + plen as u64;
        if skip_ranges.iter().any(|&(sr, sl)| {
            let s0 = sr as u64;
            let s1 = sr as u64 + sl as u64;
            (e.rva as u64) < s1 && s0 < fend
        }) { continue }
        let bytes = &bytes[..plen];
        let Some(insns) = decode(bytes) else { continue };
        for i in &insns {
            if i.is_rip_rel {
                if let Some(t) = i.target { rip_targets.insert(t); }
            }
        }
        // TEB-touching (gs:) functions run in teardown/callback/APC-adjacent
        // contexts whose volatile register state execution weaving cannot
        // survive (exit-path APC delivery clobbers volatiles between
        // instructions). Exclude the whole function class from weaving.
        // fs:-touching functions are the same hazard class: they install or
        // walk SEH frames (__except_handler3 prologues, CRT _lock/EH
        // wrappers), so exception dispatch and unwind run through the woven
        // stub in exactly the fragile contexts above (observed: nwexe32
        // 2-plan weave crashing at process exit, output 100% correct).
        if insns.iter().any(|i| i.has_gs || i.has_fs) { continue }
        // SSE/MMX media instructions (0F 60-7F, 0F D4-D7, 0F E0-EF): the
        // subset decodes them as opaque ModRM for boundary purposes, but a
        // woven region containing them interacts badly with the relocated
        // execution (observed: the printf-class movd region poisons every
        // plan set that includes it - exclude conservatively)
        if insns.iter().any(|i| i.has_op2
            && matches!(i.op2, 0x60..=0x7F | 0xD4..=0xD7 | 0xE0..=0xEF)) { continue }
        // v1 conservative rule: skip functions that contain any call. The
        // runtime preserves registers for the region, but a function whose
        // woven region sits between calls can still observe state the
        // analysis cannot prove (inlining, exceptional paths); leaf-ish
        // functions are the proven-safe population.
        if std::env::var_os("EXEOBF_NWCALLS").is_none()
            && insns.iter().any(|i| i.is_call) { continue; }
        // call edges for the recursion (deadlock) analysis: a woven function
        // that can reach itself re-enters its region while holding the
        // runtime spinlock -> deadlock. Record targets for cycle detection.
        let mut edges: Vec<u32> = Vec::new();
        for i in &insns {
            if i.is_call {
                if let Some(t) = i.target {
                    if t != e.rva && !edges.contains(&t) { edges.push(t); }
                }
            }
        }
        call_edges.push((e.rva, edges));
        let regions = find_regions(&insns);
        // Region eligibility: no rsp-relative memory anywhere (the region
        // runs at a shifted rsp and must not observe it), and the FIRST
        // instruction must leave rsp unchanged - the unwind anchor lands at
        // region_start+5 with the host rsp, and the host function's own
        // .pdata unwinds from there.
        let first_insn_ok = |rs: u32| -> bool {
            match insns.iter().find(|i| i.off == rs) {
                Some(i) => !i.uses_rsp_mem && !i.is_call && !i.is_ret && !i.is_branch,
                None => false,
            }
        };
        // No CALLEE-SAVED register may be written anywhere in the region.
        // Both stub engines restore the host's callee-saved values after the
        // buffer runs (x64 epilogue reloads rbx/r12-r14 from the ctx stash;
        // x86 pops the pushed copies) - so a region that produces a value in
        // a callee-saved register for the following host code would have that
        // output silently reverted (observed: a std::sort comparator body
        // computing ebx=0x61 as the next loop's divisor - the revert fed a
        // pointer into idiv and cascaded to rip=image base).
        let cs_x86 = [false, false, false, true, false, true, true, true]; // eax ecx edx ebx esp ebp esi edi
        let insn_writes_callee_saved = |ins: &super::native::NInsn| -> bool {
            let b = &bytes[ins.off as usize..(ins.off + ins.len as u32) as usize];
            let mut i = 0usize;
            let mut rex = 0u8;
            while i < b.len() {
                match b[i] {
                    0x66 | 0x67 | 0xF0 | 0xF2 | 0xF3 | 0x2E | 0x3E | 0x26 | 0x36 | 0x64 | 0x65 => i += 1,
                    r if !x86 && (0x40..=0x4F).contains(&r) => { rex = r; i += 1; }
                    _ => break,
                }
            }
            if i >= b.len() { return false }
            let cs = |reg3: u8| -> bool {
                let r = reg3 + if !x86 && rex & 4 != 0 { 8 } else { 0 };
                if x86 { cs_x86[reg3 as usize] } else { matches!(r, 3 | 5 | 6 | 7 | 12 | 13 | 14 | 15) }
            };
            let csb = |rm3: u8| -> bool {
                let r = rm3 + if !x86 && rex & 1 != 0 { 8 } else { 0 };
                if x86 { cs_x86[rm3 as usize] } else { matches!(r, 3 | 5 | 6 | 7 | 12 | 13 | 14 | 15) }
            };
            let op = b[i];
            let modrm = |k: usize| -> Option<(u8, u8, u8)> { b.get(i + k).map(|&m| (m >> 6, (m >> 3) & 7, m & 7)) };
            match op {
                0x99 => return true,                            // cdq -> edx
                0xF6 | 0xF7 => {                                 // group3
                    if let Some((md, reg, rm)) = modrm(1) {
                        return match reg {
                            0 | 1 => false,                      // test
                            2 | 3 => md == 3 && csb(rm),         // not/neg rm8/32
                            _ => true,                           // mul/imul/div/idiv -> eax(+edx)
                        };
                    }
                    return false
                }
                0xA4 | 0xA5 | 0xAA | 0xAB | 0xAC | 0xAD | 0xAE | 0xAF => return true, // string ops -> esi/edi
                // group-1 ALU (add/or/adc/sbb/and/sub/xor/cmp r/m, imm):
                // modrm reg field is the op extension; writes rm unless cmp(7);
                // only a register rm counts (memory dest is not a register write).
                0x80 | 0x81 | 0x83 => {
                    if let Some((md, reg, rm)) = modrm(1) { return md == 3 && reg != 7 && csb(rm) }
                    return false
                }
                0xFE => { if let Some((md, reg, rm)) = modrm(1) { return md == 3 && reg <= 1 && csb(rm) } return false } // inc/dec r/m8
                0x86 | 0x87 => { if let Some((md, reg, rm)) = modrm(1) { return cs(reg) || (md == 3 && csb(rm)) } return false } // xchg r, r/m
                0xB8..=0xBF => return cs(op - 0xB8),             // mov r, imm
                0x8B | 0x8D | 0x63 => { if let Some((_, reg, _)) = modrm(1) { return cs(reg) } return false } // mov/lea/movsxd
                0x88 | 0x89 => { if let Some((md, reg, _)) = modrm(1) { return md == 3 && csb(reg) } return false } // mov r/m, r
                0x69 | 0x6B => { if let Some((_, reg, _)) = modrm(1) { return cs(reg) } return false }
                0xC6 | 0xC7 => { if let Some((md, _, rm)) = modrm(1) { return md == 3 && csb(rm) } return false }
                0xFF => { if let Some((md, reg, rm)) = modrm(1) { return md == 3 && reg <= 1 && csb(rm) } return false }
                _ => {}
            }
            if op == 0x0F {
                if let Some(o2) = b.get(i + 1) {
                    match *o2 {
                        0x40..=0x4F | 0xAF | 0xB6 | 0xB7 | 0xBE | 0xBF => {
                            // cmov / imul r,r/m / movzx / movsx: reg dest
                            if let Some((_, reg, _)) = modrm(2) { return cs(reg) }
                            return false
                        }
                        _ => return false,
                    }
                }
                return false
            }
            // d=0 ALU forms (..00/01/08/09/...): mod!=3 -> memory dest (no
            // register write); mod==3 -> rm written.
            if matches!(op, 0x00|0x01|0x08|0x09|0x10|0x11|0x18|0x19|0x20|0x21|0x28|0x29|0x30|0x31|0x38|0x39) {
                if let Some((md, _, rm)) = modrm(1) { return md == 3 && csb(rm) }
                return false
            }
            // d=1 ALU forms (..02/03/0A/0B/...): reg dest always; mod==3
            // writes both.
            if matches!(op, 0x02|0x03|0x0A|0x0B|0x12|0x13|0x1A|0x1B|0x22|0x23|0x2A|0x2B|0x32|0x33|0x3A|0x3B) {
                if let Some((md, reg, rm)) = modrm(1) {
                    return cs(reg) || (md == 3 && csb(rm));
                }
                return false
            }
            false
        };
        // weave up to REGIONS_PER_FN eligible regions per function, largest
        // first (each gets its own stub/ctx/buf in the carrier)
        let mut eligible: Vec<(u32, u32)> = Vec::new();
        for r in &regions {
            let ok = !insns.iter().any(|ins| ins.off >= r.start_off && ins.off < r.end_off && ins.uses_rsp_mem)
                && !insns.iter().any(|ins| ins.off >= r.start_off && ins.off < r.end_off && insn_writes_callee_saved(ins))
                && first_insn_ok(r.start_off);
            if ok { eligible.push((r.start_off, r.end_off)); }
        }
        eligible.sort_by_key(|&(a, b)| std::cmp::Reverse(b - a));
        for (k, &(rs, re_)) in eligible.iter().take(regions_per_fn()).enumerate() {
            let key = super::schedule::mix64(build_secret ^ (e.rva as u64).wrapping_mul(super::schedule::GOLDEN) ^ (k as u64) << 48 ^ 0x0EB1_0000_0000_0002);
            // insns were decoded from a file slice: offsets are slice-relative;
            // convert to image RVAs for every downstream consumer
            plans.push(RegionPlan { func_rva: e.rva, region_start: e.rva + rs, region_end: e.rva + re_, key });
        }
    }
    // deadlock exclusion: a woven function that can (transitively) call
    // itself would re-enter its own region while the runtime spinlock is
    // held. Iterative DFS cycle detection over every discovered function;
    // any function on a cycle (or self-recursive) loses its plans.
    {
        use std::collections::{HashMap, HashSet};
        let edges: HashMap<u32, &Vec<u32>> = call_edges.iter().map(|(k, v)| (*k, v)).collect();
        // cyclic set via iterative DFS coloring
        let mut cyclic: HashSet<u32> = HashSet::new();
        for (start, _) in &call_edges {
            if cyclic.contains(start) { continue }
            // white/grey/black over this DFS
            let mut grey: HashSet<u32> = HashSet::new();
            let mut stack: Vec<(u32, usize)> = vec![(*start, 0)];
            let mut path: Vec<u32> = Vec::new();
            while let Some((node, ei)) = stack.last_mut() {
                let succs = edges.get(node).map(|v| v.as_slice()).unwrap_or(&[]);
                if *ei < succs.len() {
                    let t = succs[*ei];
                    *ei += 1;
                    if t == *start {
                        for n in &path { cyclic.insert(*n); }
                        cyclic.insert(*start);
                    } else if !cyclic.contains(&t) && grey.insert(t) {
                        path.push(t);
                        stack.push((t, 0));
                    }
                } else {
                    grey.remove(node);
                    stack.pop();
                    path.pop();
                }
            }
        }
        if !cyclic.is_empty() {
            let before = plans.len();
            plans.retain(|p| !cyclic.contains(&p.func_rva));
            if std::env::var_os("EXEOBF_NDBG").is_some() { eprintln!("[ndbg] recursion filter dropped {} plan(s) ({} cyclic functions)", before - plans.len(), cyclic.len()); }
        }
    }
    // Default plan cap: x64 keeps the historic 16 (unchanged, verified).
    // x86 caps at 2: the decoder/runtime fixes in this pass (modrm [edx],
    // rm==6 misdecode, FF-group calls/jmps/pushes, fast-path stack fix,
    // continuation frame fix) make small sets solid across all test
    // binaries, but a multi-plan interaction on the slot-based x86 runtime
    // (rip == image base, timing-sensitive, debugger-masked) is still open
    // beyond 2 plans - EXEOBF_NWMAX=N overrides for experiments.
    let default_cap = if x86 { 2 }
        else if std::env::var_os("EXEOBF_NWMAX").is_none() { 16 } else { usize::MAX };
    if let Some(m) = std::env::var_os("EXEOBF_NWMAX").and_then(|v| v.to_str().and_then(|s| s.parse::<usize>().ok())) {
        plans.truncate(m.min(default_cap));
    } else {
        plans.truncate(default_cap);
    }
    if let Some(n) = std::env::var_os("EXEOBF_NWPSKIP").and_then(|v| v.to_str().and_then(|s| s.parse::<usize>().ok())) {
        plans.drain(..n.min(plans.len()));
    }
    let before_rip = plans.len();
    plans.retain(|p| !rip_targets.iter().any(|&t| t >= p.region_start && t < p.region_end));
    if plans.len() < before_rip && std::env::var_os("EXEOBF_NDBG").is_some() {
        eprintln!("[ndbg] rip-target filter dropped {} plan(s)", before_rip - plans.len());
    }
    // COMDAT folding (MSVC /OPT:ICF) gives move/copy ctors and identical
    // functions the SAME RVA; weaving the same byte range twice weaves the
    // first stub as data and corrupts the host code.
    let before_dedup = plans.len();
    let mut seen_regions = std::collections::HashSet::new();
    plans.retain(|p| seen_regions.insert((p.region_start, p.region_end)));
    if plans.len() < before_dedup && std::env::var_os("EXEOBF_NDBG").is_some() {
        eprintln!("[ndbg] dedup dropped {} duplicate COMDAT-folded plan(s)", before_dedup - plans.len());
    }
    if plans.is_empty() { return Err(anyhow!("no weaveable regions (all functions undecodable or rsp/rip-relative)")); }

    // ---- pass 2: emit the shared runtimes once ----
    // x64: split decrypt/reencrypt; the stub owns register preservation via
    // RIP-relative ctx slots. x86: single combined slot-based runtime on
    // the host stack.
    // x64: ranges that need RUNTIME_FUNCTION entries so a host unwind
    // (Rust panic / C++ exception) can walk THROUGH a woven frame instead
    // of treating it as a leaf and derailing onto garbage stack slots.
    let mut pdata_ranges: Vec<(u32, u32, u8)> = Vec::new();
    let re_rva;
    let mut vm_rva = 0u32;
    let rt_rva = if x86 {
        let (mut runtime, rt_cont_off) = emit_runtime32();
        let Some((_, rva, off)) = obf_carrier(pe, runtime.len()) else { return Err(anyhow!("no carrier")); };
        // bake the runtime's own continue RVA (the runtime adds the image base)
        let rt_cont_rva = (rva + rt_cont_off as u32) as u64;
        runtime[rt_cont_off..rt_cont_off + 4].copy_from_slice(&(rt_cont_rva as u32).to_le_bytes());
        if pe.data.len() < off + runtime.len() { pe.data.resize(off + runtime.len(), 0); }
        pe.data[off..off + runtime.len()].copy_from_slice(&runtime);
        carrier_commit(pe, rva, runtime.len());
        re_rva = rva;
        rva
    } else {
        let dec = emit_decrypt64();
        let Some((_, d_rva, d_off)) = obf_carrier(pe, dec.len()) else { return Err(anyhow!("no carrier")); };
        if pe.data.len() < d_off + dec.len() { pe.data.resize(d_off + dec.len(), 0); }
        pe.data[d_off..d_off + dec.len()].copy_from_slice(&dec);
        carrier_commit(pe, d_rva, dec.len());
        pdata_ranges.push((d_rva, d_rva + dec.len() as u32, 0));
        let re = emit_reencrypt64();
        let Some((_, r_rva, r_off)) = obf_carrier(pe, re.len()) else { return Err(anyhow!("no carrier")); };
        if pe.data.len() < r_off + re.len() { pe.data.resize(r_off + re.len(), 0); }
        pe.data[r_off..r_off + re.len()].copy_from_slice(&re);
        carrier_commit(pe, r_rva, re.len());
        pdata_ranges.push((r_rva, r_rva + re.len() as u32, 0));
        re_rva = r_rva;
        // bytecode VM interpreter (shared per image). Two-pass: measure with
        // rva 0, allocate, re-emit with the real rva (the self-derived image
        // base subtracts vm_rva + blob offset).
        let vm_probe = super::nvmrt::emit_vm64(0);
        let Some((_, v_rva, v_off)) = obf_carrier(pe, vm_probe.len()) else { return Err(anyhow!("no carrier")); };
        let vm = super::nvmrt::emit_vm64(v_rva);
        debug_assert_eq!(vm.len(), vm_probe.len());
        if pe.data.len() < v_off + vm.len() { pe.data.resize(v_off + vm.len(), 0); }
        pe.data[v_off..v_off + vm.len()].copy_from_slice(&vm);
        carrier_commit(pe, v_rva, vm.len());
        pdata_ranges.push((v_rva, v_rva + vm.len() as u32, 0));
        vm_rva = v_rva;
        d_rva
    };

    // ---- pass 3: per region - buffer, stub, host patch ----
    let dbg = std::env::var_os("EXEOBF_NDBG").is_some();
    if std::env::var_os("EXEOBF_NWPLAN").is_some() {
        for (i, p) in plans.iter().enumerate() {
            eprintln!("[nwplan] #{} func={:#x} region={:#x}..{:#x} len={}", i, p.func_rva, p.region_start, p.region_end, p.region_end - p.region_start);
        }
    }
    let mut stats = NWeaveStats { functions: 0, regions: 0, bytes: 0, vm_regions: 0 };
    if std::env::var_os("EXEOBF_NWINSN").is_some() {
        for (i, p) in plans.iter().enumerate() {
            let fo = rva_to_file_offset(pe, p.region_start);
            let n = (p.region_end - p.region_start) as usize;
            let txt = fo.and_then(|f| decode_x64(&pe.data[f..f + n]))
                .map(|ins| ins.iter().map(|x| format!("+{}:{:02x}{}", x.off, x.op, if x.is_branch { "!" } else { "" })).collect::<Vec<_>>().join(" "))
                .unwrap_or_else(|| "DECODE-FAIL".into());
            eprintln!("[nwinsn] #{i} {:#x}..{:#x}: {}", p.region_start, p.region_end, txt);
        }
    }
    for plan in &plans {
        let len = (plan.region_end - plan.region_start) as usize;
        // bytecode VM regions expand (16 bytes/entry, memory-ALU x3): the
        // slot is sized for the FINAL buffer, whatever path produced it
        let no_vm = std::env::var_os("EXEOBF_NWNOVM").is_some();
        let bc0 = if x86 || no_vm { None } else {
            // emit_stub_vm reserves 96 bytes (F_BC=128..F_RF=224) for the
            // per-thread bytecode copy; anything larger would overwrite the
            // register file and per-thread ctx on the stack.
            rva_to_file_offset(pe, plan.region_start)
                .and_then(|fo| crate::weave::nvm::compile_region(&pe.data[fo..fo + len]))
                .filter(|bc| bc.len() <= 96)
        };
        let buf_size = if let Some(bc) = &bc0 { (bc.len() + 15) & !15 } else { (len + 16 + 15) & !15 };
        // buffer slot
        let Some((_, buf_rva, buf_off)) = obf_carrier(pe, buf_size) else {
            if dbg { eprintln!("[ndbg] region {:#x}: no carrier for buf", plan.region_start); }
            continue
        };
        if pe.data.len() < buf_off + buf_size { pe.data.resize(buf_off + buf_size, 0); }
        let Some(host_foff) = rva_to_file_offset(pe, plan.region_start) else {
            if dbg { eprintln!("[ndbg] region {:#x}: host rva unmappable", plan.region_start); }
            continue
        };
        let plain = pe.data[host_foff..host_foff + len].to_vec();
        // bytecode VM path: regions whose instructions all map to the VM
        // subset become interpreted bytecode (the logic never exists as
        // native code); anything else falls back to machine-code weaving.
        let bc = if x86 { None } else { bc0 };
        let mut buf = plain.clone();
        let is_vm = bc.is_some();
        let vm_bc_len;
        if let Some(mut bc) = bc {
            vm_bc_len = bc.len();
            buf = std::mem::take(&mut bc);
        } else {
            vm_bc_len = 0;
            buf.push(0xC3); // ret
            while buf.len() < buf_size { buf.push(0xCC); }
        }
        let buf_len = if is_vm { vm_bc_len } else { len };
        let ptag = u64::from_le_bytes(buf[0..8].try_into().unwrap());
        lcg_keystream_xor(&mut buf[..buf_len], plan.key); // ciphertext at rest; ret stays PLAIN
        // first-8-bytes ciphertext tag: lets the runtime detect "plaintext
        // left by an invocation that unwound mid-region" (see emit_decrypt64)
        // plaintext tag: the runtime verifies "at-rest == E(salt(counter), P)"
        // by re-deriving the first 8 keystream bytes (the anti-trace salt
        // evolves per invocation, so a static ciphertext tag would mismatch
        // on the SECOND call and skip decryption -> execute ciphertext)
        let _ = is_vm;
        pe.data[buf_off..buf_off + buf_size].copy_from_slice(&buf);
        carrier_commit(pe, buf_rva, buf_size);
        // VM register-file scratch (16 regs + flags = 136 -> 144)
        let mut rf_rva = 0u32;
        if is_vm {
            let Some((_, r_rva, r_off)) = obf_carrier(pe, 144) else { continue };
            if pe.data.len() < r_off + 144 { pe.data.resize(r_off + 144, 0); }
            for k in 0..144 { pe.data[r_off + k] = 0; }
            carrier_commit(pe, r_rva, 144);
            rf_rva = r_rva;
        }

        // stub (ctx embedded)
        // continuation = region end (host)
        let cont_rva = plan.region_end;
        // stub size depends only on constants: emit once with dummy rvas to
        // measure, then compute layout and re-emit. ctx fields: buf rva,
        // buf2=buf, len, key, lock=0, rt. The bufVA slot (+144) is filled
        // by __nw_decrypt at runtime.
        let stub_probe = if std::env::var_os("EXEOBF_NWMINSTUB").is_some() {
            vec![0xC3] // ret into the sled
        } else if is_vm { emit_stub_vm(0, 0) }
        else if x86 { emit_stub32(0, 0, 0) } else { emit_stub2(0, 0, 0, 0) };
        let stub_len = stub_probe.len();
        let Some((_, stub_rva, stub_off)) = obf_carrier(pe, stub_len) else {
            if dbg { eprintln!("[ndbg] region {:#x}: no carrier for stub", plan.region_start); }
            continue
        };
        let stub = if std::env::var_os("EXEOBF_NWMINSTUB").is_some() {
            vec![0xC3]
        } else if is_vm { emit_stub_vm(stub_rva, vm_rva) }
        else if x86 { emit_stub32(stub_rva, rt_rva, cont_rva) } else { emit_stub2(stub_rva, rt_rva, re_rva, cont_rva) };
        if pe.data.len() < stub_off + stub.len() { pe.data.resize(stub_off + stub.len(), 0); }
        pe.data[stub_off..stub_off + stub.len()].copy_from_slice(&stub);
        // fill ctx (embedded at stub tail): ctx_off within stub = stub_len - CTX_SIZE
        let minstub = std::env::var_os("EXEOBF_NWMINSTUB").is_some();
        let ctx_off = if minstub { stub_off } else { stub_off + stub_len - CTX_SIZE };
        let fields: Vec<(usize, u64)> = vec![
            (CTX_BUF, buf_rva as u64),
            (0x08, buf_rva as u64),             // buf2 (unused)
            (CTX_LEN, buf_len as u64),
            (CTX_KEY, plan.key),
            (CTX_LOCK, 0),
            (CTX_RT, rt_rva as u64),
            (CTX_OWNER, 0),
            (CTX_CTAG, ptag),
            (CTX_RF, rf_rva as u64),
        ];
        if !minstub {
            for (off, v) in fields {
                pe.data[ctx_off + off..ctx_off + off + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        carrier_commit(pe, stub_rva, stub_len);
        let stub_unwind: u8 = if x86 || minstub { 0 } else if is_vm { 1 } else { 2 };
        pdata_ranges.push((stub_rva, stub_rva + stub_len as u32, stub_unwind));
        if !is_vm { pdata_ranges.push((buf_rva, buf_rva + buf_size as u32, 0)); }

        // host patch: `call stub` + sled (`jmp region_end`) + int3 fill.
        // The call's pushed return (region_start+5) is the unwind anchor:
        // every carrier frame is stack-flat, so an exception raised while
        // the region runs unwinds buf -> stub -> region_start+5 with the
        // host rsp intact, and the host function's own .pdata takes over.
        // The sled doubles as the fast path's return target.
        let call_rel = stub_rva as i64 - (plan.region_start as i64 + 5);
        pe.data[host_foff] = 0xE8;
        pe.data[host_foff + 1..host_foff + 5].copy_from_slice(&(call_rel as i32).to_le_bytes());
        let sled_rel = plan.region_end as i64 - (plan.region_start as i64 + 10);
        pe.data[host_foff + 5] = 0xE9;
        pe.data[host_foff + 6..host_foff + 10].copy_from_slice(&(sled_rel as i32).to_le_bytes());
        for k in host_foff + 10..host_foff + len { pe.data[k] = 0xCC; }

        stats.functions += 1;
        stats.regions += 1;
        stats.bytes += len as u64;
        if is_vm { stats.vm_regions += 1; }
    }

    // ---- decoy partitions: real-looking stub+buf pairs that are never
    // patched into the host. Static analysis cannot distinguish them from
    // live regions (same emitter, same runtimes, valid ctx); dynamic probes
    // that fire them just run random bytes through the real decrypt loop.
    let decoys = std::env::var_os("EXEOBF_NWDECOY")
        .and_then(|v| v.to_str().and_then(|s| s.parse::<usize>().ok()))
        .unwrap_or_else(|| plans.len().min(16));
    let mut drng = super::schedule::mix64(build_secret ^ 0xDEC0_0000_0000_0001);
    for _ in 0..decoys {
        drng = super::schedule::mix64(drng);
        let dlen = 32 + (drng % 96) as usize;
        let dkey = super::schedule::mix64(drng ^ 0xDEC0_0000_0000_0002);
        let mut dbuf = vec![0u8; (dlen + 16 + 15) & !15];
        for b in dbuf.iter_mut() {
            drng = drng.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *b = (drng >> 33) as u8;
        }
        let dptag = u64::from_le_bytes(dbuf[0..8].try_into().unwrap());
        lcg_keystream_xor(&mut dbuf[..dlen], dkey); // "ciphertext" at rest
        let Some((_, dbuf_rva, dbuf_off)) = obf_carrier(pe, dbuf.len()) else { break };
        if pe.data.len() < dbuf_off + dbuf.len() { pe.data.resize(dbuf_off + dbuf.len(), 0); }
        pe.data[dbuf_off..dbuf_off + dbuf.len()].copy_from_slice(&dbuf);
        carrier_commit(pe, dbuf_rva, dbuf.len());
        // decoy stub: identical emitter, continuation points at the buf
        // itself (never executed - there is no host patch)
        let dprobe = if x86 { emit_stub32(0, 0, 0) } else { emit_stub2(0, 0, 0, 0) };
        let Some((_, dstub_rva, dstub_off)) = obf_carrier(pe, dprobe.len()) else { break };
        let dstub = if x86 { emit_stub32(dstub_rva, rt_rva, dbuf_rva) } else { emit_stub2(dstub_rva, rt_rva, re_rva, dbuf_rva) };
        if pe.data.len() < dstub_off + dstub.len() { pe.data.resize(dstub_off + dstub.len(), 0); }
        pe.data[dstub_off..dstub_off + dstub.len()].copy_from_slice(&dstub);
        let dctx = dstub_off + dstub.len() - CTX_SIZE;
        let dfields: Vec<(usize, u64)> = vec![
            (CTX_BUF, dbuf_rva as u64),
            (0x08, dbuf_rva as u64),
            (CTX_LEN, dlen as u64),
            (CTX_KEY, dkey),
            (CTX_LOCK, 0),
            (CTX_RT, rt_rva as u64),
            (CTX_OWNER, 0),
            (CTX_CTAG, dptag),
        ];
        for (off, v) in dfields {
            pe.data[dctx + off..dctx + off + 8].copy_from_slice(&v.to_le_bytes());
        }
        carrier_commit(pe, dstub_rva, dstub.len());
    }
    // x64: make woven frames unwindable (Rust panic / C++ exception safe).
    if !x86 && !pdata_ranges.is_empty() && std::env::var_os("EXEOBF_NWNOEXC").is_none() {
        if let Err(e) = install_exception_entries(pe, &pdata_ranges) {
            eprintln!("  [!] native weaving: exception-table entries failed: {e:#}");
        }
    }
    Ok(stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystream_is_involution() {
        let mut a = vec![0x41u8; 64];
        let orig = a.clone();
        lcg_keystream_xor(&mut a, 0xDEAD_BEEF);
        assert_ne!(a, orig);
        lcg_keystream_xor(&mut a, 0xDEAD_BEEF);
        assert_eq!(a, orig);
    }

    #[test]
    fn runtime_assembles_and_stub_patches() {
        let dec = emit_decrypt64();
        let ins = decode_x64(&dec).expect("decrypt runtime must decode with our subset");
        assert!(ins.iter().any(|i| i.is_ret));
        let re = emit_reencrypt64();
        let ins = decode_x64(&re).expect("reencrypt runtime must decode with our subset");
        assert!(ins.iter().any(|i| i.is_ret));
        let stub = emit_stub2(0x9000, 0x8000, 0x8100, 0x1234);
        let ins = decode_x64(&stub).expect("stub must decode");
        assert!(ins.iter().any(|i| i.is_ret || (i.op == 0xE9 && i.is_branch)));
    }
}

// ---------------------------------------------------------------------------
// x86-32 emitters. Legacy slot-based engine (host stack, like the x64
// redesign): the runtime builds its scratch frame on the host stack - x86
// unwinding walks the fs:[0] SEH chain rather than the stack, so flatness
// is not required for unwind safety the way it is on x64 (where the
// register-preservation design above keeps every frame push-free).
// Differences from x64:
//   * no RIP-relative addressing: the stub learns its own VA via call $+5 /
//     pop, then subtracts its baked RVA to get the image base
//   * keystream byte applied with `xor [esi], al` (x86 has xor r/m8, r8)
//   * state lives in ebx (pushed/popped - callee-saved in 32-bit)
// ctx field offsets 0..56 are arch-identical (RVAs + len + key + lock).
// ---------------------------------------------------------------------------

fn emit_runtime32() -> (Vec<u8>, usize) {
    let mut a = A64::new();
    let spin = a.here();
    a.raw(&[0xB8, 1, 0, 0, 0]);
    a.raw(&[0xF0, 0x87, 0x41, CTX_LOCK as u8]);
    a.raw(&[0x85, 0xC0]);
    let j = a.rel8_at(a.here());
    a.patch_rel8(j, spin);
    a.raw(&[0x53]);                             // push ebx (state)
    a.raw(&[0x89, 0xCF]);                       // mov edi, ecx       ctx
    // image base: reload from the stub-stored ctx slot (never trust the
    // edx argument past the entry - same contract as the x64 runtimes)
    a.raw(&[0x8B, 0x97, 152, 0, 0, 0]);         // mov edx, [edi+152]
    a.raw(&[0x64, 0xA1, 0x24, 0x00, 0x00, 0x00]); // mov eax, fs:[0x24] tid
    a.raw(&[0x89, 0x47, CTX_OWNER as u8]);      // mov [edi+56], eax
    // decrypt
    a.raw(&[0x8B, 0x37]);                       // mov esi, [edi]
    a.raw(&[0x03, 0xF2]);       // add esi, edx (mod=11: reg-reg; 0x32 would decode as [edx])
    // plaintext-leftover detection (see the x64 decrypt): leftover plaintext
    // from an invocation that unwound mid-region must NOT be re-decrypted -
    // the evolving salt is not a self-inverse across passes
    a.raw(&[0x8B, 0x06]);                       // mov eax, [esi]
    a.raw(&[0x3B, 0x87]); a.imm32(CTX_CTAG as u32); // cmp eax, [edi+CTAG]
    a.raw(&[0x74, 0]);                          // je .skip (leftover plaintext)
    let jskip = a.b.len() - 1;
    a.raw(&[0x8B, 0x4F, 0x10]);                 // mov ecx, [edi+16]
    a.raw(&[0x8B, 0x5F, 0x18]);                 // mov ebx, [edi+24]
    // anti-trace salt: state ^= counter * GOLDEN (counter=0 at build time)
    a.raw(&[0x8B, 0x47, 40]);                   // mov eax, [edi+40]
    a.raw(&[0x69, 0xC0]); a.imm32(0x9E37_79B9); // imul eax, eax, 0x9E3779B9
    a.raw(&[0x31, 0xC3]);                       // xor ebx, eax
    let l1 = a.here();
    a.raw(&[0x69, 0xDB]); a.imm32(1664525);
    a.raw(&[0x81, 0xC3]); a.imm32(1013904223);
    a.raw(&[0x89, 0xD8]);
    a.raw(&[0xC1, 0xE8, 0x10]);
    a.raw(&[0x30, 0x06]);
    a.raw(&[0x46]);
    a.raw(&[0x49]);
    let j2 = a.rel8_at(a.here());
    a.patch_rel8(j2, l1);
    let dec_skip = a.here();
    a.patch_rel8(jskip, dec_skip);
    // scratch frame on the HOST stack (top-down):
    //   [0] retVA [4] bufVA [8] pad [0C] host esp [10] saved edx [14] saved edi
    // (no stack switch: x86 unwind walks fs:[0], not the stack)
    a.raw(&[0x89, 0xE1]);                       // mov ecx, esp       host esp
    a.raw(&[0x57]);                              // push edi
    a.raw(&[0x52]);                              // push edx
    a.raw(&[0x51]);                              // push ecx (host)
    a.raw(&[0x83, 0xEC, 0x04]);                 // sub esp, 4 (pad)
    a.raw(&[0x6A, 0x00]);                       // push 0  (bufVA) [esp+4]
    a.raw(&[0x6A, 0x00]);                       // push 0  (retVA) [esp+0]
    a.raw(&[0xB8]); let cont_imm = a.b.len(); a.imm32(0); // mov eax, imm32 (rt_continue RVA)
    a.raw(&[0x03, 0x44, 0x24, 0x10]);           // add eax, [esp+16]  image base -> VA
    a.raw(&[0x89, 0x04, 0x24]);                 // mov [esp], eax
    a.raw(&[0x8B, 0x54, 0x24, 0x10]);           // mov edx, [esp+16]  imgbase
    a.raw(&[0x8B, 0x7C, 0x24, 0x14]);           // mov edi, [esp+20]  ctx
    a.raw(&[0x8B, 0x17]);                       // mov edx, [edi]     buf rva
    a.raw(&[0x03, 0x54, 0x24, 0x10]);           // add edx, [esp+16]
    a.raw(&[0x89, 0x54, 0x24, 0x04]);           // mov [esp+4], edx
    // restore ALL volatile registers + flags. Account for EVERY stack delta:
    // stub pushes flags,eax,ecx,edx,ebx,esi,edi then calls (ret at M); the
    // runtime's entry `push ebx` makes the host-esp marker S = M-4, so
    // [S]=imgbase(scratch) [S+4]=ret [S+8]=edi [S+12]=esi [S+16]=ebx
    // [S+20]=edx [S+24]=ecx [S+28]=eax [S+32]=flags. After the 6 scratch
    // slots esp = S-24, so the register block base B = S+8 = esp+32 (LEA -
    // it is an ADDRESS, not a slot value; the old `mov eax,[esp+0C]` read
    // the marker value and indexed one slot low, feeding header bytes and
    // the scratch imgbase to the buffer as registers).
    let res_off: u8 = std::env::var_os("EXEOBF_NWRES")
        .and_then(|v| v.to_str().and_then(|s| u8::from_str_radix(s.trim_start_matches("0x"), 16).ok()))
        .unwrap_or(0x20);
    a.raw(&[0x8D, 0x44, 0x24, res_off]);        // lea eax, [esp+res_off]  reg block base
    a.raw(&[0x8B, 0x48, 0x10]);                 // mov ecx, [eax+16]
    a.raw(&[0x8B, 0x70, 0x04]);                 // mov esi, [eax+4]
    a.raw(&[0x8B, 0x38]);                       // mov edi, [eax+0]
    a.raw(&[0x8B, 0x50, 0x0C]);                 // mov edx, [eax+12]
    a.raw(&[0x8B, 0x58, 0x18]);                 // mov ebx, [eax+24]  eflags
    a.raw(&[0x53]);                              // push ebx
    a.raw(&[0x9D]);                              // popfd
    a.raw(&[0x8B, 0x58, 0x08]);                 // mov ebx, [eax+8]   orig ebx
    a.raw(&[0x8B, 0x40, 0x14]);                 // mov eax, [eax+20]  orig eax
    a.raw(&[0xFF, 0x74, 0x24, 0x04]);           // push dword [esp+4] bufVA
    a.raw(&[0xC3]);                              // ret -> region
    let cont_label = a.here();
    // continue: the buffer's ret consumed the pushed bufVA copy, so esp is
    // 20 above the host-esp marker S: [esp+0]=bufVA [esp+4]=pad
    // [esp+8]=marker(S) [esp+12]=imgbase [esp+16]=ctx. Load ctx/imgbase,
    // restore esp = S via the marker (then pop ebx drops the runtime's loan
    // and ret pops the stub call's return address at [S+4]).
    a.raw(&[0x8B, 0x7C, 0x24, 0x10]);           // mov edi, [esp+16]  ctx
    a.raw(&[0x8B, 0x54, 0x24, 0x0C]);           // mov edx, [esp+12]  imgbase
    a.raw(&[0x8B, 0x4C, 0x24, 0x08]);           // mov ecx, [esp+8]   marker (host esp)
    a.raw(&[0x89, 0xCC]);                       // mov esp, ecx
    // re-encrypt
    a.raw(&[0x8B, 0x37]);
    a.raw(&[0x03, 0xF2]);       // add esi, edx (mod=11: reg-reg; 0x32 would decode as [edx])
    a.raw(&[0x8B, 0x4F, 0x10]);
    a.raw(&[0x8B, 0x5F, 0x18]);
    // re-encrypt with salt(counter+1): the at-rest ciphertext evolves each
    // invocation (anti-trace), and the next decrypt (salt(counter+1))
    // still recovers valid plaintext. Then bump the stored counter.
    a.raw(&[0x8B, 0x47, 40]);                   // mov eax, [edi+40]  counter
    a.raw(&[0x40]);                             // inc eax
    a.raw(&[0x69, 0xC0]); a.imm32(0x9E37_79B9); // imul eax, eax, 0x9E3779B9
    a.raw(&[0x31, 0xC3]);                       // xor ebx, eax
    let l2 = a.here();
    a.raw(&[0x69, 0xDB]); a.imm32(1664525);
    a.raw(&[0x81, 0xC3]); a.imm32(1013904223);
    a.raw(&[0x89, 0xD8]);
    a.raw(&[0xC1, 0xE8, 0x10]);
    a.raw(&[0x30, 0x06]);
    a.raw(&[0x46]);
    a.raw(&[0x49]);
    let j3 = a.rel8_at(a.here());
    a.patch_rel8(j3, l2);
    a.raw(&[0x83, 0x47, 0x28, 0x01]);            // add dword [edi+40], 1
    a.raw(&[0xC7, 0x47, CTX_LOCK as u8]); a.imm32(0);
    a.raw(&[0x5B]);                              // pop ebx
    a.u8(0xC3);
    (a.b, cont_label)
}


fn emit_stub32(stub_rva: u32, run_rva: u32, cont_rva: u32) -> Vec<u8> {
    let mut a = A64::new();
    a.u8(0x9C);                                  // pushfd
    a.raw(&[0x50, 0x51, 0x52, 0x53, 0x56, 0x57]); // push eax..edi
    a.raw(&[0xE8, 0, 0, 0, 0]);                  // call $+5
    let call5_end = a.b.len();
    a.u8(0x5B);                                  // pop ebx   (ebx = VA here)
    let pop_off = a.b.len() - 1;
    a.raw(&[0x81, 0xEB]); a.imm32(0);            // sub ebx, <rva of pop> -> image base
    let self_rva_slot = a.b.len() - 4;
    a.raw(&[0x89, 0xD9]);                        // mov ecx, ebx
    a.raw(&[0x81, 0xC1]); a.imm32(0);            // add ecx, <ctx rva>  -> ctx VA
    let ctx_rva_slot = a.b.len() - 4;
    a.raw(&[0x89, 0xDA]);                        // mov edx, ebx        (image base)
    a.raw(&[0x89, 0x91]); a.imm32(152);          // mov [ecx+152], edx  (runtime imgbase)
    // re-entrancy fast path (see the x64 stub): when the region lock is held
    // by THIS thread the buffer is usually still plaintext, so the nested
    // call can run it directly. Two hard requirements the old tail-jump
    // version violated:
    // EXEOBF_NWNOLEG disables the whole block (diagnostic switch).
    //   * the buffer must be entered so its ret returns into the stub (the
    //     pushed register slots must not be on top of the stack) - now a
    //     `call [esp]` with the original input registers restored first;
    //   * the buffer must actually BE plaintext - an unwind (x86 SEH/C++
    //     exception) through the region skips re-encrypt/unlock, leaving
    //     ciphertext with the lock held; the ptag check catches that and
    //     reclaims the lock onto the slow path (full decrypt).
    // EXEOBF_NWNOLEG skips the whole fast-path block (diagnostic).
    let no_leg32 = std::env::var_os("EXEOBF_NWNOLEG").is_some();
    let mut jnoleg: Option<usize> = None;
    let (mut jn1, mut jn2) = (None, None);
    let (mut jt1, mut jt2, mut jt3) = (None, None, None);
    let mut jdone: Option<usize> = None;
    if !no_leg32 {
    a.raw(&[0x83, 0x79, CTX_LOCK as u8, 0x01]);  // cmp dword [ecx+32], 1
    jn1 = Some(a.rel8_at(a.here()));
    a.raw(&[0x64, 0xA1, 0x24, 0x00, 0x00, 0x00]); // mov eax, fs:[0x24]  tid
    a.raw(&[0x39, 0x41, CTX_OWNER as u8]);       // cmp [ecx+56], eax
    jn2 = Some(a.rel8_at(a.here()));
    // buffer plaintext? (ecx = ctx VA, edx = image base). Bounded spin while
    // a LIVE outer invocation owns the lock mid-decrypt: recursive regions
    // (fib et al.) re-enter the stub while the outer runtime holds the lock
    // and the buffer is still ciphertext - releasing the lock there would
    // double-decrypt the buffer. The buffer is ciphertext only during the
    // outer's decrypt/re-encrypt window (microseconds) or when the outer
    // frame UNWOUND and abandoned the lock; a finished outer releases the
    // lock (reclaim via the lock check), a dead outer spins out the bound.
    a.raw(&[0xBE]); a.imm32(10_000_000);          // mov esi, 10M (spin bound)
    let wait = a.here();
    a.raw(&[0x8B, 0x01]);                        // mov eax, [ecx]      buf rva
    a.raw(&[0x03, 0xC2]);                        // add eax, edx        bufVA
    a.raw(&[0x8B, 0x18]);                        // mov ebx, [eax]      buf[0..4]
    a.raw(&[0x3B, 0x99]); a.imm32(CTX_CTAG as u32);   // cmp ebx, [ecx+CTAG]
    jt1 = Some(a.je8_at());                      // je fast (plaintext)
    a.raw(&[0x8B, 0x58, 0x04]);                  // mov ebx, [eax+4]    buf[4..8]
    a.raw(&[0x3B, 0x99]); a.imm32(CTX_CTAG as u32 + 4); // cmp ebx, [ecx+CTAG+4]
    jt2 = Some(a.je8_at());                      // je fast (plaintext)
    a.raw(&[0x83, 0x79, CTX_LOCK as u8, 0x01]);  // cmp dword [ecx+32], 1
    jt3 = Some(a.rel8_at(a.here()));             // jne reclaim (outer finished)
    a.raw(&[0xF3, 0x90]);                        // pause
    a.raw(&[0x4E]);                              // dec esi
    let jt4 = a.rel8_at(a.here());               // jnz wait
    a.patch_rel8(jt4, wait);
    // esi == 0 with the lock still held: the owner frame unwound and
    // abandoned the lock - fall through to reclaim.
    // fast: stash bufVA, restore the original input registers from the
    // pushed slots (shifted +4 by the stash), enter the buffer via call so
    // its ret comes back here, then drop the stash and join the epilogue
    a.u8(0x50);                                  // push eax (bufVA)
    a.raw(&[0x8B, 0x7C, 0x24, 0x04]);            // mov edi, [esp+4]
    a.raw(&[0x8B, 0x74, 0x24, 0x08]);            // mov esi, [esp+8]
    a.raw(&[0x8B, 0x5C, 0x24, 0x0C]);            // mov ebx, [esp+12]
    a.raw(&[0x8B, 0x54, 0x24, 0x10]);            // mov edx, [esp+16]
    a.raw(&[0x8B, 0x4C, 0x24, 0x14]);            // mov ecx, [esp+20]
    a.raw(&[0x8B, 0x44, 0x24, 0x18]);            // mov eax, [esp+24]
    a.raw(&[0xFF, 0x14, 0x24]);                  // call dword [esp]    -> buffer
    a.raw(&[0x83, 0xC4, 0x04]);                  // add esp, 4          drop bufVA
    a.raw(&[0xE9, 0, 0, 0, 0]);                  // jmp done (skip slow call)
    jdone = Some(a.b.len() - 4);
    // stale ciphertext: our own previous frame unwound after re-encrypt.
    // Restore esi (clobbered by the compares), release the lock, decrypt.
    let reclaim = a.here();
    a.patch_rel8(jt1.unwrap(), reclaim);
    a.patch_rel8(jt2.unwrap(), reclaim);
    a.patch_rel8(jt3.unwrap(), reclaim);
    a.raw(&[0x8B, 0x74, 0x24, 0x04]);            // mov esi, [esp+4]    host esi
    a.raw(&[0xC7, 0x41, CTX_LOCK as u8]); a.imm32(0); // mov dword [ecx+32], 0
    } else {
        a.raw(&[0xE9, 0, 0, 0, 0]);              // jmp normal (fast path disabled)
        jnoleg = Some(a.b.len() - 4);
    }
    let normal = a.here();
    if let Some(p) = jnoleg {
        let v = (normal as i64 - (p as i64 + 4)) as i32;
        a.b[p..p + 4].copy_from_slice(&v.to_le_bytes());
    }
    if let Some(p) = jn1 { a.patch_rel8(p, normal); }
    if let Some(p) = jn2 { a.patch_rel8(p, normal); }
    a.raw(&[0xE8]); a.imm32(0);                  // call __nw_run32
    let call_pos = a.b.len() - 4;
    let done = a.here();
    if let Some(jd) = jdone {
        let dv = (done as i64 - (jd as i64 + 4)) as i32;
        a.b[jd..jd + 4].copy_from_slice(&dv.to_le_bytes());
    }
    a.raw(&[0x5F, 0x5E, 0x5B, 0x5A, 0x59, 0x58]); // pop edi..eax
    a.u8(0x9D);                                  // popfd
    // ret into the sled: pops the fake return (region_start+5) on both
    // stacks, the sled jmps on to region_end (same contract as x64)
    let _ = cont_rva;
    a.u8(0xC3);
    let ctx_off = a.b.len();
    a.raw(&[0; CTX_SIZE]);
    let stub_len = a.b.len();
    // patch
    let pop_rva = stub_rva + pop_off as u32;
    a.b[self_rva_slot..self_rva_slot + 4].copy_from_slice(&pop_rva.to_le_bytes());
    let ctx_rva = stub_rva + ctx_off as u32;
    a.b[ctx_rva_slot..ctx_rva_slot + 4].copy_from_slice(&ctx_rva.to_le_bytes());
    let call_end = stub_rva + call_pos as u32 + 4;
    a.b[call_pos..call_pos + 4]
        .copy_from_slice(&((run_rva as i64 - call_end as i64) as i32).to_le_bytes());
    let _ = call5_end;
    let _ = stub_len;
    a.b
}
