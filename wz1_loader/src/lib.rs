//! WZ1 loader — compiles to a small wasm32-unknown-unknown module that decompresses a WZ1 payload back
//! to the exact original .wasm. Shares the codec with the CLI encoder via ../../src/wz1.rs (so encode and
//! decode can never drift). Raw C ABI (no wasm-bindgen); the host drives it:
//!   ptr = wz1_alloc(payload.len); copy payload into memory at ptr;
//!   out = wz1_decompress(ptr, payload.len); len = wz1_out_len();
//!   read `len` bytes from memory at `out` -> that is the original wasm module.

#[path = "../../src/wasm/wz1.rs"]
mod wz1;

static mut OUT: Vec<u8> = Vec::new();

#[no_mangle]
pub extern "C" fn wz1_alloc(n: usize) -> *mut u8 {
    let mut v = vec![0u8; n];
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

#[no_mangle]
pub extern "C" fn wz1_decompress(ptr: *const u8, len: usize) -> *const u8 {
    let input = unsafe { core::slice::from_raw_parts(ptr, len) };
    let out = wz1::decompress(input);
    unsafe {
        OUT = out;
        OUT.as_ptr()
    }
}

#[no_mangle]
pub extern "C" fn wz1_out_len() -> usize {
    unsafe { OUT.len() }
}
