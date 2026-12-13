//! Minimal Win32 GUI for exe_obfuscator — raw FFI only, no external crates.
//! Two drag & drop panels (obfuscate / compress), protection switches, and a
//! Start button that saves to a file or folder and runs the tool.

mod app;
mod dlg;
mod drop;
mod ffi;

pub use app::run_gui;
