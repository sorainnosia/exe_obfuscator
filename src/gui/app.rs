//! Drag & drop target panels, the main window, and the run pipeline.
//! All layout is designed in 96-DPI units and scaled by the actual DPI.

use super::ffi::*;
use std::path::PathBuf;

// design-space (96 dpi) client size
const D_W: i32 = 780;
const D_H: i32 = 678;

const WM_APP_DELAYED: u32 = 0x8000 + 60; // create child controls after WM_CREATE
const ID_CB_PROTECT: i32 = 100;
const ID_CB_TAMPER: i32 = 101;
const ID_CB_DEBUG: i32 = 102;
const ID_CB_FUNCS: i32 = 103;
const ID_CB_RES: i32 = 104;
const ID_CB_STEALTH: i32 = 105;
const ID_CB_ECODE: i32 = 106;    // --encrypt-code
const ID_CB_ADV: i32 = 107;      // --advanced-protection
const ID_CB_ADECOMP: i32 = 109;  // --anti-decompile (.NET only)
const ID_CB_MAX: i32 = 110;      // --max-protection (applies every layer)
const ID_CB_DNF: i32 = 111;      // --dotnet-flatten (.NET only, opt-in)
const ID_CB_DNLZ: i32 = 112;     // --dotnet-lazy-decrypt (.NET exe only, opt-in)
const ID_CB_MORD: i32 = 116;     // --member-order (.NET only; part of --max-protection)
const ID_CB_LOSTR: i32 = 117;    // --low-entropy-strings (.NET only, opt-in)
const ID_CB_NOVM: i32 = 118;     // --no-vm (opt-out under --max-protection)
const ID_CB_NOLAZY: i32 = 120;   // --no-lazy-decrypt
const ID_CB_NOAT: i32 = 121;     // --no-anti-tamper
const ID_CB_ADUMP: i32 = 124;    // --anti-dump (native + .NET in-memory header wipe)
const ID_CB_DVM: i32 = 125;      // --dotnet-vm (.NET IL virtualization; part of --max-protection)
const ID_CB_CONST: i32 = 126;    // --dotnet-consts-array (.NET constants+strings to getters; part of --max-protection)
const ID_CB_AVM: i32 = 127;      // --anti-vm (native x64/x86 stub + .NET vm_check; opt-in - denies real users running in VMs, so it is never part of --max-protection)
const ID_CB_DCHK: i32 = 128;     // --decoy-checks (.NET + native fake license validators; opt-in misdirection layer)
const ID_CB_PROXY: i32 = 130;    // --dotnet-ref-proxy (.NET call indirection; part of --max-protection)
const ID_CB_WEAVE: i32 = 129;    // --weave (.NET IL execution weaving: integer statement-runs become interpreter-executed fragments; opt-in, composes with max - the engine gates VM/lazy combos itself)
const ID_CB_AVS: i32 = 131;      // --av-safe (experimental low-AV-heuristic profile; mutually exclusive with --max-protection)
const WM_CTLCOLORBTN: u32 = 0x0135;
const ID_EDIT_EXTRA: i32 = 300;  // free-form extra CLI arguments (value flags: --expire-date, --hwid-lock, ...)
const ID_BTN_START: i32 = 200;
const ID_BTN_RESET: i32 = 201;

// light professional theme: cool white chrome, blue obfuscate side,
// teal compress side, slate text
// NOTE: COLORREF layout is 0x00bbggrr - byte nibble order is BLUE|GREEN|RED,
// so the hex below reads as BGR (the codebase's historical convention).
const COLOR_BG: u32 = 0x00F5F8FA;           // cool paper white
const COLOR_PANEL: u32 = 0x00FFFFFF;
const COLOR_PANEL_LEFT: u32 = 0x00DFE8F0;   // obfuscate side: pale steel blue
const COLOR_PANEL_RIGHT: u32 = 0x00E3F1E9;  // compress side: pale sage
const COLOR_BORDER: u32 = 0x00BEC4C9;
const COLOR_ACCENT_OBF: u32 = 0x002D5AA3;   // professional blue
const COLOR_ACCENT_CMP: u32 = 0x004E7A3E;   // deep sage green
const COLOR_TEXT: u32 = 0x00423B34;
const COLOR_SUB: u32 = 0x0080786E;
const COLOR_DISABLED_BG: u32 = 0x00E2E6E9;
const COLOR_DISABLED_TEXT: u32 = 0x009AA2A8;
const COLOR_START: u32 = 0x002B5AA3;        // blue (matches obfuscate accent)
const COLOR_START_PRESS: u32 = 0x0022486E;
const COLOR_HEADER: u32 = 0x00EBEFF2;       // window caption
const COLOR_HEADER_TEXT: u32 = 0x00423B34;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mode {
    None,
    Obfuscate,
    Compress,
}

pub struct App {
    pub hwnd: HWND,
    pub mode: Mode,
    pub files: Vec<PathBuf>,
    pub folder_input: Option<PathBuf>,
    pub(crate) hover: u8,
    pub(crate) drop_target: *mut core::ffi::c_void,
    hfont: HFONT,
    hfont_big: HFONT,
    pub(crate) rect_left: RECT,
    pub(crate) rect_right: RECT,
    pub running: bool,
    dpi: u32,
    hbrush_bg: isize, // window-background brush for WM_CTLCOLORBTN
}

impl App {
    /// scale a 96-dpi design value to physical pixels
    fn s(&self, v: i32) -> i32 {
        unsafe { MulDiv(v, self.dpi as i32, 96) }
    }
}



/// compute panel rects from the actual client size (design margins 20, gap 20)
fn layout_panels(app: &mut App, cw: i32, ch: i32) {
    let m = app.s(20);
    let gap = app.s(20);
    let top = app.s(20);
    let bottom = app.s(190);
    let inner = cw - 2 * m - gap;
    app.rect_left = RECT { left: m, top, right: m + inner / 2, bottom };
    app.rect_right = RECT { left: m + inner / 2 + gap, top, right: cw - m, bottom };
    let _ = ch;
}

/// position all child controls from the actual client size
fn layout_children(app: &App, cw: i32, ch: i32) {
    unsafe {
        let bw = app.s(230);
        let bh = app.s(28);
        let xs = [app.s(36), app.s(286), app.s(536)];
        let ys = [app.s(208), app.s(242), app.s(276), app.s(310), app.s(344), app.s(378), app.s(412), app.s(446), app.s(480)];
        let pos = |id: i32, x: i32, y: i32, w: i32| {
            if let Some(h) = (GetDlgItem(app.hwnd, id)).as_mut() {
                MoveWindow(h, x, y, w, bh, 1);
            }
        };
        // ordering: --max-protection heads the grid, --weave sits beside it,
        // then the universal layers, the .NET layers, the native layers, the
        // general-purpose opt-ins, then the --no-* opt-outs (enabled
        // under max: each drops one max layer, whose indicator box then shows
        // unchecked + disabled), and --av-safe on the final row.
        // Redundant/niche flags stay CLI + Extra-arguments options rather than
        // grid rows: --obfuscate-code (CLI default ON), --hide-arrays (engine
        // disabled), --vm-entry / --embed-dependencies (niche), --no-flatten /
        // --no-ref-proxy / --no-member-order (rarely needed opt-outs).
        pos(ID_CB_MAX,      xs[0], ys[0], bw);
        pos(ID_CB_WEAVE,    xs[1], ys[0], bw);
        pos(ID_CB_PROTECT,  xs[2], ys[0], bw);
        pos(ID_CB_TAMPER,   xs[0], ys[1], bw);
        pos(ID_CB_DEBUG,    xs[1], ys[1], bw);
        pos(ID_CB_FUNCS,    xs[2], ys[1], bw);
        pos(ID_CB_RES,      xs[0], ys[2], bw);
        pos(ID_CB_ADECOMP,  xs[1], ys[2], bw);
        pos(ID_CB_DNF,      xs[2], ys[2], bw);
        pos(ID_CB_DNLZ,     xs[0], ys[3], bw);
        pos(ID_CB_DVM,      xs[1], ys[3], bw);
        pos(ID_CB_CONST,    xs[2], ys[3], bw);
        pos(ID_CB_ECODE,    xs[0], ys[4], bw);
        pos(ID_CB_ADV,      xs[1], ys[4], bw);
        pos(ID_CB_MORD,     xs[2], ys[4], bw);
        pos(ID_CB_PROXY,    xs[0], ys[5], bw);
        pos(ID_CB_LOSTR,    xs[1], ys[5], bw);
        pos(ID_CB_ADUMP,    xs[2], ys[5], bw);
        pos(ID_CB_STEALTH,  xs[0], ys[6], bw);
        pos(ID_CB_AVM,      xs[1], ys[6], bw);
        pos(ID_CB_DCHK,     xs[2], ys[6], bw);
        pos(ID_CB_NOVM,     xs[0], ys[7], bw);
        pos(ID_CB_NOLAZY,   xs[1], ys[7], bw);
        pos(ID_CB_NOAT,     xs[2], ys[7], bw);
        pos(ID_CB_AVS,      xs[0], ys[8], bw);

        // extra-arguments edit: full width, under its label row
        if let Some(h) = (GetDlgItem(app.hwnd, ID_EDIT_EXTRA)).as_mut() {
            MoveWindow(h, app.s(20), app.s(540), cw - app.s(40), app.s(26), 1);
        }
        let btn_h = app.s(42);
        let start_w = app.s(150);
        let reset_w = app.s(100);
        let y = ch - app.s(20) - btn_h;
        pos(ID_BTN_START, cw - app.s(20) - start_w, y, start_w);
        if let Some(h) = (GetDlgItem(app.hwnd, ID_BTN_RESET)).as_mut() {
            MoveWindow(h, app.s(20), y + (btn_h - app.s(30)) / 2, reset_w, app.s(30), 1);
        }
    }
}

fn create_controls(hwnd: HWND, app: &App) {
    unsafe {
        // 0x3 = BS_CHECKBOX|BS_AUTOCHECKBOX. On current Windows builds a bare
        // BS_AUTOCHECKBOX (0x2) accepts BM_SETCHECK but NEVER auto-toggles on
        // click - the checkboxes look alive but are stuck. Nibble 0x3 keeps
        // full auto-toggle behavior everywhere (on older Windows the
        // AUTOCHECKBOX bit dominates the same way).
        let style = WS_CHILD | WS_VISIBLE | WS_TABSTOP | 0x3;
        let mk = |label: &str, id: i32| {
            let h = CreateWindowExW(
                0,
                to_wide("BUTTON").as_ptr(),
                to_wide(label).as_ptr(),
                style,
                0, 0, 10, 10, // positioned by layout_children
                hwnd, id as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
            );
            SendMessageW(h, WM_SETFONT, app.hfont as WPARAM, 1);
            CheckDlgButton(hwnd, id, 1);
        };
        // --max-protection heads the grid: checked = every layer applies and
        // the individual boxes are greyed out (they follow this checkbox)
        mk("--max-protection", ID_CB_MAX);
        mk("--protect-strings", ID_CB_PROTECT);
        mk("--anti-tamper", ID_CB_TAMPER);
        mk("--anti-debug", ID_CB_DEBUG);
        mk("--encrypt-functions", ID_CB_FUNCS);
        mk("--encrypt-resources", ID_CB_RES);
        mk("--stealth", ID_CB_STEALTH);
        // --stealth defaults OFF: user reports it can worsen AV false positives,
        // so it is opt-in from the GUI even though the other five default on.
        CheckDlgButton(hwnd, ID_CB_STEALTH, 0);
        // Remaining implementable protection layers, defaulting ON (GUI runs
        // maximum protection: shown switches follow their checkbox, and any
        // protection switch without a checkbox is always passed - see
        // GUI_ALWAYS_ON in build_jobs). Each is a graceful no-op (with a
        // printed reason) on types where it has no implementation:
        //   --encrypt-code: native code-region encryption (.NET warns)
        //   --advanced-protection: native bundle (anti-debug + code layers)
        // --obfuscate-code is NOT a checkbox: the CLI already enables it by
        // default (disable via --no-obfuscate-code in Extra arguments).
        mk("--encrypt-code", ID_CB_ECODE);
        mk("--advanced-protection", ID_CB_ADV);
        // --anti-decompile (.NET): invalid-CA trap that aborts ILSpy/dnSpy.
        // Defaults OFF: reflecting over ALL assembly custom attributes throws
        // on the trap row (the mechanism), and it does not combine with the
        // cctor-based layers (--encrypt-functions/--encrypt-resources/
        // --max-protection) - the CLI gates those combinations.
        mk("--anti-decompile", ID_CB_ADECOMP);
        CheckDlgButton(hwnd, ID_CB_ADECOMP, 0);
        // --dotnet-flatten (.NET): state-machine control-flow flattening.
        // Defaults OFF: it is an experimental layer that only rewrites the
        // eligible subset of methods; the rest of the pipeline is unchanged.
        mk("--dotnet-flatten", ID_CB_DNF);
        CheckDlgButton(hwnd, ID_CB_DNF, 0);
        // --dotnet-lazy-decrypt: per-function on-demand body decryption.
        // Defaults OFF (opt-in experimental layer, exe-only).
        mk("--dotnet-lazy-decrypt", ID_CB_DNLZ);
        CheckDlgButton(hwnd, ID_CB_DNLZ, 0);
        // --vm-entry and --embed-dependencies are CLI / Extra-arguments
        // options (niche deployment choices); --hide-arrays is disabled in the
        // engine (CLR rejects the rebuilt metadata) and has no checkbox.
        // --member-order (.NET): shuffle MethodDef/FieldDef rows within each
        // type so related members are no longer adjacent. INCLUDED in
        // --max-protection (use --no-member-order to drop it); standalone OFF.
        mk("--member-order", ID_CB_MORD);
        CheckDlgButton(hwnd, ID_CB_MORD, 0);
        // --dotnet-ref-proxy (.NET): route call/callvirt sites through static
        // proxy methods. INCLUDED in --max-protection (use --no-ref-proxy to
        // drop it); standalone OFF.
        mk("--dotnet-ref-proxy", ID_CB_PROXY);
        CheckDlgButton(hwnd, ID_CB_PROXY, 0);
        // --low-entropy-strings (.NET): MurkyStrings-style junk-char insertion
        // so encoded strings stay low-entropy (evades entropy-based AV). OFF.
        mk("--low-entropy-strings", ID_CB_LOSTR);
        CheckDlgButton(hwnd, ID_CB_LOSTR, 0);
        // --anti-dump (native + .NET): wipe the loaded image's headers in
        // memory at startup so dumpers cannot anchor on the image base.
        // Off by default (aggressive); not part of --max-protection.
        mk("--anti-dump", ID_CB_ADUMP);
        CheckDlgButton(hwnd, ID_CB_ADUMP, 0);
        // --dotnet-vm (.NET): compile eligible methods (static int32-family
        // computation) into a per-build randomized custom bytecode interpreted
        // by an injected VM - the logic never exists as IL in the file.
        // INCLUDED in --max-protection (use --no-vm to drop it there); as a
        // standalone switch it defaults OFF. Composes with every other layer:
        // it runs last among the metadata stages and simply skips methods it
        // cannot virtualize. Auto-disabled for ASP.NET Core apps.
        mk("--dotnet-vm", ID_CB_DVM);
        CheckDlgButton(hwnd, ID_CB_DVM, 0);
        // --dotnet-consts-array (.NET): move large integer constants and
        // string literals into generated getter methods; strings are
        // XOR-encoded in place in the #US heap with per-string keys
        // (ConfuserEx constants-protection parity). INCLUDED in
        // --max-protection; as a standalone switch it defaults OFF.
        mk("--dotnet-consts-array", ID_CB_CONST);
        CheckDlgButton(hwnd, ID_CB_CONST, 0);
        // --no-* opt-outs: drop a single layer from --max-protection on inputs
        // where it misbehaves. All default OFF; NOT greyed out by max-protection.
        // The three opt-outs most likely to be needed in the field stay on
        // the grid; --no-flatten, --no-ref-proxy and --no-member-order live in
        // the Extra-arguments box.
        mk("--no-vm", ID_CB_NOVM);
        CheckDlgButton(hwnd, ID_CB_NOVM, 0);
        mk("--no-lazy-decrypt", ID_CB_NOLAZY);
        CheckDlgButton(hwnd, ID_CB_NOLAZY, 0);
        mk("--no-anti-tamper", ID_CB_NOAT);
        CheckDlgButton(hwnd, ID_CB_NOAT, 0);
        // --anti-vm (native x64/x86 + .NET): CPUID hypervisor vendor,
        // anti-sandbox heuristics (sleep-acceleration, core/RAM thresholds,
        // VM-guest process scan), guest services and driver artifacts.
        // Defaults OFF: it DENIES the app inside any VM, including a
        // legitimate user's - a deployment decision, not an obfuscation
        // layer, so it is also never part of --max-protection.
        mk("--anti-vm", ID_CB_AVM);
        CheckDlgButton(hwnd, ID_CB_AVM, 0);
        // --decoy-checks (.NET + native): fake ValidateLicense/VerifyActivation
        // routines with convincing failure strings - a cracker patching the
        // obvious check changes nothing. Off by default (misdirection layer,
        // stacks on top of every real layer incl. max-protection).
        mk("--decoy-checks", ID_CB_DCHK);
        CheckDlgButton(hwnd, ID_CB_DCHK, 0);
        // --weave (.NET): split integer statement-runs into interpreter-
        // executed fragments with a keyed channel; the logic never exists
        // as plain IL. Defaults ON: the engine gates inapplicable combos
        // itself (defers to VM/lazy layers under --max-protection exactly
        // as the CLI does; native x86 caps its plan set), and the box is
        // greyed for drops where no layer applies (native exe, scripts),
        // where the disabled state keeps it from being emitted.
        mk("--weave", ID_CB_WEAVE);
        CheckDlgButton(hwnd, ID_CB_WEAVE, 1);
        // --av-safe (experimental): replaces the whole layer set with low-
        // heuristic in-place / metadata obfuscation and drops every runtime
        // decryptor, API-hash, anti-analysis, and packing layer. Mutually
        // exclusive with --max-protection (checking one unchecks the other).
        mk("--av-safe", ID_CB_AVS);
        CheckDlgButton(hwnd, ID_CB_AVS, 0);

        let start = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("Start").as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            0, 0, 10, 10,
            hwnd, ID_BTN_START as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(start, WM_SETFONT, app.hfont as WPARAM, 1);

        // max-protection defaults ON: grey out the individual layer boxes now
        // (update_switch_state also re-applies this after drops and on reset).
        // The list must mirror update_switch_state's max_layers EXACTLY -
        // the old list omitted DVM/CONST, so at startup those two showed
        // enabled+unchecked under max while a later max click showed them
        // greyed+checked (two different states for the same profile).
        if IsDlgButtonChecked(hwnd, ID_CB_MAX) == 1 {
            for id in [ID_CB_PROTECT, ID_CB_TAMPER, ID_CB_DEBUG, ID_CB_FUNCS,
                       ID_CB_RES, ID_CB_ECODE, ID_CB_ADV, ID_CB_DNF, ID_CB_DNLZ,
                       ID_CB_DVM, ID_CB_CONST, ID_CB_MORD, ID_CB_PROXY] {
                // NOTE: combinable opt-in layers (stealth, low-entropy,
                // anti-dump, anti-vm, decoy-checks, weave) are intentionally
                // NOT greyed here - they stack on top of max (matches
                // update_switch_state)
                if let Some(h) = (GetDlgItem(hwnd, id)).as_mut() {
                    EnableWindow(h, 0);
                }
            }
            // startup indicator sync: with max on, every max layer box shows
            // CHECKED (dnf/dnlz/dvm/const default off only as STANDALONE
            // switches) - without this they sat unchecked until the first
            // drop, contradicting what --max-protection actually applies
            sync_max_checks(hwnd);
        }
        let reset = CreateWindowExW(
            0,
            to_wide("BUTTON").as_ptr(),
            to_wide("Reset").as_ptr(),
            WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
            0, 0, 10, 10,
            hwnd, ID_BTN_RESET as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(reset, WM_SETFONT, app.hfont as WPARAM, 1);

        // free-form extra arguments: unlocks the value flags (licensing,
        // rules, report, ...) that have no checkbox. Quoted values keep
        // spaces ("--license-key \"C:\\my keys\\k.snk\"").
        let edit = CreateWindowExW(
            0,
            to_wide("EDIT").as_ptr(),
            std::ptr::null(),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | 0x0080_0000 | 0x0080, // WS_BORDER | ES_AUTOHSCROLL
            0, 0, 10, 10, // positioned by layout_children
            hwnd, ID_EDIT_EXTRA as HMENU, GetModuleHandleW(std::ptr::null()), std::ptr::null_mut(),
        );
        SendMessageW(edit, WM_SETFONT, app.hfont as WPARAM, 1);
        // EM_SETCUEBANNER: grey placeholder text
        let cue = to_wide("Extra arguments (optional), e.g. --expire-date 2027-06-30 --serial-secret mysecret --no-ref-proxy --no-member-order --embed-dependencies --license-key key.snk --report out.json");
        SendMessageW(edit, 0x1501, 1, cue.as_ptr() as isize);
    }
}

/// Under --max-protection the layer boxes are disabled INDICATORS: checked
/// when the layer applies, unchecked when its --no- opt-out is checked
/// (max + --no-X -> X shows disabled + unchecked). No-op when max is off.
fn sync_max_checks(hwnd: HWND) {
    unsafe {
        if IsDlgButtonChecked(hwnd, ID_CB_MAX) != 1 { return; }
        let no = |id: i32| id != 0 && IsDlgButtonChecked(hwnd, id) == 1;
        for (layer, opt_out) in [
            (ID_CB_PROTECT, 0), (ID_CB_TAMPER, ID_CB_NOAT), (ID_CB_DEBUG, 0),
            (ID_CB_FUNCS, 0), (ID_CB_RES, 0), (ID_CB_ECODE, 0), (ID_CB_ADV, 0),
            (ID_CB_DNF, 0), (ID_CB_DNLZ, ID_CB_NOLAZY),
            (ID_CB_DVM, ID_CB_NOVM), (ID_CB_CONST, 0),
            (ID_CB_MORD, 0), (ID_CB_PROXY, 0),
        ] {
            CheckDlgButton(hwnd, layer, if no(opt_out) { 0 } else { 1 });
        }
        // anti-decompile is gated off under max regardless of its opt-out
        CheckDlgButton(hwnd, ID_CB_ADECOMP, 0);
    }
}

/// Text of the extra-arguments box, split shell-style: whitespace separates
/// tokens, double quotes group (and are stripped), backslash escapes nothing
/// (Windows paths keep their backslashes).
fn extra_args(hwnd: HWND) -> Vec<String> {
    unsafe {
        let h = GetDlgItem(hwnd, ID_EDIT_EXTRA);
        if h.is_null() { return Vec::new() }
        let len = GetWindowTextLengthW(h);
        if len <= 0 { return Vec::new() }
        let mut buf = vec![0u16; (len + 1) as usize];
        let n = GetWindowTextW(h, buf.as_mut_ptr(), len + 1);
        let text = String::from_utf16_lossy(&buf[..n as usize]);
        let mut out = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        for ch in text.chars() {
            match ch {
                '"' => in_q = !in_q,
                c if c.is_whitespace() && !in_q => {
                    if !cur.is_empty() { out.push(std::mem::take(&mut cur)); }
                }
                c => cur.push(c),
            }
        }
        if !cur.is_empty() { out.push(cur) }
        out
    }
}

fn selected_switches(hwnd: HWND) -> Vec<&'static str> {
    let mut v = Vec::new();
    unsafe {
        // disabled boxes are inapplicable to the dropped set - never emit them
        let on = |id: i32| {
            let h = GetDlgItem(hwnd, id);
            !h.is_null() && IsDlgButtonChecked(hwnd, id) == 1 && IsWindowEnabled(h) != 0
        };
        // --av-safe is a complete replacement profile (all other boxes are
        // disabled while it is checked)
        if on(ID_CB_AVS) {
            v.push("--av-safe");
            return v;
        }
        // --max-protection applies EVERY protection layer; the individual
        // layer boxes are greyed out while it is checked, but the --no-*
        // opt-out boxes stay enabled and are emitted AFTER it so they drop a
        // single layer from the max profile.
        let max = on(ID_CB_MAX);
        if max {
            v.push("--max-protection");
        }
        if on(ID_CB_NOVM) { v.push("--no-vm"); }
        if on(ID_CB_NOLAZY) { v.push("--no-lazy-decrypt"); }
        if on(ID_CB_NOAT) { v.push("--no-anti-tamper"); }
        // combinable opt-in layers: emitted whether or not max is on (they
        // stack on top of --max-protection)
        if on(ID_CB_STEALTH) { v.push("--stealth"); }
        if on(ID_CB_ADECOMP) { v.push("--anti-decompile"); }
        if on(ID_CB_LOSTR) { v.push("--low-entropy-strings"); }
        if on(ID_CB_ADUMP) { v.push("--anti-dump"); }
        if on(ID_CB_AVM) { v.push("--anti-vm"); }
        if on(ID_CB_DCHK) { v.push("--decoy-checks"); }
        if on(ID_CB_WEAVE) { v.push("--weave"); }
        if on(ID_CB_DVM) { v.push("--dotnet-vm"); }
        if on(ID_CB_CONST) { v.push("--dotnet-consts-array"); }
        // the max-enabled layers below are implied by --max-protection, so
        // they are only emitted when max is OFF
        if max { return v; }
        if on(ID_CB_MORD) { v.push("--member-order"); }
        if on(ID_CB_PROXY) { v.push("--dotnet-ref-proxy"); }
        if on(ID_CB_PROTECT) { v.push("--protect-strings"); }
        if on(ID_CB_TAMPER) { v.push("--anti-tamper"); }
        if on(ID_CB_DEBUG) { v.push("--anti-debug"); }
        if on(ID_CB_FUNCS) { v.push("--encrypt-functions"); }
        if on(ID_CB_RES) { v.push("--encrypt-resources"); }
        if on(ID_CB_ECODE) { v.push("--encrypt-code"); }
        if on(ID_CB_ADV) { v.push("--advanced-protection"); }
        if on(ID_CB_DNF) { v.push("--dotnet-flatten"); }
        if on(ID_CB_DNLZ) { v.push("--dotnet-lazy-decrypt"); }
    }
    v
}

/// Would `--encrypt-code` / `--advanced-protection` / `--obfuscate-code` do
/// anything for this file? Native (unmanaged) PEs take all three; JS/TS and
/// wasm take `--obfuscate-code`; everything else (python, batch, powershell,
/// .NET - the engine warns and applies nothing) takes none.
fn file_takes_code_layers(f: &std::path::Path) -> bool {
    match crate::pipeline::classify(f) {
        Some(crate::pipeline::FileKind::JavaScript)
        | Some(crate::pipeline::FileKind::Wasm) => true,
        Some(_) => false,
        None => {
            // exe/dll (or an unknown extension the tool will reject): count it
            // when it is a parseable, NON-.NET PE; .NET gets a warning and no
            // layer for these switches, so the box must stay off for it.
            let Ok(data) = std::fs::read(f) else { return false };
            match crate::advanced_obfuscator::PEFile::parse(data) {
                Ok(pe) => !crate::dotnet::is_dotnet(&pe),
                Err(_) => true, // unparseable: the job will fail anyway; keep the box honest
            }
        }
    }
}

/// Enable/disable the switch checkboxes for the current drop set: a switch is
/// disabled when NOTHING in the set could apply it (per-mode: in compression
/// only --stealth applies; in obfuscation the three code boxes need a file
/// that takes code layers). Folders keep every box enabled (content unknown).
/// Reset re-enables all (update_switch_state with an empty set).
fn update_switch_state(app: &App) {
    // layers --max-protection ENABLES: checked + greyed while max is on
    let max_layers = [
        ID_CB_PROTECT, ID_CB_TAMPER, ID_CB_DEBUG, ID_CB_FUNCS, ID_CB_RES,
        ID_CB_ECODE, ID_CB_ADV, ID_CB_DNF, ID_CB_DNLZ, ID_CB_DVM, ID_CB_CONST,
        ID_CB_MORD, ID_CB_PROXY,
    ];
    // combinable opt-in layers: stay ENABLED under max so they can be stacked
    let opt_in = [
        ID_CB_STEALTH, ID_CB_LOSTR, ID_CB_ADUMP, ID_CB_AVM, ID_CB_DCHK,
        ID_CB_WEAVE,
    ];
    // anti-decompile conflicts with max (gated off) -> greyed under max too
    let all = [max_layers.as_slice(), opt_in.as_slice(), &[ID_CB_ADECOMP, ID_CB_MAX, ID_CB_AVS]].concat();
    let applicable: Vec<(i32, bool)> = if app.folder_input.is_some() || app.files.is_empty() {
        all.iter().map(|&id| (id, if id == ID_CB_AVS { app.mode != Mode::Compress } else { true })).collect()
    } else {
        // --anti-decompile only applies to managed (.NET) assemblies
        let any_dotnet = app.files.iter().any(|f| {
            if crate::pipeline::classify(f).is_some() { return false; }
            let Ok(data) = std::fs::read(f) else { return false };
            matches!(crate::advanced_obfuscator::PEFile::parse(data), Ok(pe) if crate::dotnet::is_dotnet(&pe))
        });
        let any_native_dll = app.files.iter().any(|f| {
            match crate::pipeline::classify(f) {
                Some(_) => false,
                None => {
                    let Ok(data) = std::fs::read(f) else { return false };
                    match crate::advanced_obfuscator::PEFile::parse(data) {
                        Ok(pe) => {
                            let coff = pe.pe_header_offset + 4;
                            !crate::dotnet::is_dotnet(&pe)
                                && pe.data.len() >= coff + 20
                                && u16::from_le_bytes(pe.data[coff + 18..coff + 20].try_into().unwrap()) & 0x2000 != 0
                        }
                        Err(_) => false,
                    }
                }
            }
        });
        let any_wasm = app.files.iter().any(|f| matches!(crate::pipeline::classify(f), Some(crate::pipeline::FileKind::Wasm)));
        let any_native = app.files.iter().any(|f| {
            match crate::pipeline::classify(f) {
                Some(_) => false,
                None => file_takes_code_layers(f), // native PE (non-.NET)
            }
        });
        // low-entropy strings: .NET, python and JS/TS string layers
        let any_low_ent = app.files.iter().any(|f| {
            matches!(crate::pipeline::classify(f),
                Some(crate::pipeline::FileKind::Python) | Some(crate::pipeline::FileKind::JavaScript))
        }) || any_dotnet;
        all.iter().map(|&id| {
            let ok = match id {
                // every type implements these five layers
                ID_CB_PROTECT | ID_CB_TAMPER | ID_CB_DEBUG | ID_CB_FUNCS | ID_CB_RES => true,
                // compression payloads accept stealth; obfuscation stealth is
                // a native-string-layer transform
                ID_CB_STEALTH => app.mode == Mode::Compress || any_native,
                // JS/TS + wasm take code obfuscation (always on for native)
                // encrypt-code / advanced-protection: native layers that alias
                // to their managed equivalents (--encrypt-functions / anti-debug
                // + --encrypt-functions) on .NET inputs
                ID_CB_ECODE | ID_CB_ADV => any_native || any_dotnet,
                // .NET assemblies only; the CLI no-ops it elsewhere
                // .NET only layers
                ID_CB_ADECOMP | ID_CB_DNF | ID_CB_DNLZ | ID_CB_MORD | ID_CB_PROXY
                | ID_CB_DVM | ID_CB_CONST => any_dotnet,
                // low-entropy strings: .NET + python + JS/TS
                ID_CB_LOSTR => any_low_ent,
                // header wipe: native PE and .NET alike (not scripts/wasm,
                // not compression payloads)
                ID_CB_ADUMP => app.mode != Mode::Compress && (any_native || any_dotnet),
                // anti-vm: native stub (x64+x86) or .NET vm_check lock;
                // meaningless for scripts/wasm and compression payloads
                ID_CB_AVM => app.mode != Mode::Compress && (any_native || any_dotnet),
                // decoy checks: .NET metadata decoys or a native decoy section
                ID_CB_DCHK => app.mode != Mode::Compress && (any_native || any_dotnet),
                // IL weaving for .NET; the native engine (DLLs, exported
                // call paths - the verified surface) for native libraries;
                // native exes take no layer (opt-in via EXEOBF_NWEAVE)
                ID_CB_WEAVE => any_dotnet || any_native_dll || any_wasm,
                // low-heuristic obfuscation profile (compression is packing)
                ID_CB_AVS => app.mode == Mode::Obfuscate,
                _ => true,
            };
            (id, ok)
        }).collect()
    };
    unsafe {
        for (id, ok) in applicable {
            if let Some(h) = (GetDlgItem(app.hwnd, id)).as_mut() {
                EnableWindow(h, if ok { 1 } else { 0 });
            }
        }
        // av-safe owns the entire flag set: grey every individual layer box,
        // max-protection, and the --no-* opt-outs while it is active.
        let av_on = IsDlgButtonChecked(app.hwnd, ID_CB_AVS) == 1;
        if av_on {
            for &id in max_layers.iter()
                .chain(opt_in.iter())
                .chain([ID_CB_ADECOMP, ID_CB_MAX, ID_CB_NOVM, ID_CB_NOLAZY, ID_CB_NOAT].iter())
            {
                if let Some(h) = (GetDlgItem(app.hwnd, id)).as_mut() {
                    EnableWindow(h, 0);
                }
            }
        }
        // max-protection checked -> grey ONLY the layers it enables (plus the
        // conflicting anti-decompile). Combinable opt-in layers stay enabled so
        // the user can stack them on top of max.
        let max_on = !av_on && IsDlgButtonChecked(app.hwnd, ID_CB_MAX) == 1;
        if max_on {
            for &id in max_layers.iter().chain([ID_CB_ADECOMP].iter()) {
                if let Some(h) = (GetDlgItem(app.hwnd, id)).as_mut() {
                    EnableWindow(h, 0);
                }
            }
        }
    }
    // disabled layer boxes double as max-profile indicators (a checked --no-
    // opt-out shows its layer unchecked); keep them in step after drops/reset
    sync_max_checks(app.hwnd);
}

fn draw_panel(hdc: HDC, rc: &RECT, enabled: bool, active: bool, hover: bool, accent: u32,
              fill: u32, big: &str, small: &str, hfont: HFONT, hfont_big: HFONT) {
    unsafe {
        let (bg, border, tcolor) = if !enabled {
            (COLOR_DISABLED_BG, COLOR_DISABLED_BG, COLOR_DISABLED_TEXT)
        } else if active || hover {
            (fill, accent, COLOR_TEXT)
        } else {
            (fill, COLOR_BORDER, COLOR_TEXT)
        };
        // distinct per-side background fill first (the Rectangle outline below
        // uses NULL_BRUSH, so without this the panel is transparent)
        let fill_brush = CreateSolidBrush(bg);
        FillRect(hdc, rc, fill_brush);
        DeleteObject(fill_brush as HGDIOBJ);
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, bg);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        SelectObject(hdc, GetStockObject(NULL_BRUSH));
        Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
        // border frame
        let t = 2;
        SetDCBrushColor(hdc, border);
        let frame = RECT { left: rc.left, top: rc.top, right: rc.right, bottom: rc.bottom };
        let mut strip = frame;
        strip.bottom = frame.top + t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.top = frame.bottom - t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.right = frame.left + t;
        FillRect(hdc, &strip, dcbrush);
        strip = frame;
        strip.left = frame.right - t;
        FillRect(hdc, &strip, dcbrush);

        SetBkMode(hdc, TRANSPARENT);
        let mut rc_big = RECT { left: rc.left, top: rc.top + (rc.height() * 35 / 100), right: rc.right, bottom: rc.top + (rc.height() * 62 / 100) };
        SelectObject(hdc, hfont_big as HGDIOBJ);
        SetTextColor(hdc, tcolor);
        let big_w = to_wide(big);
        DrawTextW(hdc, big_w.as_ptr(), -1, &mut rc_big, DT_CENTER | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
        SelectObject(hdc, hfont as HGDIOBJ);
        SetTextColor(hdc, if enabled { COLOR_SUB } else { COLOR_DISABLED_TEXT });
        let mut rc_small = RECT { left: rc.left + 16, top: rc.top + (rc.height() * 64 / 100), right: rc.right - 16, bottom: rc.bottom - 12 };
        let small_w = to_wide(small);
        DrawTextW(hdc, small_w.as_ptr(), -1, &mut rc_small, DT_CENTER | DT_WORDBREAK | DT_NOPREFIX);
    }
}

fn panel_labels(app: &App) -> (String, String, String, String) {
    // (left big, left small, right big, right small) - the inactive side keeps
    // its default prompt; paint() renders it in the disabled colors.
    match app.mode {
        Mode::None => (
            "Obfuscate".into(),
            "Drag and Drop files to Obfuscate".into(),
            "Compress".into(),
            "Drag and Drop files to Compress".into(),
        ),
        Mode::Obfuscate => {
            let big = if app.folder_input.is_some() {
                "Obfuscate folder".to_string()
            } else {
                let n = app.files.len();
                format!("Obfuscate {} file{}", n, if n == 1 { "" } else { "s" })
            };
            (
                big,
                "Press Start to choose the output".into(),
                "Compress".into(),
                "Drag and Drop files to Compress".into(),
            )
        }
        Mode::Compress => {
            let n = app.files.len();
            let big = format!("Compress {} file{}", n, if n == 1 { "" } else { "s" });
            (
                "Obfuscate".into(),
                "Drag and Drop files to Obfuscate".into(),
                big,
                "Press Start to choose the output".into(),
            )
        }
    }
}

fn paint(hwnd: HWND, app: &App) {
    unsafe {
        let mut ps = [0u8; 96];
        let hdc = BeginPaint(hwnd, ps.as_mut_ptr() as *mut core::ffi::c_void);
        let mut rc2 = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc2);
        let bg = CreateSolidBrush(COLOR_BG);
        FillRect(hdc, &rc2, bg);
        DeleteObject(bg as HGDIOBJ);

        let (l_enabled, r_enabled) = match app.mode {
            Mode::None => (true, true),
            Mode::Obfuscate => (true, false),
            Mode::Compress => (false, true),
        };
        let (lb, ls, rb, rs) = panel_labels(app);
        draw_panel(hdc, &app.rect_left, l_enabled, app.mode == Mode::Obfuscate, app.hover == 1 && l_enabled,
            COLOR_ACCENT_OBF, COLOR_PANEL_LEFT, &lb, &ls, app.hfont, app.hfont_big);
        draw_panel(hdc, &app.rect_right, r_enabled, app.mode == Mode::Compress, app.hover == 2 && r_enabled,
            COLOR_ACCENT_CMP, COLOR_PANEL_RIGHT, &rb, &rs, app.hfont, app.hfont_big);

        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, COLOR_SUB);
        let hint = match app.mode {
            Mode::None => "Drop files or a folder on either panel above",
            Mode::Obfuscate => "Press Start, then choose where to save the obfuscated output",
            Mode::Compress => "Press Start, then choose where to save the compressed payload",
        };
        // label for the extra-arguments box (y=516..536)
        let mut rc_lbl = RECT {
            left: app.s(22),
            top: app.s(516),
            right: rc2.right - app.s(20),
            bottom: app.s(536),
        };
        let lw = to_wide("Extra arguments (optional) - licensing and other value flags, passed to every job:");
        DrawTextW(hdc, lw.as_ptr(), -1, &mut rc_lbl, 0 | DT_SINGLELINE | DT_NOPREFIX); // DT_LEFT = 0
        // status hint below the box (y=572..600), above the buttons
        let mut rc_hint = RECT {
            left: app.s(20),
            top: app.s(572),
            right: rc2.right - app.s(20),
            bottom: app.s(600),
        };
        let hw = to_wide(hint);
        DrawTextW(hdc, hw.as_ptr(), -1, &mut rc_hint, DT_CENTER | DT_SINGLELINE | DT_NOPREFIX);

        EndPaint(hwnd, ps.as_ptr() as *const core::ffi::c_void);
    }
}

fn draw_start_button(app: &App, dis: *mut DRAWITEMSTRUCT) {
    unsafe {
        let d = &*dis;
        let (fill, text) = if d.itemState & ODS_DISABLED != 0 {
            (COLOR_BORDER, COLOR_DISABLED_TEXT)
        } else if d.itemState & ODS_SELECTED != 0 {
            (COLOR_START_PRESS, 0x00FFFFFF)
        } else {
            (COLOR_START, 0x00FFFFFF)
        };
        let hdc = d.hDC;
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, fill);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        Rectangle(hdc, d.rcItem.left, d.rcItem.top, d.rcItem.right, d.rcItem.bottom);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, text);
        SetBkMode(hdc, TRANSPARENT);
        let mut rc = d.rcItem;
        let t = to_wide("Start");
        DrawTextW(hdc, t.as_ptr(), -1, &mut rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

fn reset(app: &mut App) {
    app.mode = Mode::None;
    app.files.clear();
    app.folder_input = None;
    update_switch_state(app);
    unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
}

fn add_files(app: &mut App, paths: Vec<PathBuf>) {
    if paths.len() == 1 && paths[0].is_dir() {
        if app.mode == Mode::Compress {
            msg_box(app.hwnd, "Compression takes files only - drop the folder's files instead.", MB_ICONERROR);
            return;
        }
        app.mode = Mode::Obfuscate;
        app.folder_input = Some(paths[0].clone());
        app.files.clear();
        update_switch_state(app);
        unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
        return;
    }
    let files: Vec<PathBuf> = paths.into_iter().filter(|p| p.is_file()).collect();
    if files.is_empty() {
        return;
    }
    app.folder_input = None;
    for f in files {
        if !app.files.contains(&f) {
            app.files.push(f);
        }
    }
    update_switch_state(app);
    unsafe { InvalidateRect(app.hwnd, std::ptr::null(), 1) };
}

fn msg_box(hwnd: HWND, text: &str, style: u32) {
    unsafe {
        MessageBoxW(hwnd, to_wide(text).as_ptr(), to_wide("exe_obfuscator").as_ptr(), style | MB_OK);
    }
}

fn draw_reset_button(app: &App, dis: *mut DRAWITEMSTRUCT) {
    unsafe {
        let d = &*dis;
        let hdc = d.hDC;
        let (fill, border, text) = if d.itemState & ODS_DISABLED != 0 {
            (COLOR_DISABLED_BG, COLOR_DISABLED_BG, COLOR_DISABLED_TEXT)
        } else if d.itemState & ODS_SELECTED != 0 {
            (0x00E5E0DA, COLOR_BORDER, COLOR_TEXT)
        } else {
            (0x00F2EFEB, COLOR_BORDER, COLOR_SUB)
        };
        let dcbrush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(hdc, fill);
        SelectObject(hdc, dcbrush as HGDIOBJ);
        SelectObject(hdc, GetStockObject(NULL_BRUSH) as HGDIOBJ);
        Rectangle(hdc, d.rcItem.left, d.rcItem.top, d.rcItem.right, d.rcItem.bottom);
        SetDCBrushColor(hdc, border);
        let t = 1;
        let mut strip = d.rcItem;
        strip.bottom = strip.top + t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.top = strip.bottom - t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.right = strip.left + t;
        FillRect(hdc, &strip, dcbrush);
        strip = d.rcItem;
        strip.left = strip.right - t;
        FillRect(hdc, &strip, dcbrush);
        SelectObject(hdc, app.hfont as HGDIOBJ);
        SetTextColor(hdc, text);
        SetBkMode(hdc, TRANSPARENT);
        let mut rc = d.rcItem;
        let t2 = to_wide("Reset");
        DrawTextW(hdc, t2.as_ptr(), -1, &mut rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
}

fn on_start(app: &mut App) {
    if app.running {
        return;
    }
    if app.mode == Mode::None || (app.files.is_empty() && app.folder_input.is_none()) {
        msg_box(app.hwnd, "Drop files onto one of the panels first.", MB_ICONINFORMATION);
        return;
    }
    let switches = selected_switches(app.hwnd);
    let mut main_entry_sel: Option<String> = None;

    let output: OutputChoice = match app.mode {
        Mode::Obfuscate => {
            if app.files.len() == 1 && app.folder_input.is_none() {
                let f = &app.files[0];
                let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                let ext = f.extension().and_then(|s| s.to_str()).unwrap_or("exe");
                match super::dlg::ask_save_file(app.hwnd, &format!("{}_obf.{}", stem, ext),
                        "Executables (*.exe;*.dll;*.wasm)\0*.exe;*.dll;*.wasm\0All files (*.*)\0*.*\0\0") {
                    Some(p) => OutputChoice::File(PathBuf::from(p)),
                    None => return,
                }
            } else {
                match super::dlg::ask_folder(app.hwnd, "Select the output folder for the obfuscated files") {
                    Some(p) => OutputChoice::Folder(PathBuf::from(p)),
                    None => return,
                }
            }
        }
        Mode::Compress => {
            if app.files.len() == 1 {
                let f = &app.files[0];
                let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                let is_wasm = f.extension().map(|e| e.eq_ignore_ascii_case("wasm")).unwrap_or(false);
                if is_wasm {
                    // WASM compression emits TWO files (the packed .wasm and
                    // its glue .js), so ask for a folder to hold both.
                    match super::dlg::ask_folder(app.hwnd, "Select the output folder for the packed .wasm and glue .js") {
                        Some(p) => OutputChoice::Folder(PathBuf::from(p)),
                        None => return,
                    }
                } else {
                    match super::dlg::ask_save_file(app.hwnd, &format!("{}.exe", stem), "Executables (*.exe)\0*.exe\0\0") {
                        Some(p) => OutputChoice::File(PathBuf::from(p)),
                        None => return,
                    }
                }
            } else {
                // multi-file: bundle into ONE exe - pick the main entry among
                // the runnable files (PE exes and script entries; the bundle
                // loader runs scripts through their interpreter)
                let exes: Vec<String> = app.files.iter()
                    .filter(|f| f.extension().and_then(|e| e.to_str()).map(|e| {
                        let e = e.to_ascii_lowercase();
                        matches!(e.as_str(), "exe" | "bat" | "cmd" | "py" | "ps1" | "js")
                    }).unwrap_or(false))
                    .filter_map(|f| f.file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
                    .collect();
                if exes.is_empty() {
                    msg_box(app.hwnd, "Bundling needs at least one runnable file among the dropped files (.exe, .bat, .cmd, .py, .ps1 or .js - it becomes the main entry).", MB_ICONERROR);
                    return;
                }
                let main_name = if exes.len() == 1 {
                    exes[0].clone()
                } else {
                    match super::dlg::ask_main_entry(app.hwnd, &exes) {
                        Some(i) => exes[i].clone(),
                        None => return,
                    }
                };
                let main_file = app.files.iter()
                    .find(|f| f.file_name().and_then(|n| n.to_str()).map(|s| s.eq_ignore_ascii_case(&main_name)).unwrap_or(false))
                    .cloned();
                let stem = main_file.as_ref().and_then(|f| f.file_stem()).and_then(|s| s.to_str()).unwrap_or("bundle");
                match super::dlg::ask_save_file(app.hwnd, &format!("{}_bundle.exe", stem), "Executables (*.exe)\0*.exe\0\0") {
                    Some(p) => {
                        main_entry_sel = Some(main_name);
                        OutputChoice::File(PathBuf::from(p))
                    }
                    None => return,
                }
            }
        }
        Mode::None => return,
    };

    app.running = true;
    let mode = app.mode;
    let files = app.files.clone();
    let folder = app.folder_input.clone();
    let main_hwnd = app.hwnd as usize;
    // extra-arguments box: value flags (licensing, rules, report, ...) ride
    // along with every job after the checkbox switches. Read on the UI thread
    // (the App pointer is not Send).
    let extra = extra_args(app.hwnd);
    std::thread::spawn(move || {
        let switch_strings: Vec<String> = switches.iter().map(|s| s.to_string()).chain(extra.iter().cloned()).collect();
        let switches: Vec<&str> = switch_strings.iter().map(|s| s.as_str()).collect();
        let jobs = build_jobs_ex(mode, &files, folder.as_deref(), &output, &switches, main_entry_sel.as_deref(), &extra);
        let code = super::dlg::run_progress(main_hwnd as HWND, &jobs);
        app_running_done(main_hwnd as HWND, code);
    });
}

fn app_running_done(hwnd: HWND, _code: i32) {
    unsafe {
        if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
            app.running = false;
        }
        EnableWindow(hwnd, 1);
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }
}

pub enum OutputChoice {
    File(PathBuf),
    Folder(PathBuf),
}

pub struct Job {
    pub label: String,
    pub args: Vec<std::ffi::OsString>,
}

/// Protection switches the GUI passes on EVERY obfuscation job, even though
/// they have no checkbox. The GUI contract is "maximum available protection":
/// a switch WITH a checkbox follows its checked state; a protection switch
/// WITHOUT one is always on. Deliberately excluded: --max-protection (its
/// normalization would override unchecked boxes), --stealth (explicit user
/// opt-in - it can worsen AV false positives), --encrypt-strings (alias of
/// the shown --protect-strings layer), and value switches (their defaults
/// are the recommended values). Every switch in this list must be a graceful
/// no-op on types where it has no implementation.
const GUI_ALWAYS_ON: &[&str] = &[
    // (empty today: every implementable protection layer has a checkbox)
];

fn build_jobs(mode: Mode, files: &[PathBuf], folder: Option<&std::path::Path>, out: &OutputChoice, switches: &[&str], main_entry: Option<&str>) -> Vec<Job> {
    build_jobs_ex(mode, files, folder, out, switches, main_entry, &[])
}

fn build_jobs_ex(mode: Mode, files: &[PathBuf], folder: Option<&std::path::Path>, out: &OutputChoice, switches: &[&str], main_entry: Option<&str>, extra: &[String]) -> Vec<Job> {
    let exe = std::env::current_exe().unwrap_or_default();
    let mut jobs = Vec::new();
    let push_job = |jobs: &mut Vec<Job>, label: String, mut args: Vec<std::ffi::OsString>| {
        args.insert(0, std::ffi::OsString::from("--gui-child"));
        args.insert(0, exe.as_os_str().to_os_string());
        jobs.push(Job { label, args });
    };
    match mode {
        Mode::Obfuscate => {
            if let Some(dir) = folder {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into(), dir.as_os_str().to_os_string()];
                if let OutputChoice::Folder(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate folder {}", dir.display()), args);
            } else if files.len() == 1 {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into(), files[0].as_os_str().to_os_string()];
                if let OutputChoice::File(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate {}", files[0].display()), args);
            } else {
                let mut args: Vec<std::ffi::OsString> = vec!["-i".into()];
                for f in files {
                    args.push(f.as_os_str().to_os_string());
                }
                if let OutputChoice::Folder(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                for s in switches {
                    args.push(std::ffi::OsString::from(s));
                }
                for s in GUI_ALWAYS_ON {
                    args.push(std::ffi::OsString::from(s));
                }
                push_job(&mut jobs, format!("Obfuscate {} files", files.len()), args);
            }
        }
        Mode::Compress => {
            // The --stealth checkbox applies to compression too (XOR-encrypted payload,
            // polymorphic loader, marker-less footer); the other five switches are
            // obfuscation-only and stay ignored here.
            let stealth = switches.contains(&"--stealth");
            if let Some(main) = main_entry {
                // multi-file bundle: ONE exe that extracts everything to a temp dir
                // and runs the chosen main entry with that dir as the working directory.
                let mut args: Vec<std::ffi::OsString> = vec![
                    "-c".into(), "--bundle".into(), "-i".into(),
                ];
                for f in files {
                    args.push(f.as_os_str().to_os_string());
                }
                args.push("--main-entry".into());
                args.push(std::ffi::OsString::from(main));
                if stealth {
                    args.push("--stealth".into());
                }
                // value flags from the extra-arguments box (--level/--algo/
                // --expire-date/--serial-secret/... apply to compression too)
                for e in extra {
                    args.push(std::ffi::OsString::from(e));
                }
                if let OutputChoice::File(o) = out {
                    args.push("-o".into());
                    args.push(o.as_os_str().to_os_string());
                }
                push_job(&mut jobs, format!("Bundle {} files (main {})", files.len(), main), args);
            } else {
                for f in files {
                    // --single: ONE self-contained runnable <output>.exe (loader with the
                    // payload appended) instead of a payload + .loader.exe pair.
                    let mut args: Vec<std::ffi::OsString> = vec![
                        "-c".into(), "--single".into(), "-i".into(), f.as_os_str().to_os_string(),
                    ];
                    if stealth {
                        args.push("--stealth".into());
                    }
                    for e in extra {
                        args.push(std::ffi::OsString::from(e));
                    }
                    match out {
                        OutputChoice::File(o) => {
                            args.push("-o".into());
                            args.push(o.as_os_str().to_os_string());
                        }
                        OutputChoice::Folder(o) => {
                            let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or("output");
                            args.push("-o".into());
                            let ext = f.extension().and_then(|s| s.to_str()).unwrap_or("exe");
                            args.push(o.join(format!("{}.{}", stem, ext)).as_os_str().to_os_string());
                        }
                    }
                    push_job(&mut jobs, format!("Compress {}", f.display()), args);
                }
            }
        }
        Mode::None => {}
    }
    jobs
}

extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        match msg {
            WM_CREATE => {
                return on_create(hwnd);
            }
            WM_APP_DELAYED => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    create_controls(hwnd, app);
                    // The controls were built at the placeholder rect (WM_SIZE
                    // fired before they existed) - lay them out for real now.
                    let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
                    GetClientRect(hwnd, &mut rc);
                    layout_children(app, rc.right, rc.bottom);
                }
                return 0;
            }
            WM_SIZE => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_mut() {
                    let cw = (lparam as u16) as i16 as i32;
                    let ch = (lparam >> 16) as u16 as i16 as i32;
                    layout_panels(app, cw, ch);
                    layout_children(app, cw, ch);
                }
                return 0;
            }
            WM_DESTROY => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let app = Box::from_raw(app);
                    super::drop::unregister(hwnd, app.drop_target as *mut super::drop::DropTarget);
                    DeleteObject(app.hfont as HGDIOBJ);
                    DeleteObject(app.hfont_big as HGDIOBJ);
                }
                PostQuitMessage(0);
                return 0;
            }
            WM_PAINT => {
                if let Some(app) = (get_window_ptr(hwnd) as *mut App).as_ref() {
                    paint(hwnd, app);
                }
                return 0;
            }
            WM_CTLCOLORBTN => {
                // checkboxes + buttons: transparent text over the window
                // background (themed, not the default Windows button gray)
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let hdc = wparam as HDC;
                    SetBkMode(hdc, 1); // TRANSPARENT
                    SetTextColor(hdc, COLOR_TEXT);
                    return ((*app).hbrush_bg) as LRESULT;
                }
                return 0;
            }
            WM_DRAWITEM => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let dis = lparam as *mut DRAWITEMSTRUCT;
                    if (*dis).CtlID as i32 == ID_BTN_START {
                        draw_start_button(&*app, dis);
                        return 1;
                    }
                    if (*dis).CtlID as i32 == ID_BTN_RESET {
                        draw_reset_button(&*app, dis);
                        return 1;
                    }
                }
                return 0;
            }
            WM_MOUSEMOVE => {
                let app = get_window_ptr(hwnd) as *mut App;
                if !app.is_null() {
                    let app = &mut *app;
                    let x = (lparam as u16) as i16 as i32;
                    let y = (lparam >> 16) as u16 as i16 as i32;
                    let h = if app.rect_left.contains(x, y) || app.rect_right.contains(x, y) { 1u8 } else { 0 };
                    if h != app.hover {
                        app.hover = h;
                        InvalidateRect(hwnd, std::ptr::null(), 1);
                    }
                    if h == 1 {
                        SetCursor(LoadCursorW(std::ptr::null_mut(), IDC_HAND));
                        return 1;
                    }
                }
                return 0;
            }
            WM_COMMAND => {
                let id = (wparam & 0xFFFF) as i32;
                let app = get_window_ptr(hwnd) as *mut App;
                if app.is_null() {
                    return 0;
                }
                let restore_defaults = |checked: bool| {
                    for (cid, dflt) in [
                        (ID_CB_PROTECT, 1), (ID_CB_TAMPER, 1), (ID_CB_DEBUG, 1),
                        (ID_CB_FUNCS, 1), (ID_CB_RES, 1), (ID_CB_ECODE, 1),
                        (ID_CB_ADV, 1), (ID_CB_DNF, 0), (ID_CB_DNLZ, 0),
                        (ID_CB_DVM, 0), (ID_CB_CONST, 0),
                        (ID_CB_MORD, 0), (ID_CB_PROXY, 0),
                    ] {
                        CheckDlgButton(hwnd, cid, if checked { 1 } else { dflt });
                    }
                };
                match id {
                    ID_BTN_START => on_start(&mut *app),
                    ID_BTN_RESET => reset(&mut *app),
                    ID_CB_AVS => {
                        // checking --av-safe drops --max-protection; unchecking
                        // it restores the standalone default layer checks.
                        let checked = IsDlgButtonChecked(hwnd, ID_CB_AVS) == 1;
                        if checked {
                            CheckDlgButton(hwnd, ID_CB_MAX, 0);
                        } else {
                            restore_defaults(false);
                        }
                        update_switch_state(&*app);
                    }
                    ID_CB_MAX => {
                        // checked -> tick exactly the layers --max-protection
                        // ENABLES (then update_switch_state greys them);
                        // unchecked -> clear them and restore enabled state.
                        let checked = IsDlgButtonChecked(hwnd, ID_CB_MAX) == 1;
                        if checked {
                            CheckDlgButton(hwnd, ID_CB_AVS, 0);
                        }
                        // checked -> every max layer shows ticked; unchecked ->
                        // restore the DEFAULT profile (the seven core layers
                        // on, the opt-in .NET transforms off). The old code
                        // cleared ALL boxes on uncheck, so a plain on->off
                        // toggle silently dropped the user to zero layers.
                        restore_defaults(checked);
                        // While max governs the grid: clear the conflicting
                        // anti-decompile and reset the --no- opt-outs (max =
                        // "all layers on"). Combinable opt-in layers (stealth,
                        // low-entropy, anti-dump, anti-vm, decoy-checks) are
                        // LEFT as-is so the user can stack them on top of max.
                        if checked {
                            for cid in [ID_CB_ADECOMP, ID_CB_NOVM, ID_CB_NOLAZY, ID_CB_NOAT] {
                                CheckDlgButton(hwnd, cid, 0);
                            }
                        }
                        sync_max_checks(hwnd);
                        update_switch_state(&*app);
                    }
                    // mutual exclusion: a positive layer and its --no- opt-out
                    // are opposites - checking one unchecks the other so the
                    // two can never be emitted together.
                    ID_CB_TAMPER | ID_CB_NOAT
                    | ID_CB_DNLZ | ID_CB_NOLAZY
                    | ID_CB_DVM | ID_CB_NOVM => {
                        let opposite = match id {
                            ID_CB_TAMPER => ID_CB_NOAT, ID_CB_NOAT => ID_CB_TAMPER,
                            ID_CB_DNLZ => ID_CB_NOLAZY, ID_CB_NOLAZY => ID_CB_DNLZ,
                            ID_CB_DVM => ID_CB_NOVM, ID_CB_NOVM => ID_CB_DVM,
                            _ => 0,
                        };
                        if opposite != 0 && IsDlgButtonChecked(hwnd, id) == 1 {
                            CheckDlgButton(hwnd, opposite, 0);
                        }
                        // under max the disabled positive box mirrors its
                        // opt-out: checking --no-X unchecks X, unchecking
                        // --no-X checks it again
                        sync_max_checks(hwnd);
                    }
                    _ => {}
                }
                return 0;
            }
            WM_CLOSE => {
                DestroyWindow(hwnd);
                return 0;
            }
            _ => return DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

fn on_create(hwnd: HWND) -> LRESULT {
    unsafe {
        let dpi = GetDpiForSystem().max(96);
        let hfont = CreateFontW(
            -MulDiv(12, dpi as i32, 72), 0, 0, 0, 500, 0, 0, 0, 1, 0, 0, 0, 0,
            to_wide("Segoe UI").as_ptr(),
        );
        let hfont_big = CreateFontW(
            -MulDiv(19, dpi as i32, 72), 0, 0, 0, 600, 0, 0, 0, 1, 0, 0, 0, 0,
            to_wide("Segoe UI").as_ptr(),
        );
        let app = Box::new(App {
            hwnd,
            mode: Mode::None,
            files: Vec::new(),
            folder_input: None,
            hover: 0,
            hbrush_bg: CreateSolidBrush(COLOR_BG) as isize,
            drop_target: std::ptr::null_mut(),
            hfont,
            hfont_big,
            rect_left: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            rect_right: RECT { left: 0, top: 0, right: 0, bottom: 0 },
            running: false,
            dpi,
        });
        set_window_ptr(hwnd, Box::into_raw(app) as *mut core::ffi::c_void);
        let app = (get_window_ptr(hwnd) as *mut App).as_mut().unwrap();
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        GetClientRect(hwnd, &mut rc);
        layout_panels(app, rc.right, rc.bottom);
        // Defer control creation until the window exists (see WM_APP_DELAYED below):
        // creating child windows inside WM_CREATE leaves them with a dead
        // window procedure under the current console-subsystem + window-manager
        // combination - clicks are accepted but no message is ever processed.
        PostMessageW(hwnd, WM_APP_DELAYED, 0, 0);
        layout_children(app, rc.right, rc.bottom);
        let dt = super::drop::register(hwnd);
        let app = (get_window_ptr(hwnd) as *mut App).as_mut().unwrap();
        app.drop_target = dt as *mut core::ffi::c_void;
        if dt.is_null() {
            msg_box(hwnd, "Drag & drop registration failed - drops are unavailable.", MB_ICONERROR);
        }

        0
    }
}

/// Handle a completed file drop: `side` 1 = left (obfuscate), 2 = right (compress).
pub fn files_dropped(hwnd: HWND, side: u8, paths: Vec<PathBuf>) {
    unsafe {
        let app_ptr = get_window_ptr(hwnd) as *mut App;
        if app_ptr.is_null() {
            return;
        }
        let app = &mut *app_ptr;
        if app.running {
            return;
        }
        match (side, app.mode) {
            (1, Mode::None) | (1, Mode::Obfuscate) => {
                app.mode = Mode::Obfuscate;
                add_files(app, paths);
            }
            (2, Mode::None) | (2, Mode::Compress) => {
                app.mode = Mode::Compress;
                add_files(app, paths);
            }
            _ => {}
        }
    }
}

/// GUI entry point. Returns the process exit code.
pub fn run_gui() -> i32 {
    unsafe {
        let _dpi_ok = SetProcessDPIAware();
        let _ole = super::drop::OleInitialize(std::ptr::null_mut());
        let dpi = GetDpiForSystem().max(96);
        let hinst = GetModuleHandleW(std::ptr::null());
        let class = to_wide("ExeObfGuiMain");
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinst,
            hIcon: std::ptr::null_mut(),
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
            hIconSm: std::ptr::null_mut(),
        };
        let atom = RegisterClassExW(&wc);
        if atom == 0 {
            return 1;
        }
        // desired client size in physical pixels
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let mut rc = RECT {
            left: 0,
            top: 0,
            right: MulDiv(D_W, dpi as i32, 96),
            bottom: MulDiv(D_H, dpi as i32, 96),
        };
        AdjustWindowRectEx(&mut rc, style, 0, 0);
        let title = to_wide("exe_obfuscator");
        let w = rc.right - rc.left;
        let h = rc.bottom - rc.top;
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            (GetSystemMetrics(SM_CXSCREEN) - w) / 2,
            (GetSystemMetrics(SM_CYSCREEN) - h) / 2,
            w, h,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinst,
            std::ptr::null_mut(),
        );
        if hwnd.is_null() {
            return 1;
        }
        // light professional header: themed caption + caption text
        // (Windows 11 DWM attributes; silently ignored elsewhere)
        unsafe {
            let cap = COLOR_HEADER;
            let txt = COLOR_HEADER_TEXT;
            DwmSetWindowAttribute(hwnd as usize, DWMWA_CAPTION_COLOR, &cap as *const u32 as *const core::ffi::c_void, 4);
            DwmSetWindowAttribute(hwnd as usize, DWMWA_TEXT_COLOR, &txt as *const u32 as *const core::ffi::c_void, 4);
        }
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        msg.wParam as i32
    }
}
