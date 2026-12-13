; native_guard_x64.asm - 64-bit anti-VM guard stub (ml64).
; Same checks as the x86 vm32 stub: CPUID hypervisor vendor (VMware / VBox /
; KVM / Xen; "Microsoft Hv" allowed for Windows VBS), anti-sandbox heuristics
; (sleep-acceleration timing, core count, RAM size, VM-guest process scan),
; guest-service registry keys, virtual driver files.
; Denial = ExitProcess(1); API failures fail open.
;
; Sentinels (patched by src/native_guard_x64.rs at obfuscation time):
;   imm64 5EED5EED0000001N  self-position values
;   imm32 5EED00NN          IAT slot RVAs
;   imm32 5EED018N          artifact-list RVAs (patched to stub_rva + data off)
;   imm32 5EED3081          original entry RVA

public vm64, szVmSvc, szVmFile, szVmProc, adbg64x, szDbgWnd, szDbgWnd2, szDbgProc, szFrida, trial64

.code

vm64 proc
    push rbx
    push rsi
    push rbp
    push rcx                            ; arg registers: the chained entry may be
    push rdx                            ; DllMain (hinst/reason/reserved in rcx/rdx/r8)
    push r8
    push r9
    sub rsp, 300h                       ; shadow 20h + locals: 20..3F scratch, 40 t0/handle,
                                        ; 50..8F MEMORYSTATUSEX, 90..BF SYSTEM_INFO,
                                        ; C0..2F7 PROCESSENTRY32W (7 pushes + 300h keeps calls 16-aligned)
    call v0
v0: pop rbp
    mov r10, 5EED5EED00000011h
    sub rbp, r10                        ; rbp = image base

    ; DLL mode (sentinel patched to 1 for DLLs): DllMain fires on EVERY
    ; thread attach/detach - run the checks only for DLL_PROCESS_ATTACH,
    ; otherwise chain straight through (a Sleep+scan per thread event
    ; would cripple multithreaded hosts)
    mov eax, 5EED0190h
    test eax, eax
    jz vm_go
    cmp edx, 1                          ; DLL_PROCESS_ATTACH (DWORD param -
                                        ; upper rdx bits are undefined per the ABI)
    jne vm_clean
vm_go:

    ; ---- 1. CPUID hypervisor vendor ----
    mov r8, rbx
    mov eax, 1
    cpuid
    mov rbx, r8
    test ecx, 80000000h
    jz vm_sbox
    mov r8, rbx
    mov eax, 40000000h
    cpuid
    mov [rsp+20h], ebx
    mov [rsp+24h], ecx
    mov [rsp+28h], edx
    mov rbx, r8
    cmp dword ptr [rsp+20h], 61774D56h  ; "VMwa"
    jne vm_v2
    cmp dword ptr [rsp+24h], 4D566572h  ; "reVM"
    jne vm_v2
    cmp dword ptr [rsp+28h], 65726177h  ; "ware"
    je vm_deny
vm_v2:                                  ; "VBoxVBoxVBox"
    cmp dword ptr [rsp+20h], 786F4256h
    jne vm_v3
    cmp dword ptr [rsp+24h], 786F4256h
    jne vm_v3
    cmp dword ptr [rsp+28h], 786F4256h
    je vm_deny
vm_v3:                                  ; "KVMKVMKVM"
    cmp dword ptr [rsp+20h], 4B4D564Bh
    jne vm_v4
    cmp dword ptr [rsp+24h], 564B4D56h
    jne vm_v4
    cmp dword ptr [rsp+28h], 0000004Dh
    je vm_deny
vm_v4:                                  ; "XenVMMXenVMM"
    cmp dword ptr [rsp+20h], 566E6558h
    jne vm_sbox
    cmp dword ptr [rsp+24h], 65584D4Dh
    jne vm_sbox
    cmp dword ptr [rsp+28h], 4D4D566Eh
    je vm_deny

vm_sbox:
    ; ---- S0. CPUID timing (hypervisor VM-exit latency), min of 3 ----
    ; bare-metal CPUID retires in ~30-100 cycles; under a hypervisor every
    ; CPUID is a VM-exit costing microseconds. The MINIMUM of three runs
    ; ignores interrupt noise on real hardware (an interrupt can only inflate
    ; a sample); threshold 100k cycles (~30us) is far above bare metal and
    ; far below a typical exit.
    mov qword ptr [rsp+40h], 3          ; samples left
    mov r9, -1                          ; running minimum
vm_ts_loop:
    rdtsc
    shl rdx, 32
    or rax, rdx
    mov [rsp+48h], rax                  ; t0
    mov r8, rbx
    xor eax, eax
    cpuid
    mov rbx, r8
    rdtsc
    shl rdx, 32
    or rax, rdx
    sub rax, [rsp+48h]                  ; delta
    cmp rax, r9
    cmovb r9, rax
    dec qword ptr [rsp+40h]
    jnz vm_ts_loop
    cmp r9, 100000
    ja vm_deny                          ; VM-exit latency -> hypervisor

    ; ---- S0b. CPU brand-string scan (QEMU / Bochs / Virtual) ----
    mov r8, rbx
    mov eax, 80000000h
    cpuid
    mov rbx, r8
    cmp eax, 80000004h
    jb vm_s1                            ; no brand string -> skip
    mov r8, rbx
    lea rsi, [rsp+50h]                  ; 48-byte brand buffer (MSEx area, reused later)
    mov eax, 80000002h
    cpuid
    mov [rsi], ebx
    mov [rsi+4], edx
    mov [rsi+8], ecx
    mov [rsi+12], edi
    mov eax, 80000003h
    cpuid
    mov [rsi+16], ebx
    mov [rsi+20], edx
    mov [rsi+24], ecx
    mov [rsi+28], edi
    mov eax, 80000004h
    cpuid
    mov [rsi+32], ebx
    mov [rsi+36], edx
    mov [rsi+40], ecx
    mov [rsi+44], edi
    mov rbx, r8
    xor ecx, ecx
vm_br_loop:
    mov eax, [rsi+rcx]
    or eax, 20202020h                   ; ascii-fold
    cmp eax, 756D6571h                  ; "qemu"
    je vm_deny
    cmp eax, 68636F62h                  ; "boch"
    je vm_deny
    cmp eax, 74726976h                  ; "virt" (VirtualBox/Virtual CPU)
    je vm_deny
    inc ecx
    cmp ecx, 44                         ; 48 - 4
    jb vm_br_loop
vm_s1:
    ; ---- S1. sleep-acceleration (sandbox sleep skipping) ----
    call qword ptr [rbp+5EED0092h]      ; GetTickCount
    mov [rsp+40h], eax
    mov ecx, 250
    call qword ptr [rbp+5EED0091h]      ; Sleep(250)
    call qword ptr [rbp+5EED0092h]      ; GetTickCount
    sub eax, [rsp+40h]
    cmp eax, 200                        ; <200ms elapsed -> the sleep was skipped
    jb vm_deny

    ; ---- S2. core count < 2 (typical sandbox allocation) ----
    lea rcx, [rsp+90h]
    call qword ptr [rbp+5EED0093h]      ; GetSystemInfo (void return)
    cmp dword ptr [rsp+90h+20h], 2      ; dwNumberOfProcessors
    jb vm_deny

    ; ---- S3. RAM < 1 GB ----
    mov dword ptr [rsp+50h], 64         ; MEMORYSTATUSEX.dwLength
    lea rcx, [rsp+50h]
    call qword ptr [rbp+5EED0094h]      ; GlobalMemoryStatusEx
    test eax, eax
    jz vm_pscan                         ; fail open
    cmp qword ptr [rsp+50h+8], 40000000h ; ullTotalPhys < 1GB
    jb vm_deny

vm_pscan:
    ; ---- S4. VM-guest process scan (Toolhelp32, case-insensitive) ----
    mov dword ptr [rsp+0C0h], 568       ; PROCESSENTRY32W.dwSize (x64)
    mov ecx, 2                          ; TH32CS_SNAPPROCESS
    xor edx, edx
    call qword ptr [rbp+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp rax, -1
    je vm_art                           ; fail open
    mov [rsp+40h], rax                  ; snapshot handle
    mov rcx, rax
    lea rdx, [rsp+0C0h]
    call qword ptr [rbp+5EED0086h]      ; Process32FirstW
    test eax, eax
    jz vm_pscan_done
vm_pl_loop:
    lea rsi, [rbp+5EED0186h]            ; guest-tool exe-name list
vm_pl_name:
    cmp byte ptr [rsi], 0
    je vm_pl_nextproc
    lea r10, [rsp+0C0h+44]              ; szExeFile (x64 entry + 44, UTF-16)
    mov rdx, rsi
vm_pl_cmp:
    mov al, [r10]                       ; WCHAR low byte
    test byte ptr [r10+1], 0FFh         ; non-ASCII -> cannot match
    jnz vm_pl_skip
    mov cl, [rdx]
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne vm_pl_skip
    cmp byte ptr [rdx], 0
    je vm_deny                          ; guest tool running -> VM
    add r10, 2
    inc rdx
    jmp vm_pl_cmp
vm_pl_skip:
    cmp byte ptr [rsi], 0
    je vm_pl_adv
    inc rsi
    jmp vm_pl_skip
vm_pl_adv:
    inc rsi
    jmp vm_pl_name
vm_pl_nextproc:
    mov rcx, [rsp+40h]
    lea rdx, [rsp+0C0h]
    call qword ptr [rbp+5EED0087h]      ; Process32NextW
    test eax, eax
    jnz vm_pl_loop
vm_pscan_done:
    mov rcx, [rsp+40h]
    call qword ptr [rbp+5EED0088h]      ; CloseHandle

vm_art:
    ; ---- 2. guest-service registry keys ----
    lea rsi, [rbp+5EED0181h]            ; NUL-separated, double-NUL end
vm_regloop:
    cmp byte ptr [rsi], 0
    je vm_files
    mov rcx, 0FFFFFFFF80000002h         ; HKEY_LOCAL_MACHINE
    mov rdx, rsi
    xor r8d, r8d
    mov r9d, 20019h                     ; KEY_READ
    lea rax, [rsp+30h]
    mov [rsp+20h], rax                  ; 5th arg: &hKey
    call qword ptr [rbp+5EED0011h]      ; RegOpenKeyExA
    test eax, eax
    jz vm_deny_key                      ; key exists -> VM
vm_regnext:
    cmp byte ptr [rsi], 0
    je vm_regadv
    inc rsi
    jmp vm_regnext
vm_regadv:
    inc rsi
    jmp vm_regloop
vm_deny_key:
    mov rcx, [rsp+30h]
    call qword ptr [rbp+5EED0019h]      ; RegCloseKey
    jmp vm_deny

vm_files:
    ; ---- 3. virtual driver files ----
    lea rsi, [rbp+5EED0182h]
vm_fileloop:
    cmp byte ptr [rsi], 0
    je vm_clean
    mov rcx, rsi
    call qword ptr [rbp+5EED0081h]      ; GetFileAttributesA
    cmp eax, -1
    jne vm_deny                         ; file exists -> VM artifact
vm_filenext:
    cmp byte ptr [rsi], 0
    je vm_fileadv
    inc rsi
    jmp vm_filenext
vm_fileadv:
    inc rsi
    jmp vm_fileloop

vm_clean:
    add rsp, 300h
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rbp
    pop rsi
    pop rbx
    call c0
c0: pop rax
    mov r10, 5EED5EED00000013h
    sub rax, r10
    add rax, 5EED3081h                  ; original entry rva
    jmp rax
vm_deny:
    mov ecx, 1
    call qword ptr [rbp+5EED0003h]      ; ExitProcess(1)
vm64 endp


; ------------------------------------------------------------ adbg64x ----
; Premium anti-debug additions (applied alongside the classic x64 suite):
;   1. PEB.NtGlobalFlag & 0x70   2. RDTSC spin timing
;   3. hardware breakpoints via GetThreadContext(CONTEXT_DEBUG_REGISTERS)
;   4. FindWindowA("OLLYDBG" / "WinDbgFrameClass")
; Denial = ExitProcess(1); API failures fail open.
; Frame: shadow 20h, ctx at [rsp+30h..500h] (x64 CONTEXT = 4D0h), flag scratch.
adbg64x proc
    push rbx
    push rsi
    push rbp
    push rcx                            ; keep the chained entry's argument
    push rdx                            ; registers intact (DllMain contract)
    push r8
    push r9
    sub rsp, 520h                       ; 7 pushes + 520h keeps calls 16-aligned
    call a0
a0: pop rbp
    mov r10, 5EED5EED00000021h
    sub rbp, r10                        ; rbp = image base

    ; 1. PEB.NtGlobalFlag & 0x70
    mov rax, gs:[60h]
    test dword ptr [rax+0BCh], 70h
    jnz ax_deny

    ; 2. RDTSC timing
    rdtsc
    mov esi, eax
    mov ecx, 10000h
ax_spin:
    dec ecx
    jnz ax_spin
    rdtsc
    sub eax, esi
    cmp eax, 40000000h
    ja ax_deny

    ; 3. hardware breakpoints
    ; zero the Dr slots first: GetThreadContext on the current-thread
    ; pseudo-handle does not reliably fill Dr0-3, so without this the check
    ; reads stale stack garbage - any earlier-chained stub (e.g. the anti-VM
    ; guard) leaves nonzero locals there and the check false-denies
    xor eax, eax
    mov [rsp+78h], rax
    mov [rsp+80h], rax
    mov [rsp+88h], rax
    mov [rsp+90h], rax
    mov dword ptr [rsp+30h], 100010h    ; CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS
    lea rdx, [rsp+30h]
    mov rcx, -2                         ; GetCurrentThread pseudo-handle
    call qword ptr [rbp+5EED0082h]      ; GetThreadContext
    test eax, eax
    jz ax_wnd
    mov rax, [rsp+78h]                  ; Dr0 (ctx+0x48)
    or rax, [rsp+80h]                   ; Dr1
    or rax, [rsp+88h]                   ; Dr2
    or rax, [rsp+90h]                   ; Dr3
    jnz ax_deny
ax_wnd:
    ; 4. debugger windows
    xor ecx, ecx
    lea rdx, [rbp+5EED0183h]            ; "OLLYDBG"
    call qword ptr [rbp+5EED0083h]      ; FindWindowA
    test rax, rax
    jnz ax_deny
    xor ecx, ecx
    lea rdx, [rbp+5EED0184h]            ; "WinDbgFrameClass"
    call qword ptr [rbp+5EED0083h]
    test rax, rax
    jnz ax_deny

    ; 5. debugger/reversing process scan (Toolhelp32, case-insensitive)
    mov dword ptr [rsp+30h], 568        ; PROCESSENTRY32W.dwSize (x64)
    mov ecx, 2                          ; TH32CS_SNAPPROCESS (dwFlags = arg1!)
    xor edx, edx                        ; th32ProcessID
    call qword ptr [rbp+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp rax, -1
    je ax_hide
    mov [rsp+20h], rax                  ; snapshot handle
    mov rcx, rax
    lea rdx, [rsp+30h]
    call qword ptr [rbp+5EED0086h]      ; Process32FirstW
    test eax, eax
    jz ax_scan_done
ax_scan_loop:
    lea rsi, [rbp+5EED0185h]            ; exe-name list
ax_name_loop:
    cmp byte ptr [rsi], 0
    je ax_next_proc
    lea r10, [rsp+30h+44]               ; szExeFile (x64 entry + 44, UTF-16;
                                        ; r10 is call-free inside the loop)
    mov rdx, rsi
ax_cmp:
    mov al, [r10]                       ; WCHAR low byte
    test byte ptr [r10+1], 0FFh         ; non-ASCII -> cannot match
    jnz ax_cmp_next
    mov cl, [rdx]
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne ax_cmp_next
    cmp byte ptr [rdx], 0
    je ax_deny                          ; running tool -> deny
    add r10, 2
    inc rdx
    jmp ax_cmp
ax_cmp_next:
ax_skip:
    cmp byte ptr [rsi], 0
    je ax_skipdone
    inc rsi
    jmp ax_skip
ax_skipdone:
    inc rsi
    jmp ax_name_loop
ax_next_proc:
    mov rcx, [rsp+20h]
    lea rdx, [rsp+30h]
    call qword ptr [rbp+5EED0087h]      ; Process32NextW
    test eax, eax
    jnz ax_scan_loop
ax_scan_done:
    mov rcx, [rsp+20h]
    call qword ptr [rbp+5EED0088h]      ; CloseHandle

    ; 5b. anti-instrumentation: loaded-module scan for Frida agents
    ; (frida-agent/frida-gadget inject as DLLs; a substring match on any
    ; loaded module name denies). TH32CS_SNAPMODULE snapshot of self.
    call qword ptr [rbp+5EED00A5h]      ; GetCurrentProcessId
    mov edx, eax
    mov ecx, 8                          ; TH32CS_SNAPMODULE
    call qword ptr [rbp+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp rax, -1
    je ax_hide
    mov [rsp+20h], rax
    mov dword ptr [rsp+30h], 1080       ; MODULEENTRY32W.dwSize (x64)
    mov rcx, rax
    lea rdx, [rsp+30h]
    call qword ptr [rbp+5EED00A6h]      ; Module32FirstW
    test eax, eax
    jz ax_mod_done
ax_mod_loop:
    lea r10, [rsp+30h+30h]              ; szModule (x64 entry + 0x30, UTF-16)
ax_fr_scan:                             ; case-insensitive substring "frida"
    cmp word ptr [r10], 0
    je ax_mod_next
    lea rdx, [rbp+5EED0187h]            ; needle
    mov r11, r10
ax_fr_cmp:
    mov cl, [rdx]
    test cl, cl
    jz ax_fr_bound                      ; needle exhausted -> boundary check
    mov al, [r11]                       ; hay low byte
    test byte ptr [r11+1], 0FFh         ; non-ASCII -> cannot match here
    jnz ax_fr_next
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne ax_fr_next
    add r11, 2
    inc rdx
    jmp ax_fr_cmp
ax_fr_bound:
    ; the char after the match must NOT be a letter: "frida-agent"/"frida.dll"
    ; match, but "friday.dll" (a letter follows) is a legitimate module
    test byte ptr [r11+1], 0FFh
    jnz ax_deny                         ; non-ASCII next -> boundary ok
    mov cl, [r11]
    test cl, cl
    jz ax_deny                          ; end of module name -> boundary ok
    or cl, 20h
    cmp cl, 61h                         ; 'a'
    jb ax_deny                          ; non-letter -> boundary ok
    cmp cl, 7Ah                         ; 'z'
    ja ax_deny                          ; non-letter -> boundary ok
    jmp ax_fr_next                      ; letter follows -> false alarm, rescan
ax_fr_next:
    add r10, 2
    jmp ax_fr_scan
ax_mod_next:
    mov rcx, [rsp+20h]
    lea rdx, [rsp+30h]
    call qword ptr [rbp+5EED00A7h]      ; Module32NextW
    test eax, eax
    jnz ax_mod_loop
ax_mod_done:
    mov rcx, [rsp+20h]
    call qword ptr [rbp+5EED0088h]      ; CloseHandle
ax_hide:
    ; 6. anti-attach: hide this thread from any (future) debugger
    mov rcx, -2
    mov edx, 11h                        ; ThreadHideFromDebugger
    xor r8d, r8d
    xor r9d, r9d
    call qword ptr [rbp+5EED0084h]      ; NtSetInformationThread

    add rsp, 520h
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rbp
    pop rsi
    pop rbx
    call a1
a1: pop rax
    mov r10, 5EED5EED00000023h
    sub rax, r10
    add rax, 5EED3083h                  ; original entry rva
    jmp rax
ax_deny:
    mov ecx, 1
    call qword ptr [rbp+5EED0003h]      ; ExitProcess(1)
adbg64x endp

; ------------------------------------------------------------ trial64 ----
; --trial-runs / --trial-days (x64): HKCU-registered usage counter and
; first-run timestamp (REG_BINARY FILETIME). Registry errors fail OPEN;
; an exhausted trial denies with ExitProcess(1).
; Baked values: 5EED20A1 max runs (0=off), 5EED20A2 max days (0=off).
; Data RVAs:    5EED01A1 subkey, 5EED01A2 runs value, 5EED01A3 days value.
; IAT: 00A1 RegCreateKeyExA, 00A2 RegQueryValueExA, 00A3 RegSetValueExA,
;      00A4 GetSystemTimeAsFileTime, 0019 RegCloseKey, 0003 ExitProcess.
; Locals: 50h hKey, 58h data, 5Ch cb, 60h ft_now(8), 68h first(8).
trial64 proc
    push rbx
    push rsi
    push rbp
    push rcx                            ; chained-entry argument preservation
    push rdx
    push r8
    push r9
    sub rsp, 80h                        ; 7 pushes + 80h keeps calls 16-aligned
    call t0
t0: pop rbp
    mov r10, 5EED5EED00000031h
    sub rbp, r10                        ; rbp = image base

    ; open/create the trial key (fail open)
    mov rcx, 0FFFFFFFF80000001h         ; HKEY_CURRENT_USER
    lea rdx, [rbp+5EED01A1h]
    xor r8d, r8d
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0          ; dwOptions
    mov qword ptr [rsp+28h], 0F003Fh    ; KEY_ALL_ACCESS
    mov qword ptr [rsp+30h], 0          ; lpSecurityAttributes
    lea rax, [rsp+50h]
    mov [rsp+38h], rax                  ; phkResult
    mov qword ptr [rsp+40h], 0          ; lpdwDisposition
    call qword ptr [rbp+5EED00A1h]      ; RegCreateKeyExA
    test eax, eax
    jnz tr_done                         ; fail open

    ; ---- runs ----
    mov esi, 5EED20A1h                  ; max runs (0 = off)
    test esi, esi
    jz tr_days
    mov dword ptr [rsp+58h], 0          ; default count 0
    mov dword ptr [rsp+5Ch], 4
    mov rcx, [rsp+50h]
    lea rdx, [rbp+5EED01A2h]
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+58h]
    mov [rsp+20h], rax                  ; lpData
    lea rax, [rsp+5Ch]
    mov [rsp+28h], rax                  ; lpcbData
    call qword ptr [rbp+5EED00A2h]      ; RegQueryValueExA
    mov eax, [rsp+58h]
    cmp eax, esi
    jae tr_deny                         ; runs used up
    inc eax
    mov [rsp+58h], eax
    mov rcx, [rsp+50h]
    lea rdx, [rbp+5EED01A2h]
    xor r8d, r8d
    mov r9d, 4                          ; REG_DWORD
    lea rax, [rsp+58h]
    mov [rsp+20h], rax
    mov qword ptr [rsp+28h], 4
    call qword ptr [rbp+5EED00A3h]      ; RegSetValueExA

tr_days:
    mov esi, 5EED20A2h                  ; max days (0 = off)
    test esi, esi
    jz tr_close
    lea rcx, [rsp+60h]
    call qword ptr [rbp+5EED00A4h]      ; GetSystemTimeAsFileTime
    mov dword ptr [rsp+5Ch], 8
    mov rcx, [rsp+50h]
    lea rdx, [rbp+5EED01A3h]
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+68h]
    mov [rsp+20h], rax
    lea rax, [rsp+5Ch]
    mov [rsp+28h], rax
    call qword ptr [rbp+5EED00A2h]      ; RegQueryValueExA (first-run stamp)
    test eax, eax
    jnz tr_first
    cmp dword ptr [rsp+5Ch], 8
    jne tr_first
    ; limit = first + max_days * 86400e7  (single 64-bit mul)
    mov rax, 0C92A69C000h               ; 86400 * 10^7
    mul rsi                             ; rdx:rax = max * D
    add rax, [rsp+68h]
    adc rdx, [rsp+70h]
    mov rcx, [rsp+60h]                  ; ft_now
    cmp rcx, rax
    ja tr_deny                          ; past the trial window
    jmp tr_close
tr_first:
    mov rax, [rsp+60h]
    mov [rsp+68h], rax
    mov rcx, [rsp+50h]
    lea rdx, [rbp+5EED01A3h]
    xor r8d, r8d
    mov r9d, 3                          ; REG_BINARY
    lea rax, [rsp+68h]
    mov [rsp+20h], rax
    mov qword ptr [rsp+28h], 8
    call qword ptr [rbp+5EED00A3h]      ; RegSetValueExA (stamp first run)
tr_close:
    mov rcx, [rsp+50h]
    call qword ptr [rbp+5EED0019h]      ; RegCloseKey
tr_done:
    add rsp, 80h
    pop r9
    pop r8
    pop rdx
    pop rcx
    pop rbp
    pop rsi
    pop rbx
    call t1
t1: pop rax
    mov r10, 5EED5EED00000033h
    sub rax, r10
    add rax, 5EED30A1h                  ; original entry
    jmp rax
tr_deny:
    mov ecx, 1
    call qword ptr [rbp+5EED0003h]      ; ExitProcess(1)
trial64 endp

; ---------------------------------------------------------------- data ----
; data: NUL-separated artifact lists (double-NUL terminated)
align 4
szVmSvc db "SYSTEM\CurrentControlSet\Services\VBoxGuest", 0
        db "SYSTEM\CurrentControlSet\Services\VBoxService", 0
        db "SYSTEM\CurrentControlSet\Services\vmci", 0
        db "SYSTEM\CurrentControlSet\Services\vmmouse", 0, 0
szDbgWnd db "OLLYDBG", 0
szDbgWnd2 db "WinDbgFrameClass", 0
szFrida db "frida", 0
szDbgProc db "x64dbg.exe", 0
         db "x32dbg.exe", 0
         db "ollydbg.exe", 0
         db "windbg.exe", 0
         db "ida.exe", 0
         db "ida64.exe", 0
         db "dnspy.exe", 0
         db "processhacker.exe", 0
         db "procmon.exe", 0
         db "de4dot.exe", 0, 0
szVmProc db "vmtoolsd.exe", 0
         db "vboxservice.exe", 0
         db "vboxtray.exe", 0
         db "vmwaretray.exe", 0
         db "vmwareuser.exe", 0, 0
szVmFile db "C:\Windows\System32\drivers\VBoxMouse.sys", 0
         db "C:\Windows\System32\drivers\vmmouse.sys", 0
         db "C:\Windows\System32\drivers\vmhgfs.sys", 0, 0

end
