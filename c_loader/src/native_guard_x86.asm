; native_guard_x86.asm - 32-bit (PE32) pre-entry guard stubs:
;   adbg32  - anti-debug (PEB.BeingDebugged + CheckRemoteDebuggerPresent +
;             NtQueryInformationProcess(ProcessDebugPort))
;   exp32   - distribution expiry (KUSER_SHARED_DATA SystemTime, no imports)
;   hwid32  - machine lock (MachineGuid via RegGetValueA, SHA-1 via CryptoAPI)
;
; Assembled with ml.exe (32-bit); .text is extracted with ZERO relocations
; and embedded in src/native_locks_x86.rs, which patches the SENTINEL imm32
; values at obfuscation time:
;   5EED00NN  IAT slot RVAs (loader-filled, resolved via ensure_imports)
;   5EED01NN  data RVAs (strings appended in the same section)
;   5EED10NN  self-position values (patched to stub_rva + offset of the pop)
;   5EED20NN  baked values (expire FILETIME lo/hi, expected hwid lo/hi)
;   5EED30NN  original entry RVA
;
; All stubs run BEFORE the original entry, deny via ExitProcess(1) (hwid,
; matching the managed/native-x64 semantics) or UD2 (expire, matching the
; x64 expiry stub), and otherwise tail-jump to the previous entry point, so
; they chain with every other pre-entry layer. ebx = runtime image base
; (self-located via call/pop, never PEB-based, so the stubs are DLL-safe).

.686
.model flat, stdcall

public adbg32, exp32, hwid32, szSubkey, szVal, sha1_32, admp32, atmp32, pstr32, ser32, pwd32, szSerPrompt, szPwdPrompt, vm32, szVmSvc, szVmFile, szVmProc, szDbgWnd, szDbgWnd2, szDbgProc, szFrida, trial32, lic32, szLicExt

.code

; ------------------------------------------------------------- adbg32 ----
; locals: [esp+0] remote-flag / [esp+4] debug port (16 bytes reserved)
adbg32:
    push ebx
    push esi
    push edi
    sub esp, 480h                       ; [0] flag, [4] port, [8] handle,
                                        ; [30h..] CONTEXT / PROCESSENTRY32 /
                                        ; MODULEENTRY32W (1068 bytes)
    call n0
n0: pop ebx
    mov eax, 5EED1001h
    sub ebx, eax                        ; ebx = runtime image base

    ; 1. PEB->BeingDebugged (fs:[0x30] + 2) - no imports
    db 64h, 0A1h, 30h, 00h, 00h, 00h    ; mov eax, fs:[30h]  (ml flat-model workaround)
    cmp byte ptr [eax+2], 0
    jne adbg_deny

    ; 2. CheckRemoteDebuggerPresent(GetCurrentProcess(), &flag)
    mov dword ptr [esp], 0
    lea eax, [esp]
    push eax                            ; &flag
    push -1                             ; GetCurrentProcess pseudo-handle
    call dword ptr [ebx+5EED0001h]      ; CheckRemoteDebuggerPresent
    test eax, eax
    jz adbg_ntq                         ; call failed -> skip check
    cmp dword ptr [esp], 0
    jne adbg_deny
adbg_ntq:
    ; 3. NtQueryInformationProcess(-1, ProcessDebugPort=7, &port, 4, NULL)
    mov dword ptr [esp+4], 0
    push 0                              ; ReturnLength
    push 4                              ; length
    lea eax, [esp+12]                   ; &port  (esp moved by 8)
    push eax
    push 7                              ; ProcessDebugPort
    push -1                             ; GetCurrentProcess
    call dword ptr [ebx+5EED0002h]
    test eax, eax
    jnz adbg_ok                         ; call failed -> treat as clean
    cmp dword ptr [esp+4], 0
    jne adbg_deny
    ; 4. PEB.NtGlobalFlag & 0x70 (heap debug flags set by debuggers)
    db 64h, 0A1h, 30h, 00h, 00h, 00h    ; mov eax, fs:[30h]
    test dword ptr [eax+68h], 70h
    jnz adbg_deny

    ; 5. RDTSC timing: a fixed spin must finish fast; single-stepping or
    ;    heavy emulation inflates the delta enormously
    rdtsc
    mov esi, eax
    mov ecx, 10000h
adbg_spin:
    dec ecx
    jnz adbg_spin
    rdtsc
    sub eax, esi
    cmp eax, 40000000h
    ja adbg_deny

    ; 6. hardware breakpoints: GetThreadContext(GetCurrentThread(), &ctx)
    ;    with CONTEXT_DEBUG_REGISTERS; any Dr0-Dr3 set -> deny.
    ;    Zero the Dr slots first: the current-thread pseudo-handle does not
    ;    reliably fill them, so stale stack garbage from an earlier-chained
    ;    stub would false-deny (x64 parity fix).
    xor eax, eax
    mov [esp+34h], eax
    mov [esp+38h], eax
    mov [esp+3Ch], eax
    mov [esp+40h], eax
    mov dword ptr [esp+30h], 10010h     ; CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS
    lea eax, [esp+30h]
    push eax
    push -2                             ; GetCurrentThread pseudo-handle
    call dword ptr [ebx+5EED0082h]      ; GetThreadContext
    test eax, eax
    jz adbg_wnd                         ; call failed -> skip
    mov eax, [esp+34h]                  ; Dr0
    or eax, [esp+38h]                   ; Dr1
    or eax, [esp+3Ch]                   ; Dr2
    or eax, [esp+40h]                   ; Dr3
    jnz adbg_deny
adbg_wnd:
    ; 7. well-known debugger windows
    push 0
    lea eax, [ebx+5EED0183h]
    push eax                            ; "OLLYDBG"
    call dword ptr [ebx+5EED0083h]      ; FindWindowA
    test eax, eax
    jnz adbg_deny
    push 0
    lea eax, [ebx+5EED0184h]
    push eax                            ; "WinDbgFrameClass"
    call dword ptr [ebx+5EED0083h]
    test eax, eax
    jnz adbg_deny
    ; 8. debugger/reversing process scan (Toolhelp32 W walk, case-insensitive)
    mov dword ptr [esp+30h], 556        ; PROCESSENTRY32W.dwSize (x86)
    push 0
    push 2                              ; TH32CS_SNAPPROCESS
    call dword ptr [ebx+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp eax, -1
    je adbg_hide                        ; snapshot failed -> skip
    mov [esp+8], eax
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]             ; handle (esp moved by the push)
    call dword ptr [ebx+5EED0086h]      ; Process32FirstW
    test eax, eax
    jz adbg_scan_done
adbg_scan_loop:
    lea esi, [ebx+5EED0185h]            ; exe-name list (NUL-sep, double-NUL)
adbg_name_loop:
    cmp byte ptr [esi], 0
    je adbg_next_proc
    lea edi, [esp+54h]                  ; szExeFile (entry + 36, UTF-16)
    mov edx, esi
adbg_cmp:
    mov al, [edi]                       ; WCHAR low byte
    test byte ptr [edi+1], 0FFh         ; non-ASCII high byte -> cannot match
    jnz adbg_cmp_next
    mov cl, [edx]
    or al, 20h                          ; ascii-fold (digits/dot unaffected)
    or cl, 20h
    cmp al, cl
    jne adbg_cmp_next
    cmp byte ptr [edx], 0
    je adbg_deny                        ; full match -> tool is running
    add edi, 2                          ; next WCHAR
    inc edx
    jmp adbg_cmp
adbg_cmp_next:
adbg_skip:
    cmp byte ptr [esi], 0
    je adbg_skipdone
    inc esi
    jmp adbg_skip
adbg_skipdone:
    inc esi
    jmp adbg_name_loop
adbg_next_proc:
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]
    call dword ptr [ebx+5EED0087h]      ; Process32NextW
    test eax, eax
    jnz adbg_scan_loop
adbg_scan_done:
    ; 8b. parent-process blacklist (x64 classic / .NET PC parity): children
    ; launched BY a reversing tool inherit the suspicious parent. Same
    ; snapshot handle, two re-walks: find our own entry -> parent pid, then
    ; the parent's entry -> exe name vs the same tool list.
    call dword ptr [ebx+5EED00A5h]      ; GetCurrentProcessId
    mov [esp+0Ch], eax                  ; own pid
    mov dword ptr [esp+10h], 0          ; parent pid (0 = unknown)
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]
    call dword ptr [ebx+5EED0086h]      ; Process32FirstW (restart walk)
    test eax, eax
    jz adbg_pclose
adbg_par_find:
    mov eax, [esp+38h]                  ; th32ProcessID
    cmp eax, [esp+0Ch]
    jne adbg_par_next
    mov eax, [esp+48h]                  ; th32ParentProcessID
    mov [esp+10h], eax
    jmp adbg_par_scan
adbg_par_next:
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]
    call dword ptr [ebx+5EED0087h]      ; Process32NextW
    test eax, eax
    jnz adbg_par_find
    jmp adbg_pclose                     ; own entry not found -> skip
adbg_par_scan:
    cmp dword ptr [esp+10h], 0
    je adbg_pclose
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]
    call dword ptr [ebx+5EED0086h]      ; Process32FirstW (restart again)
    test eax, eax
    jz adbg_pclose
adbg_par_loop:
    mov eax, [esp+38h]                  ; th32ProcessID
    cmp eax, [esp+10h]
    jne adbg_par_next2
    lea esi, [ebx+5EED0185h]            ; same tool list
adbg_par_name:
    cmp byte ptr [esi], 0
    je adbg_pclose                      ; parent clean
    lea edi, [esp+54h]                  ; parent szExeFile (UTF-16)
    mov edx, esi
adbg_par_cmp:
    mov al, [edi]
    test byte ptr [edi+1], 0FFh
    jnz adbg_par_skip
    mov cl, [edx]
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne adbg_par_skip
    cmp byte ptr [edx], 0
    je adbg_deny                        ; parent IS a reversing tool
    add edi, 2
    inc edx
    jmp adbg_par_cmp
adbg_par_skip:
    cmp byte ptr [esi], 0
    je adbg_par_adv
    inc esi
    jmp adbg_par_skip
adbg_par_adv:
    inc esi
    jmp adbg_par_name
adbg_par_next2:
    lea eax, [esp+30h]
    push eax
    push dword ptr [esp+12]
    call dword ptr [ebx+5EED0087h]
    test eax, eax
    jnz adbg_par_loop
adbg_pclose:
    push dword ptr [esp+8]
    call dword ptr [ebx+5EED0088h]      ; CloseHandle

    ; 8c. anti-instrumentation: loaded-module scan for Frida agents
    ; (x64 parity: substring match on any loaded module name)
    call dword ptr [ebx+5EED00A5h]      ; GetCurrentProcessId
    push eax
    push 8                              ; TH32CS_SNAPMODULE
    call dword ptr [ebx+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp eax, -1
    je adbg_hide
    mov [esp+8], eax                    ; reuse the handle slot
    mov dword ptr [esp+30h], 1064       ; MODULEENTRY32W.dwSize (x86: no
                                        ; cntUsage field - 8 dwords + names)
    lea edx, [esp+30h]
    push edx
    push eax
    call dword ptr [ebx+5EED00A6h]      ; Module32FirstW
    test eax, eax
    jz adbg_mod_done
adbg_mod_loop:
    lea edi, [esp+30h+20h]              ; szModule (x86 entry + 0x20, UTF-16)
adbg_fr_scan:                           ; case-insensitive substring "frida"
    cmp word ptr [edi], 0
    je adbg_mod_next
    lea esi, [ebx+5EED0187h]            ; needle
    mov edx, edi
adbg_fr_cmp:
    mov cl, [esi]
    test cl, cl
    jz adbg_fr_bound                    ; needle exhausted -> boundary check
    mov al, [edx]                       ; hay low byte
    test byte ptr [edx+1], 0FFh         ; non-ASCII -> cannot match here
    jnz adbg_fr_next
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne adbg_fr_next
    add edx, 2
    inc esi
    jmp adbg_fr_cmp
adbg_fr_bound:
    ; x64 parity: a letter after the match ("friday.dll") is not Frida
    test byte ptr [edx+1], 0FFh
    jnz adbg_deny
    mov cl, [edx]
    test cl, cl
    jz adbg_deny
    or cl, 20h
    cmp cl, 61h
    jb adbg_deny
    cmp cl, 7Ah
    ja adbg_deny
    jmp adbg_fr_next
adbg_fr_next:
    add edi, 2
    jmp adbg_fr_scan
adbg_mod_next:
    lea edx, [esp+30h]
    push edx
    push dword ptr [esp+12]             ; handle (esp moved by one push)
    call dword ptr [ebx+5EED00A7h]      ; Module32NextW
    test eax, eax
    jnz adbg_mod_loop
adbg_mod_done:
    push dword ptr [esp+8]
    call dword ptr [ebx+5EED0088h]      ; CloseHandle
adbg_hide:
    ; 9. anti-attach: hide this thread from any (future) debugger
    push 0
    push 0
    push 11h                            ; ThreadHideFromDebugger
    push -2                             ; GetCurrentThread
    call dword ptr [ebx+5EED0084h]      ; NtSetInformationThread
adbg_ok:
    mov eax, 5EED3001h                  ; original entry rva
    add eax, ebx
    add esp, 480h
    pop edi
    pop esi
    pop ebx
    jmp eax
adbg_deny:
    push 1
    call dword ptr [ebx+5EED0003h]      ; ExitProcess(1)

; -------------------------------------------------------------- exp32 ----
exp32:
    push ebx
    call e0
e0: pop ebx
    mov eax, 5EED1011h
    sub ebx, eax
    ; now = *(u64*)0x7FFE0014 (LowPart | High1Time<<32)
    mov eax, dword ptr ds:[7FFE0014h]
    mov edx, dword ptr ds:[7FFE0018h]
    cmp edx, 5EED2012h                  ; threshold hi
    ja exp_hit
    jb exp_ok
    cmp eax, 5EED2011h                  ; threshold lo
    jae exp_hit
exp_ok:
    ; --not-before embargo: now < baked date -> crash. 0 = disabled (the
    ; ja below always fires for a real FILETIME high dword vs 0)
    cmp edx, 5EED2014h                  ; embargo hi
    jb exp_hit                          ; too early
    ja exp_go
    cmp eax, 5EED2013h                  ; embargo lo
    jb exp_hit
exp_go:
    mov eax, 5EED3011h
    add eax, ebx
    pop ebx
    jmp eax
exp_hit:
    ud2                                 ; STATUS_ILLEGAL_INSTRUCTION (x64 parity)

; ------------------------------------------------------------- hwid32 ----
; esi = locals base:
;   [esi+0]  cbData         [esi+4..7] free       [esi+8..0xB] free
;   [esi+12] free           [esi+16..29] digest (20, decimal offsets)
;   [esi+30h] guid len      [esi+34h..133h] guid buf (256)
;   [esi+134h] reg status   [esi+138h] hKey
hwid32:
    push ebx
    push esi
    sub esp, 140h
    call h0
h0: pop ebx
    mov eax, 5EED1021h
    sub ebx, eax
    mov esi, esp

    ; MachineGuid lives in the 64-bit registry view: a WoW64 process sees
    ; HKLM\SOFTWARE redirected to WOW6432Node (where the value does not
    ; exist), so open with KEY_WOW64_64KEY explicitly.
    lea eax, [esi+138h]                 ; &hKey
    push eax
    push 20119h                         ; KEY_READ | KEY_WOW64_64KEY
    push 0                              ; options
    lea edx, [ebx+5EED0101h]
    push edx                            ; "SOFTWARE\Microsoft\Cryptography"
    push 80000002h                      ; HKEY_LOCAL_MACHINE
    call dword ptr [ebx+5EED0011h]      ; RegOpenKeyExA
    test eax, eax
    jnz hwid_open                       ; key unreadable -> fail OPEN

    mov dword ptr [esi], 104h           ; cbData = 260
    lea eax, [esi]
    push eax                            ; &cbData
    lea eax, [esi+34h]
    push eax                            ; guid buf
    push 0                              ; type (NULL)
    push 0                              ; reserved
    lea edx, [ebx+5EED0102h]
    push edx                            ; "MachineGuid"
    push dword ptr [esi+138h]           ; hKey
    call dword ptr [ebx+5EED0018h]      ; RegQueryValueExA
    mov [esi+134h], eax                 ; save status (ecx would not survive the next call)
    push dword ptr [esi+138h]
    call dword ptr [ebx+5EED0019h]      ; RegCloseKey
    cmp dword ptr [esi+134h], 0
    jnz hwid_open                       ; value unreadable -> fail OPEN

    mov eax, [esi]
    dec eax                             ; strip terminating NUL
    mov [esi+30h], eax                  ; save guid byte length

    ; handwritten position-independent SHA-1 (same section, so ml resolves
    ; the rel32 at assembly time - zero relocations preserved) - CryptoAPI
    ; is NOT loader-lock safe, and this stub runs as the DLL entry point
    lea ecx, [esi+34h]                  ; msg
    mov edx, [esi+30h]                  ; length
    lea eax, [esi+16]                   ; out (digest, decimal 16 = 0x10)
    call sha1_32

    ; compare first 8 digest bytes with the expected machine hash
    mov eax, [esi+16]
    cmp eax, 5EED2021h
    jne hwid_deny
    mov eax, [esi+20]
    cmp eax, 5EED2022h
    jne hwid_deny

hwid_open:
    mov eax, 5EED3021h                  ; original entry rva
    add eax, ebx
    add esp, 140h
    pop esi
    pop ebx
    jmp eax

hwid_deny:
    push 1
    call dword ptr [ebx+5EED0003h]      ; ExitProcess(1)

; ------------------------------------------------------------- admp32 ----
; anti-dump: VirtualProtect the first header page RW, zero the DOS stub text
; and Rich header [0x40, e_lfanew), restore the old protection. MZ/e_lfanew/
; COFF/optional header/section table stay intact (x64 parity - wiping them
; crashes RtlImageNtHeader callers).
admp32:
    push ebx
    push esi
    push edi
    sub esp, 8                          ; [esp] old protect, [esp+4] scratch out
    call d0
d0: pop ebx
    mov eax, 5EED1031h
    sub ebx, eax                        ; ebx = runtime image base
    lea eax, [esp]
    push eax
    push 4                              ; PAGE_READWRITE
    push 1000h
    push ebx
    call dword ptr [ebx+5EED0031h]      ; VirtualProtect
    test eax, eax
    jz admp_out
    mov ecx, [ebx+3Ch]                  ; e_lfanew
    cmp ecx, 40h
    jbe admp_restore
    lea edi, [ebx+40h]
    sub ecx, 40h
    xor eax, eax
    rep stosb                           ; zero DOS stub + Rich header
admp_restore:
    mov eax, [esp]                      ; old protection
    lea ecx, [esp+4]
    push ecx
    push eax
    push 1000h
    push ebx
    call dword ptr [ebx+5EED0031h]
admp_out:
    mov eax, 5EED3031h                  ; original entry rva
    add eax, ebx
    add esp, 8
    pop edi
    pop esi
    pop ebx
    jmp eax

; ------------------------------------------------------------- atmp32 ----
; anti-tamper: FNV-1a-32 over the (rva,len) range table appended after the
; guard code; any mismatch corrupts the stack and traps (x64 parity).
atmp32:
    push ebx
    push esi
    push edi
    push ebp
    call t0
t0: pop ebp
    mov eax, 5EED1041h
    sub ebp, eax                        ; ebp = runtime image base
    mov edi, 5EED2042h                  ; hash seed (baked, random per build)
    mov esi, 5EED0141h                  ; range-table rva (patched)
    add esi, ebp
at_outer:
    mov eax, [esi]                      ; rva (0 terminates)
    test eax, eax
    jz at_done
    lea edx, [ebp+eax]                  ; ptr = base + rva
    mov ecx, [esi+4]                    ; len
    add esi, 8
at_inner:
    movzx eax, byte ptr [edx]
    xor edi, eax
    imul edi, edi, 16777619             ; FNV-1a-32
    inc edx
    dec ecx
    jnz at_inner
    jmp at_outer
at_done:
    cmp edi, 5EED2041h                  ; expected (placeholder, patched post-write)
    jne at_bad
    mov eax, 5EED3041h                  ; original entry rva
    add eax, ebp
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax
at_bad:
    xor esp, esp
    int 3

; ------------------------------------------------------------- pstr32 ----
; --protect-strings decryptor: XOR-decrypts every (rva,len) range with the
; shared LCG keystream (state = key ^ rva, advanced per byte; ks = state>>16).
; Each range's pages are made writable with VirtualProtect at runtime and
; restored afterwards - NO writable section bits in the headers and no RWX
; section (the writable-headers pattern is a packer heuristic). Table layout
; (appended after the guard code, offset baked into 5EED0151):
;   [flag u32][key u32][(rva,len)*][rva==0 terminator]
; The flag makes the stub idempotent - a DLL entry runs on every attach and a
; second XOR pass would re-encrypt (x64 parity).
pstr32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 12                         ; [esp] old-protect, [esp+4] rva, [esp+8] len
    call p0
p0: pop ebp
    mov eax, 5EED1051h
    sub ebp, eax                        ; ebp = runtime image base
    mov esi, 5EED0151h                  ; table rva (patched)
    add esi, ebp
    cmp dword ptr [esi], 0
    jne ps_out                          ; already decrypted (DLL re-attach)
    mov edi, [esi+4]                    ; key
    add esi, 8
ps_outer:
    mov eax, [esi]                      ; rva (0 terminates)
    test eax, eax
    jz ps_done
    mov [esp+4], eax
    mov ecx, [esi+4]
    mov [esp+8], ecx
    ; VirtualProtect(base + rva, len, PAGE_READWRITE, &old)
    lea eax, [esp]                      ; &old
    push eax
    push 4                              ; PAGE_READWRITE
    push dword ptr [esp+16]             ; len  (local +8, esp moved 8)
    mov eax, [esp+16]                   ; rva  (local +4, esp moved 12)
    add eax, ebp
    push eax                            ; base + rva
    call dword ptr [ebp+5EED0031h]      ; VirtualProtect (stdcall cleans 16)
    test eax, eax
    jz ps_next                          ; cannot unprotect -> leave range as-is
    mov edx, [esp+4]
    add edx, ebp                        ; ptr
    mov ecx, [esp+8]                    ; len
    mov ebx, edi
    xor ebx, [esp+4]                    ; state = key ^ rva
ps_inner:
    imul ebx, ebx, 5EED2051h            ; LCG mul (baked per build - polymorphic)
    add ebx, 5EED2052h                  ; LCG add (baked per build)
    mov eax, ebx
    shr eax, 16
    xor [edx], al
    inc edx
    dec ecx
    jnz ps_inner
    ; restore the old protection: VirtualProtect(ptr, len, old, &scratch)
    lea eax, [esp+4]                    ; scratch out (rva slot, done with it)
    push eax
    push dword ptr [esp+4]              ; old protect (local +0, esp moved 4)
    push dword ptr [esp+16]             ; len  (local +8, esp moved 8)
    mov eax, [esp+16]                   ; rva  (local +4, esp moved 12)
    add eax, ebp
    push eax
    call dword ptr [ebp+5EED0031h]
ps_next:
    add esi, 8
    jmp ps_outer
ps_done:
    mov eax, 5EED0151h                  ; table rva again (cursor advanced)
    add eax, ebp
    mov dword ptr [eax], 1              ; mark decrypted
ps_out:
    mov eax, 5EED3051h                  ; original entry rva
    add eax, ebp
    add esp, 12
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax


; ------------------------------------------------------------- ser32 -----
; --serial-secret: prompt for a PAYLOAD-CHECK serial (XXXXXXXX-XXXXXXXX):
; uppercase the line, rolling hash acc = acc*31 + ch over the 8 payload chars
; (seeded), compare with the 8 typed hex digits (x64/managed parity).
; Locals: [esp+0..3F] line buf, [esp+40h] count.
ser32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 48h
    call sr0
sr0: pop ebp
    mov eax, 5EED1061h
    sub ebp, eax                        ; ebp = runtime image base
    lea esi, [esp]                      ; buf
    lea edi, [esp+40h]                  ; &count
    push 0
    push edi
    push 14
    lea eax, [ebp+5EED0171h]
    push eax                            ; "Enter serial: "
    push -11
    call dword ptr [ebp+5EED0055h]      ; GetStdHandle(STD_OUTPUT)
    push eax
    call dword ptr [ebp+5EED0056h]      ; WriteFile
    push 0
    push edi
    push 64
    push esi
    push -10
    call dword ptr [ebp+5EED0055h]      ; GetStdHandle(STD_INPUT)
    push eax
    call dword ptr [ebp+5EED0057h]      ; ReadFile
    test eax, eax
    jz ser_fail
    mov ecx, [edi]                      ; bytes read
    xor edx, edx
sr_scan:
    cmp edx, ecx
    jae sr_scanned
    mov al, [esi+edx]
    cmp al, 0Dh
    je sr_scanned
    cmp al, 0Ah
    je sr_scanned
    cmp al, 'a'
    jb sr_noup
    cmp al, 'z'
    ja sr_noup
    sub al, 20h
    mov [esi+edx], al
sr_noup:
    inc edx
    jmp sr_scan
sr_scanned:
    cmp edx, 17
    jne ser_fail
    cmp byte ptr [esi+8], '-'
    jne ser_fail
    mov eax, 5EED2061h                  ; seed (baked)
    xor ecx, ecx
sr_hash:
    imul eax, eax, 31
    movzx edx, byte ptr [esi+ecx]
    add eax, edx
    inc ecx
    cmp ecx, 8
    jb sr_hash
    mov ebx, eax                        ; computed check
    xor edx, edx                        ; typed check
    xor ecx, ecx
sr_hex:
    movzx eax, byte ptr [esi+ecx+9]
    sub eax, '0'
    cmp eax, 9
    jbe sr_dig
    sub eax, 7                          ; 'A'..'F'
sr_dig:
    cmp eax, 15
    ja ser_fail
    shl edx, 4
    or edx, eax
    inc ecx
    cmp ecx, 8
    jb sr_hex
    cmp edx, ebx
    jne ser_fail
    jmp ser_ok
ser_fail:
    push 1
    call dword ptr [ebp+5EED0058h]      ; ExitProcess(1)
ser_ok:
    mov eax, 5EED3061h                  ; original entry rva
    add eax, ebp
    add esp, 48h
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax

; ------------------------------------------------------------- pwd32 -----
; --password: prompt with console echo disabled, SHA-1 the line (sha1_32),
; compare with the baked 20-byte digest.
; Locals: [esp+0..7F] pwd buf, [esp+80h] count, [esp+84h] mode,
;         [esp+88h] read-ok, [esp+8Ch..9Fh] digest.
pwd32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 0A0h
    call pw0
pw0: pop ebp
    mov eax, 5EED1071h
    sub ebp, eax
    lea esi, [esp]                      ; buf
    lea edi, [esp+80h]                  ; &count
    push 0
    push edi
    push 16
    lea eax, [ebp+5EED0172h]
    push eax                            ; "Enter password: "
    push -11
    call dword ptr [ebp+5EED0055h]
    push eax
    call dword ptr [ebp+5EED0056h]      ; WriteFile
    push -10
    call dword ptr [ebp+5EED0055h]      ; GetStdHandle(STD_INPUT)
    mov ebx, eax
    lea eax, [esp+84h]
    push eax
    push ebx
    call dword ptr [ebp+5EED0059h]      ; GetConsoleMode
    mov eax, [esp+84h]
    and eax, 0FFFFFFF8h                 ; echo/line/processed input off
    push eax
    push ebx
    call dword ptr [ebp+5EED005Ah]      ; SetConsoleMode
    push 0
    push edi
    push 127
    push esi
    push ebx
    call dword ptr [ebp+5EED0057h]      ; ReadFile
    mov [esp+88h], eax
    push dword ptr [esp+84h]
    push ebx
    call dword ptr [ebp+5EED005Ah]      ; restore console mode
    cmp dword ptr [esp+88h], 0
    je pwd_fail
    mov ecx, [edi]
    xor edx, edx
pw_scan:
    cmp edx, ecx
    jae pw_scanned
    mov al, [esi+edx]
    cmp al, 0Dh
    je pw_scanned
    cmp al, 0Ah
    je pw_scanned
    inc edx
    jmp pw_scan
pw_scanned:
    mov ecx, esi                        ; msg
    lea eax, [esp+8Ch]                  ; out digest
    call sha1_32                        ; (edx = len)
    xor ecx, ecx
pw_cmp:
    lea edx, [ebp+5EED0173h]            ; baked digest
    mov al, byte ptr [esp+8Ch+ecx]
    cmp al, byte ptr [edx+ecx]
    jne pwd_fail
    inc ecx
    cmp ecx, 20
    jb pw_cmp
    jmp pwd_ok
pwd_fail:
    push 1
    call dword ptr [ebp+5EED0058h]      ; ExitProcess(1)
pwd_ok:
    mov eax, 5EED3071h                  ; original entry rva
    add eax, ebp
    add esp, 0A0h
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax


; -------------------------------------------------------------- vm32 -----
; --anti-vm: deny inside VMware / VirtualBox / KVM / Xen guests.
;   1. CPUID.1:ECX.31 (hypervisor bit) + CPUID.0x40000000 vendor match
;      ("VMwareVMware", "VBoxVBoxVBox", "KVMKVMKVM", "XenVMMXenVMM");
;      "Microsoft Hv" is deliberately allowed (Windows VBS/core isolation).
;   2. Anti-sandbox heuristics: sleep-acceleration timing (GetTickCount
;      around Sleep(250)), core count < 2, RAM < 1 GB, VM-guest process
;      scan (vmtoolsd/vboxservice/vboxtray/vmwaretray/vmwareuser).
;   3. Guest-service registry keys (VBoxGuest/VBoxService/vmci/vmmouse).
;   4. Virtual driver files (VBoxMouse.sys / vmmouse.sys / vmhgfs.sys).
; Denial = ExitProcess(1); every API failure fails OPEN.
; Locals: [esp+0..0Bh] vendor dwords, 10h t0/handle, 18..57 MEMORYSTATUSEX,
; 58..87 SYSTEM_INFO, 88..2B3 PROCESSENTRY32W.
vm32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 2C0h
    call v0
v0: pop ebp
    mov eax, 5EED1081h
    sub ebp, eax                        ; ebp = runtime image base

    ; DLL mode (sentinel patched to 1 for DLLs): only run the checks for
    ; DLL_PROCESS_ATTACH - DllMain fires on every thread attach/detach and
    ; a Sleep+scan per thread event would cripple multithreaded hosts.
    ; reason is the 2nd stdcall stack arg: [esp + frame 2C0h + 4 pushes*4 + 8]
    mov eax, 5EED0190h
    test eax, eax
    jz vm_go
    cmp dword ptr [esp+2D8h], 1         ; DLL_PROCESS_ATTACH
    jne vm_clean
vm_go:

    ; ---- 1. CPUID hypervisor vendor ----
    mov edi, ebx                        ; keep ebx safe across cpuid
    mov eax, 1
    cpuid
    mov ebx, edi
    test ecx, 80000000h                 ; hypervisor-present bit
    jz vm_sbox
    mov edi, ebx
    mov eax, 40000000h
    cpuid
    mov [esp+0], ebx                    ; vendor: ebx, ecx, edx
    mov [esp+4], ecx
    mov [esp+8], edx
    mov ebx, edi
    cmp dword ptr [esp+0], 61774D56h    ; "VMwa"
    jne vm_v2
    cmp dword ptr [esp+4], 4D566572h    ; "reVM"
    jne vm_v2
    cmp dword ptr [esp+8], 65726177h    ; "ware"
    je vm_deny
vm_v2:                                  ; "VBoxVBoxVBox"
    cmp dword ptr [esp+0], 786F4256h
    jne vm_v3
    cmp dword ptr [esp+4], 786F4256h
    jne vm_v3
    cmp dword ptr [esp+8], 786F4256h
    je vm_deny
vm_v3:                                  ; "KVMKVMKVM"
    cmp dword ptr [esp+0], 4B4D564Bh
    jne vm_v4
    cmp dword ptr [esp+4], 564B4D56h
    jne vm_v4
    cmp dword ptr [esp+8], 0000004Dh
    je vm_deny
vm_v4:                                  ; "XenVMMXenVMM"
    cmp dword ptr [esp+0], 566E6558h
    jne vm_sbox
    cmp dword ptr [esp+4], 65584D4Dh
    jne vm_sbox
    cmp dword ptr [esp+8], 4D4D566Eh
    je vm_deny

vm_sbox:
    ; ---- S0. CPUID timing (hypervisor VM-exit latency), min of 3 ----
    ; x64 parity: bare-metal CPUID is ~30-100 cycles, a VM-exit costs
    ; microseconds; the minimum of three samples ignores interrupt noise.
    mov dword ptr [esp+0Ch], 3          ; samples left
    mov dword ptr [esp+20h], 0FFFFFFFFh ; running minimum (64-bit)
    mov dword ptr [esp+24h], 0FFFFFFFFh
vm_ts_loop:
    rdtsc
    mov [esp+18h], eax                  ; t0 lo
    mov [esp+1Ch], edx                  ; t0 hi
    mov edi, ebx
    xor eax, eax
    cpuid
    mov ebx, edi
    rdtsc
    sub eax, [esp+18h]
    sbb edx, [esp+1Ch]                  ; 64-bit delta
    cmp edx, [esp+24h]
    jb vm_ts_min
    ja vm_ts_next
    cmp eax, [esp+20h]
    jae vm_ts_next
vm_ts_min:
    mov [esp+20h], eax
    mov [esp+24h], edx
vm_ts_next:
    dec dword ptr [esp+0Ch]
    jnz vm_ts_loop
    cmp dword ptr [esp+24h], 0
    ja vm_deny
    cmp dword ptr [esp+20h], 186A0h     ; 100000 cycles
    ja vm_deny

    ; ---- S0b. CPU brand-string scan (QEMU / Bochs / Virtual) ----
    mov eax, 80000000h
    cpuid
    cmp eax, 80000004h
    jb vm_s1
    lea esi, [esp+18h]                  ; 48-byte brand buffer (reused later)
    mov eax, 80000002h
    cpuid
    mov [esi], ebx
    mov [esi+4], edx
    mov [esi+8], ecx
    mov [esi+12], edi
    mov eax, 80000003h
    cpuid
    mov [esi+16], ebx
    mov [esi+20], edx
    mov [esi+24], ecx
    mov [esi+28], edi
    mov eax, 80000004h
    cpuid
    mov [esi+32], ebx
    mov [esi+36], edx
    mov [esi+40], ecx
    mov [esi+44], edi
    ; ebx now holds brand dwords - harmless: the prologue-saved copy is what
    ; the epilogue restores; nothing in the remaining checks reads ebx
    xor ecx, ecx
vm_br_loop:
    mov eax, [esi+ecx]
    or eax, 20202020h                   ; ascii-fold
    cmp eax, 756D6571h                  ; "qemu"
    je vm_deny
    cmp eax, 68636F62h                  ; "boch"
    je vm_deny
    cmp eax, 74726976h                  ; "virt"
    je vm_deny
    inc ecx
    cmp ecx, 44
    jb vm_br_loop
vm_s1:
    ; ---- S1. sleep-acceleration (sandbox sleep skipping) ----
    call dword ptr [ebp+5EED0092h]      ; GetTickCount
    mov [esp+10h], eax
    push 250
    call dword ptr [ebp+5EED0091h]      ; Sleep(250)
    call dword ptr [ebp+5EED0092h]      ; GetTickCount
    sub eax, [esp+10h]
    cmp eax, 200                        ; <200ms elapsed -> the sleep was skipped
    jb vm_deny

    ; ---- S2. core count < 2 (typical sandbox allocation) ----
    lea eax, [esp+58h]
    push eax
    call dword ptr [ebp+5EED0093h]      ; GetSystemInfo (void return)
    cmp dword ptr [esp+58h+14h], 2      ; dwNumberOfProcessors (x86 layout)
    jb vm_deny

    ; ---- S3. RAM < 1 GB ----
    mov dword ptr [esp+18h], 64         ; MEMORYSTATUSEX.dwLength
    lea eax, [esp+18h]
    push eax
    call dword ptr [ebp+5EED0094h]      ; GlobalMemoryStatusEx
    test eax, eax
    jz vm_pscan                         ; fail open
    cmp dword ptr [esp+18h+0Ch], 0      ; ullTotalPhys high dword
    ja vm_pscan
    cmp dword ptr [esp+18h+8], 40000000h ; low dword < 1GB
    jb vm_deny

vm_pscan:
    ; ---- S4. VM-guest process scan (Toolhelp32, case-insensitive) ----
    mov dword ptr [esp+88h], 556        ; PROCESSENTRY32W.dwSize (x86)
    push 0                              ; th32ProcessID
    push 2                              ; TH32CS_SNAPPROCESS
    call dword ptr [ebp+5EED0085h]      ; CreateToolhelp32Snapshot
    cmp eax, -1
    je vm_art                           ; fail open
    mov [esp+10h], eax                  ; snapshot handle
    lea edx, [esp+88h]
    push edx
    push eax
    call dword ptr [ebp+5EED0086h]      ; Process32FirstW
    test eax, eax
    jz vm_pscan_done
vm_pl_loop:
    lea esi, [ebp+5EED0186h]            ; guest-tool exe-name list
vm_pl_name:
    cmp byte ptr [esi], 0
    je vm_pl_nextproc
    lea edi, [esp+88h+36]               ; szExeFile (x86 entry + 0x24, UTF-16)
    mov edx, esi
vm_pl_cmp:
    mov al, [edi]                       ; WCHAR low byte
    test byte ptr [edi+1], 0FFh         ; non-ASCII -> cannot match
    jnz vm_pl_skip
    mov cl, [edx]
    or al, 20h
    or cl, 20h
    cmp al, cl
    jne vm_pl_skip
    cmp byte ptr [edx], 0
    je vm_deny                          ; guest tool running -> VM
    add edi, 2
    inc edx
    jmp vm_pl_cmp
vm_pl_skip:
    cmp byte ptr [esi], 0
    je vm_pl_adv
    inc esi
    jmp vm_pl_skip
vm_pl_adv:
    inc esi
    jmp vm_pl_name
vm_pl_nextproc:
    lea edx, [esp+88h]
    push edx
    push dword ptr [esp+14h]            ; handle (esp shifted by one push)
    call dword ptr [ebp+5EED0087h]      ; Process32NextW
    test eax, eax
    jnz vm_pl_loop
vm_pscan_done:
    push dword ptr [esp+10h]
    call dword ptr [ebp+5EED0088h]      ; CloseHandle

vm_art:
    ; ---- 2. guest-service registry keys (HKLM\SYSTEM is not WOW64-redirected)
    lea esi, [ebp+5EED0181h]            ; NUL-separated list, double-NUL end
vm_regloop:
    cmp byte ptr [esi], 0
    je vm_files
    lea eax, [esp+0]                    ; &hKey scratch
    push eax
    push 20019h                         ; KEY_READ
    push 0
    push esi
    push 80000002h                      ; HKEY_LOCAL_MACHINE
    call dword ptr [ebp+5EED0011h]      ; RegOpenKeyExA
    test eax, eax
    jz vm_deny_key                      ; opened -> the guest service exists
vm_regnext:
    cmp byte ptr [esi], 0
    je vm_regadv
    inc esi
    jmp vm_regnext
vm_regadv:
    inc esi
    jmp vm_regloop
vm_deny_key:
    push dword ptr [esp+0]
    call dword ptr [ebp+5EED0019h]      ; RegCloseKey
    jmp vm_deny

vm_files:
    ; ---- 3. virtual driver files ----
    lea esi, [ebp+5EED0182h]            ; NUL-separated list, double-NUL end
vm_fileloop:
    cmp byte ptr [esi], 0
    je vm_clean
    push esi
    call dword ptr [ebp+5EED0081h]      ; GetFileAttributesA
    cmp eax, -1
    jne vm_deny                         ; exists -> VM artifact
vm_filenext:
    cmp byte ptr [esi], 0
    je vm_fileadv
    inc esi
    jmp vm_filenext
vm_fileadv:
    inc esi
    jmp vm_fileloop

vm_clean:
    mov eax, 5EED3081h                  ; original entry rva
    add eax, ebp
    add esp, 2C0h
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax
vm_deny:
    push 1
    call dword ptr [ebp+5EED0003h]      ; ExitProcess(1)

; ------------------------------------------------------------ trial32 ----
; --trial-runs / --trial-days (x86): x64 trial64 parity. HKCU usage counter
; (REG_DWORD) + first-run FILETIME stamp (REG_BINARY 8). Registry errors
; fail OPEN; exhausted trial = ExitProcess(1).
; Locals: [esp+0] hKey, [esp+4] data, [esp+8] cb, [esp+0Ch] ft_now(8),
; [esp+14h] first(8), [esp+1Ch] scratch.
trial32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 30h
    call t0x
t0x: pop ebp
    mov eax, 5EED10A1h
    sub ebp, eax                        ; ebp = runtime image base

    ; open/create the trial key (fail open)
    lea eax, [esp+0]                    ; &hKey
    push 0                              ; lpdwDisposition
    push eax                            ; phkResult
    push 0                              ; lpSecurityAttributes
    push 0F003Fh                        ; KEY_ALL_ACCESS
    push 0                              ; dwOptions
    push 0                              ; lpClass
    push 0                              ; Reserved
    lea edx, [ebp+5EED01A1h]
    push edx                            ; subkey
    push 80000001h                      ; HKEY_CURRENT_USER
    call dword ptr [ebp+5EED00A1h]      ; RegCreateKeyExA
    test eax, eax
    jnz tr_done                         ; fail open
    mov ebx, [esp+0]                    ; ebx = hKey

    ; ---- runs ----
    mov esi, 5EED20A1h                  ; max runs (0 = off)
    test esi, esi
    jz tr_days
    mov dword ptr [esp+4], 0
    mov dword ptr [esp+8], 4
    lea eax, [esp+8]
    lea edx, [esp+4]
    push eax                            ; lpcbData
    push edx                            ; lpData
    push 0
    push 0
    lea eax, [ebp+5EED01A2h]
    push eax
    push ebx
    call dword ptr [ebp+5EED00A2h]      ; RegQueryValueExA
    mov eax, [esp+4]
    cmp eax, esi
    jae tr_deny                         ; runs used up
    inc eax
    mov [esp+4], eax
    push 4                              ; cbData
    lea eax, [esp+8]                    ; &data (esp moved by one push)
    push eax
    push 4                              ; REG_DWORD
    push 0
    lea eax, [ebp+5EED01A2h]
    push eax
    push ebx
    call dword ptr [ebp+5EED00A3h]      ; RegSetValueExA

tr_days:
    mov esi, 5EED20A2h                  ; max days (0 = off)
    test esi, esi
    jz tr_close
    lea eax, [esp+0Ch]
    push eax
    call dword ptr [ebp+5EED00A4h]      ; GetSystemTimeAsFileTime
    mov dword ptr [esp+8], 8
    lea eax, [esp+8]
    lea edx, [esp+14h]
    push eax
    push edx
    push 0
    push 0
    lea eax, [ebp+5EED01A3h]
    push eax
    push ebx
    call dword ptr [ebp+5EED00A2h]      ; query first-run stamp
    test eax, eax
    jnz tr_first
    cmp dword ptr [esp+8], 8
    jne tr_first
    ; limit = first + max_days * 86400e7, all in 32-bit ops:
    ; D = 0xC9_2A69C000; delta = max*loD (edx:eax) + (max*hiD << 32)
    mov eax, 2A69C000h
    mul esi                             ; edx:eax = max * loD
    mov edi, eax                        ; delta_lo
    mov [esp+1Ch], edx
    mov eax, 0C9h
    mul esi                             ; eax = max * hiD (edx = 0)
    add eax, [esp+1Ch]                  ; delta_hi
    add edi, [esp+14h]                  ; limit_lo = first_lo + delta_lo
    adc eax, [esp+18h]                  ; limit_hi
    mov edx, [esp+10h]                  ; ft_now hi
    cmp edx, eax
    ja tr_deny
    jb tr_close
    mov edx, [esp+0Ch]                  ; ft_now lo
    cmp edx, edi
    ja tr_deny
    jmp tr_close
tr_first:
    mov eax, [esp+0Ch]
    mov [esp+14h], eax
    mov eax, [esp+10h]
    mov [esp+18h], eax
    push 8
    lea eax, [esp+18h]                  ; &first (esp moved by one push)
    push eax
    push 3                              ; REG_BINARY
    push 0
    lea eax, [ebp+5EED01A3h]
    push eax
    push ebx
    call dword ptr [ebp+5EED00A3h]
tr_close:
    push ebx
    call dword ptr [ebp+5EED0019h]      ; RegCloseKey
tr_done:
    mov eax, 5EED30A1h                  ; original entry rva
    add eax, ebp
    add esp, 30h
    pop ebp
    pop edi
    pop esi
    pop ebx
    jmp eax
tr_deny:
    push 1
    call dword ptr [ebp+5EED0003h]      ; ExitProcess(1)

; -------------------------------------------------------------- lic32 -----
; --license-key (x86): x64 lic_stub parity. Reads <exe>.lic
; (LIC1 | machine u64 | expiry-.NET-ticks u64 | 20-byte payload | sig),
; checks expiry + MachineGuid binding (fail-CLOSED when bound), then verifies
; the RSA-SHA1 signature over the payload with CryptoAPI against the baked
; PUBLICKEYBLOB. Any failure = ExitProcess(1).
; Frame anchored at esi (= esp after sub 4A0h):
;   000 hProv, 004 hKey, 008 hHash, 00C bytesRead, 010 cbData, 014 status,
;   018 sysTime(16), 028 fileTime(8), 030 digest(20), 044 hFile, 048 fullLen,
;   050 path(260), 154 guid(260), 258 reg hKey, 260 read buf(320),
;   3A0 reversed signature(240)
lic32:
    push ebx
    push esi
    push edi
    sub esp, 4A0h
    call l0
l0: pop ebx
    mov eax, 5EED10B1h
    sub ebx, eax                        ; ebx = runtime image base
    mov esi, esp

    ; ---- path = own module path with the extension replaced by .lic ----
    push 104h
    lea eax, [esi+50h]
    push eax
    push 0
    call dword ptr [ebx+5EED00B1h]      ; GetModuleFileNameA
    test eax, eax
    jz lic_fail
    mov [esi+48h], eax
    mov ecx, eax
lscanb:
    cmp ecx, 0
    je lnodot
    mov dl, [esi+ecx+4Fh]              ; path[ecx-1]
    cmp dl, '.'
    je lgotdot
    cmp dl, 5Ch                         ; backslash: stop, no extension
    je lnodot
    dec ecx
    jmp lscanb
lnodot:
    mov ecx, [esi+48h]
    jmp lappend
lgotdot:
    dec ecx                             ; write ".lic" OVER the dot
lappend:
    lea edi, [esi+50h]
    add edi, ecx
    lea edx, [ebx+5EED01B1h]            ; ".lic"
    mov ecx, 5
lcopyext:
    mov al, [edx]
    mov [edi], al
    inc edx
    inc edi
    dec ecx
    jnz lcopyext

    ; ---- open + read ----
    push 0
    push 0
    push 3                              ; OPEN_EXISTING
    push 0
    push 1                              ; FILE_SHARE_READ
    push 80000000h                      ; GENERIC_READ
    lea eax, [esi+50h]
    push eax
    call dword ptr [ebx+5EED00B2h]      ; CreateFileA
    cmp eax, -1
    je lic_fail                         ; missing license = clean denial
    mov [esi+44h], eax
    push 0
    lea eax, [esi+0Ch]
    push eax                            ; &bytesRead
    push 140h
    lea eax, [esi+260h]
    push eax
    push dword ptr [esi+44h]
    call dword ptr [ebx+5EED00B3h]      ; ReadFile
    mov [esi+14h], eax
    push dword ptr [esi+44h]
    call dword ptr [ebx+5EED00B4h]      ; CloseHandle
    cmp dword ptr [esi+14h], 0
    je lic_fail
    mov eax, [esi+0Ch]
    cmp eax, 5EED20B2h                  ; min file len (20 + siglen)
    jb lic_fail
    cmp dword ptr [esi+260h], 3143494Ch ; 'LIC1'
    jne lic_fail

    ; ---- expiry (.NET ticks vs local now; 0 = never) ----
    mov eax, [esi+26Ch]
    or eax, [esi+270h]
    jz lno_exp
    lea eax, [esi+18h]
    push eax
    call dword ptr [ebx+5EED00B5h]      ; GetLocalTime
    lea eax, [esi+28h]
    push eax
    lea eax, [esi+18h]
    push eax
    call dword ptr [ebx+5EED00B6h]      ; SystemTimeToFileTime
    test eax, eax
    jz lic_fail
    ; now_ticks = ft + 504911232000000000 (1601 -> 0001 offset)
    mov eax, [esi+28h]
    mov edx, [esi+2Ch]
    add eax, 22770000h
    adc edx, 0701CE17h
    cmp edx, [esi+270h]                 ; 64-bit compare vs stored expiry
    ja lic_fail
    jb lno_exp
    cmp eax, [esi+26Ch]
    ja lic_fail
lno_exp:

    ; ---- machine binding (0 = any; fail-CLOSED when bound + unreadable) ----
    mov eax, [esi+264h]
    or eax, [esi+268h]
    jz lno_mach
    lea eax, [esi+258h]
    push eax
    push 20119h                         ; KEY_READ | KEY_WOW64_64KEY (hwid32
                                        ; parity: WoW64 redirection hides the
                                        ; 64-bit MachineGuid view)
    push 0
    lea edx, [ebx+5EED0101h]
    push edx
    push 80000002h                      ; HKEY_LOCAL_MACHINE
    call dword ptr [ebx+5EED0011h]      ; RegOpenKeyExA
    test eax, eax
    jnz lic_fail
    mov dword ptr [esi+10h], 104h
    lea eax, [esi+10h]
    push eax                            ; &cbData
    lea eax, [esi+154h]
    push eax                            ; guid buf
    push 0
    push 0
    lea edx, [ebx+5EED0102h]
    push edx                            ; "MachineGuid"
    push dword ptr [esi+258h]
    call dword ptr [ebx+5EED0018h]      ; RegQueryValueExA
    mov [esi+14h], eax
    push dword ptr [esi+258h]
    call dword ptr [ebx+5EED0019h]      ; RegCloseKey
    cmp dword ptr [esi+14h], 0
    jnz lic_fail
    ; sha1_32(ecx=msg, edx=len, eax=out)
    lea ecx, [esi+154h]
    mov edx, [esi+10h]
    dec edx                             ; strip the terminating NUL
    lea eax, [esi+30h]
    call sha1_32
    mov eax, [esi+30h]                  ; digest[0..4]
    cmp eax, [esi+264h]
    jne lic_fail
    mov eax, [esi+34h]                  ; digest[4..8]
    cmp eax, [esi+268h]
    jne lic_fail
lno_mach:

    ; ---- RSA-SHA1 signature over the 20 payload bytes ----
    ; CAPI wants the signature little-endian: reverse it into sigrev
    mov ecx, 5EED20B3h                  ; siglen
    lea edx, [esi+274h]                 ; sig start (read buf + 20)
    add edx, ecx
    dec edx
    lea edi, [esi+3A0h]
lrevloop:
    mov al, [edx]
    mov [edi], al
    inc edi
    dec edx
    dec ecx
    jnz lrevloop

    push 0F0000000h                     ; CRYPT_VERIFYCONTEXT
    push 1                              ; PROV_RSA_FULL
    push 0
    push 0
    lea eax, [esi+0]
    push eax                            ; &hProv
    call dword ptr [ebx+5EED00B8h]      ; CryptAcquireContextA
    test eax, eax
    jz lic_fail
    lea eax, [esi+4]
    push eax                            ; &hKey
    push 0                              ; dwFlags
    push 0                              ; hPubKey
    push 5EED20B1h                      ; blob length
    lea eax, [ebx+5EED01B4h]            ; CAPI PUBLICKEYBLOB (appended)
    push eax
    push dword ptr [esi+0]
    call dword ptr [ebx+5EED00B9h]      ; CryptImportKey
    test eax, eax
    jz lic_fail
    lea eax, [esi+8]
    push eax                            ; &hHash
    push 0
    push 0
    push 8004h                          ; CALG_SHA1
    push dword ptr [esi+0]
    call dword ptr [ebx+5EED00BAh]      ; CryptCreateHash
    test eax, eax
    jz lic_fail
    push 0
    push 20
    lea eax, [esi+260h]                 ; payload
    push eax
    push dword ptr [esi+8]
    call dword ptr [ebx+5EED00BBh]      ; CryptHashData
    test eax, eax
    jz lic_fail
    push 0
    push 0
    push dword ptr [esi+4]
    push 5EED20B3h                      ; siglen
    lea eax, [esi+3A0h]
    push eax                            ; reversed signature
    push dword ptr [esi+8]
    call dword ptr [ebx+5EED00BCh]      ; CryptVerifySignatureA
    test eax, eax
    jz lic_fail
lic_ok:
    mov eax, 5EED30B1h                  ; original entry rva
    add eax, ebx
    add esp, 4A0h
    pop edi
    pop esi
    pop ebx
    jmp eax
lic_fail:
    push 1
    call dword ptr [ebx+5EED0003h]      ; ExitProcess(1)

; ---------------------------------------------------------------- data ----
align 4
szSubkey db "SOFTWARE\Microsoft\Cryptography", 0
szVal    db "MachineGuid", 0
szSerPrompt db "Enter serial: ", 0
szPwdPrompt db "Enter password: ", 0
szVmSvc  db "SYSTEM\CurrentControlSet\Services\VBoxGuest", 0
         db "SYSTEM\CurrentControlSet\Services\VBoxService", 0
         db "SYSTEM\CurrentControlSet\Servicesmci", 0
         db "SYSTEM\CurrentControlSet\Servicesmmouse", 0, 0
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
szLicExt db ".lic", 0
szVmProc db "vmtoolsd.exe", 0
         db "vboxservice.exe", 0
         db "vboxtray.exe", 0
         db "vmwaretray.exe", 0
         db "vmwareuser.exe", 0, 0
szVmFile db "C:\Windows\System32\drivers\VBoxMouse.sys", 0
         db "C:\Windows\System32\driversmmouse.sys", 0
         db "C:\Windows\System32\driversmhgfs.sys", 0, 0
align 4
pwdDigest   db 5Eh, 0EDh, 70h, 77h, 5Eh, 0EDh, 70h, 77h   ; marker, patched (20 bytes)
            db 12 dup(0)

; ------------------------------------------------------------ sha1_32 ----
; Position-independent SHA-1 (x86 port of sha1_fn.asm; all SHA-1 math is
; 32-bit, only the pointer/counter handling differs from the x64 original).
; Convention: ECX = message ptr, EDX = length, EAX = out (20 bytes).
; Preserves ebx/esi/edi/ebp. No external references, no relocs.
; Frame (esp after sub 488):
;   +0..319 W[80]   +320..339 h[5]   +340 round counter
;   +344..471 tail buffer (128)      +472 cur   +476 rem   +480 out   +484 len
sha1_32:
    push ebx
    push esi
    push edi
    push ebp
    sub esp, 488
    mov [esp+472], ecx
    mov [esp+476], edx
    mov [esp+480], eax
    mov [esp+484], edx
    mov dword ptr [esp+320], 67452301h
    mov dword ptr [esp+324], 0EFCDAB89h
    mov dword ptr [esp+328], 98BADCFEh
    mov dword ptr [esp+332], 10325476h
    mov dword ptr [esp+336], 0C3D2E1F0h
s1_main:
    cmp dword ptr [esp+476], 64
    jb s1_tail
    mov esi, [esp+472]
    call s1_block
    add dword ptr [esp+472], 64
    sub dword ptr [esp+476], 64
    jmp s1_main
s1_tail:
    lea edi, [esp+344]                  ; zero the 128-byte tail buffer
    xor eax, eax
    mov ecx, 32
    rep stosd
    mov esi, [esp+472]                  ; copy the remaining (<64) bytes
    lea edi, [esp+344]
    mov ecx, [esp+476]
    rep movsb
    mov ecx, [esp+476]
    mov byte ptr [esp+ecx+344], 80h
    mov eax, [esp+484]                  ; 64-bit BE bit length (len < 2^29)
    shl eax, 3
    bswap eax
    mov ecx, [esp+476]
    cmp ecx, 56
    jae s1_two
    mov dword ptr [esp+344+56], 0
    mov [esp+344+60], eax
    lea esi, [esp+344]
    jmp s1_fin
s1_two:
    mov dword ptr [esp+344+120], 0
    mov [esp+344+124], eax
    lea esi, [esp+344]
    call s1_block
    lea esi, [esp+344+64]
s1_fin:
    call s1_block
    mov edi, [esp+480]                  ; digest, big-endian
    mov eax, [esp+320]
    bswap eax
    mov [edi], eax
    mov eax, [esp+324]
    bswap eax
    mov [edi+4], eax
    mov eax, [esp+328]
    bswap eax
    mov [edi+8], eax
    mov eax, [esp+332]
    bswap eax
    mov [edi+12], eax
    mov eax, [esp+336]
    bswap eax
    mov [edi+16], eax
    add esp, 488
    pop ebp
    pop edi
    pop esi
    pop ebx
    ret

; s1_block: process one 64-byte block at ESI. Parent frame at esp+4 (the
; call's return address shifts every parent offset by 4).
s1_block:
    xor edi, edi                        ; W[0..16): big-endian load
s1_wl:
    mov eax, [esi + edi*4]
    bswap eax
    mov [esp+4 + edi*4], eax
    inc edi
    cmp edi, 16
    jb s1_wl
    mov edi, 16                         ; W[16..80): rol1(xor of 4 earlier)
s1_wx:
    mov eax, [esp+4 + edi*4 - 12]
    xor eax, [esp+4 + edi*4 - 32]
    xor eax, [esp+4 + edi*4 - 56]
    xor eax, [esp+4 + edi*4 - 64]
    rol eax, 1
    mov [esp+4 + edi*4], eax
    inc edi
    cmp edi, 80
    jb s1_wx
    mov eax, [esp+4+320]                ; a..e = h
    mov ebx, [esp+4+324]
    mov ecx, [esp+4+328]
    mov edx, [esp+4+332]
    mov ebp, [esp+4+336]
    mov dword ptr [esp+4+340], 0
s1_rounds:
    mov esi, [esp+4+340]                ; t
    cmp esi, 20
    jb s1_f1
    cmp esi, 40
    jb s1_f2
    cmp esi, 60
    jb s1_f3
    mov edi, ebx                        ; f4 = b^c^d
    xor edi, ecx
    xor edi, edx
    add edi, 0CA62C1D6h
    jmp s1_fd
s1_f1:                                  ; f1 = d ^ (b & (c^d))
    mov edi, ecx
    xor edi, edx
    and edi, ebx
    xor edi, edx
    add edi, 05A827999h
    jmp s1_fd
s1_f2:                                  ; f2 = b^c^d
    mov edi, ebx
    xor edi, ecx
    xor edi, edx
    add edi, 06ED9EBA1h
    jmp s1_fd
s1_f3:                                  ; f3 = (b&c) | (d & (b|c))
    mov edi, ebx
    and edi, ecx
    mov [esp+4+344], edi                ; scratch (tail area is free here)
    mov edi, ebx
    or edi, ecx
    and edi, edx
    or edi, [esp+4+344]
    add edi, 08F1BBCDCh
s1_fd:
    add edi, ebp                        ; f + k + e
    add edi, [esp+4 + esi*4]            ; + W[t]
    mov ebp, eax
    rol ebp, 5
    add ebp, edi                        ; temp = rol5(a) + f + k + e + W[t]
    mov edi, edx                        ; e' = d
    mov edx, ecx                        ; d' = c
    mov ecx, ebx
    rol ecx, 30                         ; c' = rol30(b)
    mov ebx, eax                        ; b' = a
    mov eax, ebp                        ; a' = temp
    mov ebp, edi                        ; e' -> ebp
    inc dword ptr [esp+4+340]
    cmp dword ptr [esp+4+340], 80
    jb s1_rounds
    add [esp+4+320], eax                ; h += a..e
    add [esp+4+324], ebx
    add [esp+4+328], ecx
    add [esp+4+332], edx
    add [esp+4+336], ebp
    ret

end
