; native_locks.asm - pre-entry stubs for native --hwid-lock and --license-key.
;
; Assembled once with ml64 (zero relocations verified at extraction); the
; bytes are embedded in src/native_locks.rs, which patches the SENTINEL
; immediates at obfuscation time:
;   imm64 5EED5EED0000000N  self-position values (patched to stub_rva + off)
;   imm64 5EED5EED00000002  expected hwid hash (baked)
;   imm32 5EED00NN          IAT slot RVAs / string RVAs / baked numbers
;   E8 6000ED5E             call rel32 -> appended SHA1_CODE (patched per site)
;
; Both stubs run BEFORE the original entry, fail via ExitProcess(1) (clean
; denial, matching the managed lock semantics), and tail-jump to the previous
; entry point. rbx = image base throughout (self-located, never PEB-based, so
; the hwid stub is DLL-safe).
.code

; ---------------------------------------------------------------- hwid ----
; [stack] 0..3F shadow+args, 40..143 guid buf (260), 148..15B digest, 160 size
hwid_stub proc
    push rbx
    sub rsp, 180h
    call next0
next0:
    pop rbx
    mov r10, 5EED5EED00000001h
    sub rbx, r10                          ; rbx = image base

    mov dword ptr [rsp+160h], 104h        ; pcbData = 260
    mov rcx, 0FFFFFFFF80000002h           ; HKEY_LOCAL_MACHINE
    lea rdx, [rbx+5EED0001h]              ; "SOFTWARE\Microsoft\Cryptography"
    lea r8,  [rbx+5EED0002h]              ; "MachineGuid"
    mov r9d, 2                            ; RRF_RT_REG_SZ
    mov qword ptr [rsp+20h], 0
    lea rax, [rsp+40h]
    mov [rsp+28h], rax                    ; pvData
    lea rax, [rsp+160h]
    mov [rsp+30h], rax                    ; pcbData ptr
    call qword ptr [rbx+5EED0003h]        ; RegGetValueA
    test eax, eax
    jnz hwid_ok                           ; guid unreadable -> fail OPEN (documented)
    lea rcx, [rsp+40h]
    mov edx, [rsp+160h]
    dec rdx                               ; strip the terminating NUL
    lea r8, [rsp+148h]
    call sha1_ext                         ; -> patched to appended SHA1_CODE
    mov rax, [rsp+148h]                   ; first 8 digest bytes (LE u64)
    mov r10, 5EED5EED00000002h            ; expected hash
    cmp rax, r10
    je hwid_ok
    mov ecx, 1
    call qword ptr [rbx+5EED0004h]        ; ExitProcess(1)
hwid_ok:
    add rsp, 180h
    pop rbx
    call next1
next1:
    pop rax
    mov r10, 5EED5EED00000003h
    sub rax, r10
    add rax, 5EED0005h                    ; original entry rva
    jmp rax
hwid_stub endp

; ------------------------------------------------------------ license ----
; [stack] 0..3F shadow+args, 40..143 path, 148 SYSTEMTIME, 158 FILETIME,
;         160 read, 168 hProv, 170 hKey, 178 hHash, 180..283 guid,
;         288..29B digest, 2A0..3BF filebuf(288), 3C0..4BF sigrev(256)
lic_stub proc
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 500h
    call next2
next2:
    pop rbx
    mov r10, 5EED5EED00000004h
    sub rbx, r10

    ; ---- path = own module path with the extension replaced by .lic ----
    xor ecx, ecx
    lea rdx, [rsp+40h]
    mov r8d, 104h
    call qword ptr [rbx+5EED0010h]        ; GetModuleFileNameA(NULL, buf, 260)
    test eax, eax
    jz lic_fail
    lea rsi, [rsp+40h]
    mov ecx, eax
    mov r15d, eax                         ; full length
scanb:
    cmp ecx, 0
    je nodot
    mov dl, [rsi+rcx-1]
    cmp dl, '.'
    je gotdot
    cmp dl, 5Ch                           ; backslash: stop, no extension
    je nodot
    dec ecx
    jmp scanb
nodot:
    mov ecx, r15d
    jmp appendext
gotdot:
    dec ecx                               ; [rsi+rcx-1]=='.' means the dot is AT
                                          ; rcx-1: write ".lic" over the dot,
                                          ; not one byte past it (the missing
                                          ; dec produced "<name>..lic" and
                                          ; every license open failed)
appendext:
    lea rsi, [rbx+5EED0033h]              ; ".lic"
    lea rdi, [rsp+40h]
    add rdi, rcx
    mov ecx, 5                            ; ".lic\0"
    rep movsb

    ; ---- open + read ----
    lea rcx, [rsp+40h]
    mov edx, 80000000h                    ; GENERIC_READ
    mov r8d, 1                            ; FILE_SHARE_READ
    xor r9d, r9d
    mov qword ptr [rsp+20h], 3            ; OPEN_EXISTING
    mov qword ptr [rsp+28h], 0
    mov qword ptr [rsp+30h], 0
    call qword ptr [rbx+5EED0011h]        ; CreateFileA
    cmp rax, -1
    je lic_fail                           ; missing license = clean denial
    mov r12, rax
    mov rcx, r12
    lea rdx, [rsp+2A0h]
    mov r8d, 140h                         ; 20 payload + up to 236 sig
    lea r9, [rsp+160h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0012h]        ; ReadFile
    test eax, eax
    jz closefail
    mov rcx, r12
    call qword ptr [rbx+5EED0013h]        ; CloseHandle
    mov eax, [rsp+160h]
    cmp eax, 5EED0020h                    ; 20 + siglen
    jb lic_fail
    cmp dword ptr [rsp+2A0h], 3143494Ch   ; 'LIC1'
    jne lic_fail

    ; ---- expiry (.NET ticks vs local now, 0 = never) ----
    mov r13, [rsp+2A0h+12]
    test r13, r13
    jz no_exp
    lea rcx, [rsp+148h]
    call qword ptr [rbx+5EED0014h]        ; GetLocalTime
    lea rcx, [rsp+148h]
    lea rdx, [rsp+158h]
    call qword ptr [rbx+5EED0015h]        ; SystemTimeToFileTime
    test eax, eax
    jz lic_fail
    mov rax, [rsp+158h]
    mov r10, 504911232000000000           ; ticks 0001-01-01 -> 1601-01-01
    add rax, r10
    cmp rax, r13
    jg lic_fail
no_exp:

    ; ---- machine binding (0 = any; fail-CLOSED when bound + unreadable) ----
    mov r14, [rsp+2A0h+4]
    test r14, r14
    jz no_mach
    mov dword ptr [rsp+160h], 104h
    mov rcx, 0FFFFFFFF80000002h
    lea rdx, [rbx+5EED0030h]
    lea r8,  [rbx+5EED0031h]
    mov r9d, 2
    mov qword ptr [rsp+20h], 0
    lea rax, [rsp+180h]
    mov [rsp+28h], rax
    lea rax, [rsp+160h]
    mov [rsp+30h], rax
    call qword ptr [rbx+5EED0032h]        ; RegGetValueA
    test eax, eax
    jnz lic_fail
    lea rcx, [rsp+180h]
    mov edx, [rsp+160h]
    dec rdx
    lea r8, [rsp+288h]
    call sha1_ext
    mov rax, [rsp+288h]
    cmp rax, r14
    jne lic_fail
no_mach:

    ; ---- RSA-SHA1 signature over the 20 payload bytes ----
    ; CAPI wants the signature little-endian: reverse it into sigrev
    mov ecx, 5EED0021h                    ; siglen
    lea rsi, [rsp+2A0h+20]
    lea rdi, [rsp+3C0h]
    add rsi, rcx
    dec rsi
revloop:
    mov al, [rsi]
    mov [rdi], al
    inc rdi
    dec rsi
    dec ecx
    jnz revloop
    lea rcx, [rsp+168h]
    xor edx, edx
    xor r8d, r8d
    mov r9d, 1                            ; PROV_RSA_FULL
    mov qword ptr [rsp+20h], 0F0000000h   ; CRYPT_VERIFYCONTEXT
    call qword ptr [rbx+5EED0016h]        ; CryptAcquireContextA
    test eax, eax
    jz lic_fail
    mov rcx, [rsp+168h]
    lea rdx, [rbx+5EED0040h]              ; CAPI PUBLICKEYBLOB
    mov r8d, 5EED0041h                    ; blob length
    xor r9d, r9d
    mov qword ptr [rsp+20h], 0
    lea rax, [rsp+170h]
    mov [rsp+28h], rax
    call qword ptr [rbx+5EED0017h]        ; CryptImportKey
    test eax, eax
    jz lic_fail
    mov rcx, [rsp+168h]
    mov edx, 8004h                        ; CALG_SHA1
    xor r8d, r8d
    xor r9d, r9d
    lea rax, [rsp+178h]
    mov [rsp+20h], rax
    call qword ptr [rbx+5EED0018h]        ; CryptCreateHash
    test eax, eax
    jz lic_fail
    mov rcx, [rsp+178h]
    lea rdx, [rsp+2A0h]
    mov r8d, 20
    xor r9d, r9d
    call qword ptr [rbx+5EED0019h]        ; CryptHashData(payload)
    test eax, eax
    jz lic_fail
    mov rcx, [rsp+178h]
    lea rdx, [rsp+3C0h]
    mov r8d, 5EED0021h                    ; siglen
    mov r9, [rsp+170h]
    mov qword ptr [rsp+20h], 0
    mov qword ptr [rsp+28h], 0
    call qword ptr [rbx+5EED001Ah]        ; CryptVerifySignatureA
    test eax, eax
    jz lic_fail
    jmp lic_ok
closefail:
    mov rcx, r12
    call qword ptr [rbx+5EED0013h]
lic_fail:
    mov ecx, 1
    call qword ptr [rbx+5EED001Bh]        ; ExitProcess(1)
lic_ok:
    add rsp, 500h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    call next3
next3:
    pop rax
    mov r10, 5EED5EED00000005h
    sub rax, r10
    add rax, 5EED0050h                    ; original entry rva
    jmp rax
lic_stub endp

; ---------------------------------------------------- serial / password ----
; Console prompt gates (EXE only - callers gate DLLs/GUI away). Both deny
; with ExitProcess(1). ser_stub validates a PAYLOAD-CHECK serial with the
; managed rolling hash (acc = acc*31 + ch, seeded); pwd_stub compares
; SHA1(typed password) against the baked 20-byte digest using the appended
; SHA1_CODE.

; [stack] 0..3F shadow+args, 40..7F line buf(64), 80 written, 84 n
ser_stub proc
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 0A0h
    call sern0
sern0:
    pop rbx
    mov r10, 5EED5EED00000006h
    sub rbx, r10

    mov rcx, -11                          ; STD_OUTPUT_HANDLE
    call qword ptr [rbx+5EED0055h]        ; GetStdHandle
    mov r12, rax
    mov rcx, r12
    lea rdx, [rbx+5EED0072h]              ; "Enter serial: "
    mov r8d, 14
    lea r9, [rsp+80h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0056h]        ; WriteFile
    mov rcx, -10                          ; STD_INPUT_HANDLE
    call qword ptr [rbx+5EED0055h]
    mov r13, rax
    mov rcx, r13
    lea rdx, [rsp+40h]
    mov r8d, 64
    lea r9, [rsp+84h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0057h]        ; ReadFile (line incl CRLF)
    test eax, eax
    jz ser_fail
    ; uppercase in place, find line length (stop at CR/LF)
    mov ecx, [rsp+84h]
    lea rsi, [rsp+40h]
    xor edi, edi
ser_scan:
    cmp edi, ecx
    jae ser_scanned
    mov al, [rsi+rdi]
    cmp al, 0Dh
    je ser_scanned
    cmp al, 0Ah
    je ser_scanned
    cmp al, 'a'
    jb ser_noup
    cmp al, 'z'
    ja ser_noup
    sub al, 20h
    mov [rsi+rdi], al
ser_noup:
    inc edi
    jmp ser_scan
ser_scanned:
    cmp edi, 17
    jne ser_fail
    cmp byte ptr [rsi+8], '-'
    jne ser_fail
    ; rolling hash over the 8 payload chars
    mov eax, 5EED0070h                    ; seed (patched)
    xor ecx, ecx
ser_hash:
    imul eax, eax, 31
    movzx r8d, byte ptr [rsi+rcx]
    add eax, r8d
    inc ecx
    cmp ecx, 8
    jb ser_hash
    mov r14d, eax                         ; computed check
    ; parse the 8 typed hex digits
    xor edx, edx
    xor ecx, ecx
ser_hex:
    movzx eax, byte ptr [rsi+rcx+9]
    sub eax, '0'
    cmp eax, 9
    jbe ser_dig
    sub eax, 7                            ; 'A'..'F'
ser_dig:
    cmp eax, 15
    ja ser_fail
    shl edx, 4
    or edx, eax
    inc ecx
    cmp ecx, 8
    jb ser_hex
    cmp edx, r14d
    jne ser_fail
    jmp ser_ok
ser_fail:
    mov ecx, 1
    call qword ptr [rbx+5EED0058h]        ; ExitProcess(1)
ser_ok:
    add rsp, 0A0h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    call sern1
sern1:
    pop rax
    mov r10, 5EED5EED00000007h
    sub rax, r10
    add rax, 5EED0075h                    ; original entry rva
    jmp rax
ser_stub endp

; [stack] 0..3F shadow+args, 40..BF pwd buf(128), C0 mode, C4 written, C8 n,
;         D0..E3 digest
pwd_stub proc
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub rsp, 100h
    call pwdn0
pwdn0:
    pop rbx
    mov r10, 5EED5EED00000008h
    sub rbx, r10

    mov rcx, -11
    call qword ptr [rbx+5EED0055h]
    mov r12, rax                          ; stdout
    mov rcx, -10
    call qword ptr [rbx+5EED0055h]
    mov r13, rax                          ; stdin
    ; disable echo + line input so the password stays hidden
    mov rcx, r13
    lea rdx, [rsp+0C0h]
    call qword ptr [rbx+5EED0059h]        ; GetConsoleMode
    test eax, eax
    jz pwd_piped                          ; redirected stdin: plain line read (managed
                                          ; Console.Read parity), nothing to restore
    mov rcx, r13
    mov edx, [rsp+0C0h]
    and edx, 0FFFFFFF8h                   ; ~ (ECHO|LINE|PROCESSED)
    call qword ptr [rbx+5EED005Ah]        ; SetConsoleMode
    mov rcx, r12
    lea rdx, [rbx+5EED0073h]              ; "Enter password: "
    mov r8d, 16
    lea r9, [rsp+0C4h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0056h]
    ; read one char at a time until CR (max 128)
    xor edi, edi
pwd_loop:
    mov rcx, r13
    lea rdx, [rsp+40h]
    add rdx, rdi
    mov r8d, 1
    lea r9, [rsp+0C8h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0057h]
    test eax, eax
    jz pwd_fail
    lea rdx, [rsp+40h]
    mov al, [rdx+rdi]                     ; ReadFile already wrote to buf+rdi
    cmp al, 0Dh
    je pwd_done
    inc edi
    cmp edi, 128
    jb pwd_loop
pwd_done:
    ; restore console mode + newline
    mov rcx, r13
    mov edx, [rsp+0C0h]
    call qword ptr [rbx+5EED005Ah]
    mov rcx, r12
    lea rdx, [rbx+5EED0074h]              ; CR LF string
    mov r8d, 2
    lea r9, [rsp+0C4h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0056h]
    jmp pwd_hash
pwd_piped:
    ; prompt still goes to stdout; read PER CHARACTER so a chained gate's
    ; input line stays in the pipe (a single big ReadFile would swallow it)
    mov rcx, r12
    lea rdx, [rbx+5EED0073h]              ; "Enter password: "
    mov r8d, 16
    lea r9, [rsp+0C4h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0056h]
    xor edi, edi
pwd_pl_loop:
    mov rcx, r13
    lea rdx, [rsp+40h]
    add rdx, rdi
    mov r8d, 1
    lea r9, [rsp+0C8h]
    mov qword ptr [rsp+20h], 0
    call qword ptr [rbx+5EED0057h]        ; ReadFile(1)
    test eax, eax
    jz pwd_fail_nm
    cmp dword ptr [rsp+0C8h], 0
    je pwd_fail_nm                        ; EOF
    lea rdx, [rsp+40h]
    mov al, [rdx+rdi]
    cmp al, 0Dh
    je pwd_hash
    cmp al, 0Ah
    je pwd_hash
    inc edi
    cmp edi, 128
    jb pwd_pl_loop
pwd_hash:
    ; digest = SHA1(buf[0..edi])
    lea rcx, [rsp+40h]
    mov edx, edi
    lea r8, [rsp+0D0h]
    call sha1_ext
    ; compare 20 bytes with the baked digest
    lea rsi, [rsp+0D0h]
    lea rdi, [rbx+5EED0076h]              ; baked digest (20 bytes)
    xor ecx, ecx
pwd_cmp:
    mov al, [rsi+rcx]
    cmp al, [rdi+rcx]
    jne pwd_fail
    inc ecx
    cmp ecx, 20
    jb pwd_cmp
    jmp pwd_ok
pwd_fail:
    mov rcx, r13
    mov edx, [rsp+0C0h]
    call qword ptr [rbx+5EED005Ah]        ; restore mode on the way out
    mov ecx, 1
    call qword ptr [rbx+5EED005Bh]        ; ExitProcess(1)
pwd_fail_nm:
    mov ecx, 1
    call qword ptr [rbx+5EED005Bh]
pwd_ok:
    add rsp, 100h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    call pwdn1
pwdn1:
    pop rax
    mov r10, 5EED5EED00000009h
    sub rax, r10
    add rax, 5EED0077h                    ; original entry rva
    jmp rax
pwd_stub endp

; ------------------------------------------------------------- data ----
; each string is preceded by an 8-byte marker the patcher locates it by
data_anchor:
    dq 5EED5EED00000011h
subkey_str db "SOFTWARE\Microsoft\Cryptography", 0
    dq 5EED5EED00000012h
valname_str db "MachineGuid", 0
    dq 5EED5EED00000013h
licext_str db ".lic", 0
    dq 5EED5EED00000014h
blob_region db 280 dup (0A5h)             ; CAPI PUBLICKEYBLOB patched in here
    dq 5EED5EED00000015h
prompt_serial db "Enter serial: ", 0
    dq 5EED5EED00000016h
prompt_password db "Enter password: ", 0
    dq 5EED5EED00000017h
crlf_str db 0Dh, 0Ah, 0
    dq 5EED5EED00000018h
pwd_digest db 20 dup (0A5h)               ; SHA1(password) patched in here

; internal label the call-sentinel refers to (never executed as code)
sha1_ext:
    db 0E8h, 60h, 00h, 0EDh, 5Eh          ; call <rel32 sentinel 5EED0060>
    ret
end
