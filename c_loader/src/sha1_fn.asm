; sha1_fn - position-independent SHA-1 for the native lock stubs.
; Convention (Windows x64): RCX = message ptr, RDX = length, R8 = out (20 bytes).
; Preserves all non-volatile registers. No external references, no relocs.
;
; Stack frame (after 8 pushes + sub rsp,488; offsets below are from the
; post-sub rsp; do_block sees them +8 because of its return address):
;   +0..319   W[80] message schedule
;   +320..339 h[0..4] running state
;   +344..471 tail buffer (128 bytes: final partial block(s) + padding)
.code
sha1_fn proc
    push rbx
    push rsi
    push rdi
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 488

    mov r12, rcx                ; cur ptr
    mov r13, rdx                ; remaining
    mov r14, r8                 ; out
    mov r15, rdx                ; original length (for the bit count)

    mov dword ptr [rsp+320], 67452301h
    mov dword ptr [rsp+324], 0EFCDAB89h
    mov dword ptr [rsp+328], 98BADCFEh
    mov dword ptr [rsp+332], 10325476h
    mov dword ptr [rsp+336], 0C3D2E1F0h

mainloop:
    cmp r13, 64
    jb tail
    mov rsi, r12
    call do_block
    add r12, 64
    sub r13, 64
    jmp mainloop

tail:
    ; zero the 128-byte tail buffer
    lea rdi, [rsp+344]
    xor eax, eax
    mov ecx, 16
    rep stosq
    ; copy the remaining (<64) message bytes
    mov rsi, r12
    lea rdi, [rsp+344]
    mov rcx, r13
    rep movsb
    ; 0x80 terminator
    mov byte ptr [rsp+r13+344], 80h
    ; 64-bit big-endian bit length: at +56 of the single tail block when the
    ; remainder fits (rem < 56), otherwise at +120 of the SECOND tail block
    mov rax, r15
    shl rax, 3
    bswap rax
    cmp r13, 56
    jae twotail
    mov [rsp+344+56], rax
    lea rsi, [rsp+344]
    jmp finblock
twotail:
    mov [rsp+344+120], rax
    lea rsi, [rsp+344]
    call do_block
    lea rsi, [rsp+344+64]
finblock:
    call do_block

    ; write the digest big-endian
    mov eax, [rsp+320]
    bswap eax
    mov [r14], eax
    mov eax, [rsp+324]
    bswap eax
    mov [r14+4], eax
    mov eax, [rsp+328]
    bswap eax
    mov [r14+8], eax
    mov eax, [rsp+332]
    bswap eax
    mov [r14+12], eax
    mov eax, [rsp+336]
    bswap eax
    mov [r14+16], eax

    add rsp, 488
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rdi
    pop rsi
    pop rbx
    ret
sha1_fn endp

; do_block: process one 64-byte block at RSI. All state in the parent's frame
; (rsp is 8 lower here because of the call - offsets carry +8).
do_block proc
    ; W[0..16): big-endian load
    xor r9d, r9d
wload:
    mov eax, [rsi + r9*4]
    bswap eax
    mov [rsp+8 + r9*4], eax
    inc r9d
    cmp r9d, 16
    jb wload
    ; W[16..80): rol1(W[t-3]^W[t-8]^W[t-14]^W[t-16])
    mov r9d, 16
wexp:
    mov eax, [rsp+8 + r9*4 - 12]
    xor eax, [rsp+8 + r9*4 - 32]
    xor eax, [rsp+8 + r9*4 - 56]
    xor eax, [rsp+8 + r9*4 - 64]
    rol eax, 1
    mov [rsp+8 + r9*4], eax
    inc r9d
    cmp r9d, 80
    jb wexp
    ; a..e = h
    mov eax, [rsp+8+320]
    mov ebx, [rsp+8+324]
    mov ecx, [rsp+8+328]
    mov edx, [rsp+8+332]
    mov ebp, [rsp+8+336]
    xor r9d, r9d
rounds:
    cmp r9d, 20
    jb f1
    cmp r9d, 40
    jb f2
    cmp r9d, 60
    jb f3
    ; f4 = b^c^d
    mov edi, ebx
    xor edi, ecx
    xor edi, edx
    mov r8d, 0CA62C1D6h
    jmp fdone
f1: ; (b&c)|(~b&d) = d ^ (b & (c^d))
    mov edi, ecx
    xor edi, edx
    and edi, ebx
    xor edi, edx
    mov r8d, 05A827999h
    jmp fdone
f2: ; b^c^d
    mov edi, ebx
    xor edi, ecx
    xor edi, edx
    mov r8d, 06ED9EBA1h
    jmp fdone
f3: ; (b&c)|(b&d)|(c&d) = (b&c) | (d & (b|c))
    mov edi, ebx
    or edi, ecx
    and edi, edx
    mov r8d, ebx
    and r8d, ecx
    or edi, r8d
    mov r8d, 08F1BBCDCh
fdone:
    ; temp = rol5(a) + f + e + k + W[t]
    mov r10d, eax
    rol r10d, 5
    add r10d, edi
    add r10d, ebp
    add r10d, r8d
    add r10d, [rsp+8 + r9*4]
    ; e=d; d=c; c=rol30(b); b=a; a=temp
    mov ebp, edx
    mov edx, ecx
    mov ecx, ebx
    rol ecx, 30
    mov ebx, eax
    mov eax, r10d
    inc r9d
    cmp r9d, 80
    jb rounds
    ; h += a..e
    add [rsp+8+320], eax
    add [rsp+8+324], ebx
    add [rsp+8+328], ecx
    add [rsp+8+332], edx
    add [rsp+8+336], ebp
    ret
do_block endp
end
