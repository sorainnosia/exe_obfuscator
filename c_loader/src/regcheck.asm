; regcheck - verify a callee preserves all non-volatile registers.
; Convention: RCX = fn ptr (Windows x64 fn(msg=rcx,len=rdx,out=r8)),
;             RDX = msg, R8 = len, R9 = out buffer.
; Returns RAX = bitmask of clobbered registers (bit0=rbx .. bit7=r15), 0 = all preserved.
.code
regcheck proc
    push rbx
    push rbp
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48h               ; shadow space + saved args (rsp stays 16-aligned: 8 ret + 64 push + 48h = 120)

    mov [rsp+28h], rcx         ; fn
    mov [rsp+30h], rdx         ; msg
    mov [rsp+38h], r8          ; len
    mov [rsp+40h], r9          ; out

    mov rbx, 01111111111111111h
    mov rbp, 02222222222222222h
    mov rsi, 03333333333333333h
    mov rdi, 04444444444444444h
    mov r12, 05555555555555555h
    mov r13, 06666666666666666h
    mov r14, 07777777777777777h
    mov r15, 08888888888888888h

    mov rcx, [rsp+30h]
    mov rdx, [rsp+38h]
    mov r8,  [rsp+40h]
    call qword ptr [rsp+28h]

    xor eax, eax
    mov r10, 01111111111111111h
    cmp rbx, r10
    je c1
    or eax, 1
c1: mov r10, 02222222222222222h
    cmp rbp, r10
    je c2
    or eax, 2
c2: mov r10, 03333333333333333h
    cmp rsi, r10
    je c3
    or eax, 4
c3: mov r10, 04444444444444444h
    cmp rdi, r10
    je c4
    or eax, 8
c4: mov r10, 05555555555555555h
    cmp r12, r10
    je c5
    or eax, 16
c5: mov r10, 06666666666666666h
    cmp r13, r10
    je c6
    or eax, 32
c6: mov r10, 07777777777777777h
    cmp r14, r10
    je c7
    or eax, 64
c7: mov r10, 08888888888888888h
    cmp r15, r10
    je c8
    or eax, 128
c8:
    add rsp, 48h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    ret
regcheck endp
end
