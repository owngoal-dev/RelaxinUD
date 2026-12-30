
#define SYSCALL_PROLOGUE stp x0, x1, [sp, -16]! %% stp x2, x3, [sp, -16]! %% stp x4, x5, [sp, -16]! %% stp x6, x7, [sp, -16]!
#define SYSCALL_EPILOGUE ldp x6, x7, [sp], 16 %% ldp x4, x5, [sp], 16 %% ldp x2, x3, [sp], 16 %% ldp x0, x1, [sp], 16

#define DEF_SYSCALL(name, num)  .global _##name %% _##name: %% SYSCALL_PROLOGUE %% mov x16, num %% svc #0x80 %% mov x16, x0 %% SYSCALL_EPILOGUE %% bcc name##_end %% cmp x16, #4 %% beq _##name %% mov x16, #-1 %% name##_end: %% mov x0, x16 %% ret
#define DEF_MACHTRAP(name, num) .global _##name %% _##name: %% mov x16, #-num %% svc #0x80 %% ret

DEF_SYSCALL(wait4_inline, 7)
DEF_SYSCALL(getpid_svc_inline, 20)
DEF_MACHTRAP(mach_msg2_trap_inline, 47)

.global _inline_spin_lock
_inline_spin_lock:
	mov w1, #1
1:
	ldaxr w2, [x0]
	cbnz w2, 2f
	stxr w3, w1, [x0]
	cbnz w3, 1b
	ret
2:
	clrex
3:
	ldar w2, [x0]
	cbnz w2, 3b
	b 1b

.global _inline_spin_unlock
_inline_spin_unlock:
	stlr wzr, [x0]
	ret

.global _memcpy_inline
_memcpy_inline:
	mov x3, x0
	cbz x2, 2f
1:
	ldrb w4, [x1], #1
	strb w4, [x3], #1
	subs x2, x2, #1
	b.ne 1b
2:
	ret
