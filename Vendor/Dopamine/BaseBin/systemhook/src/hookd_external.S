#if RELAXIN_LEGACY_FRIDA_HOOKS
.global _hookd_intercept_syscall
_hookd_intercept_syscall:
	cmp x16, 0xFFFFFFFFFFFFFFF2
	b.ne _hookd_intercept_syscall_not_vm_protect
	b _mach_vm_protect_fixed
_hookd_intercept_syscall_not_vm_protect:
	svc 0x80
	ret

.global _hook_trampoline_template
.global _hook_trampoline_template_jmpback
.global _hook_trampoline_template_target
.global _hook_trampoline_template_end
_hook_trampoline_template:
	stp x29, x30, [sp, #-0x10]!
	ldr x17, _hook_trampoline_template_target
	blr x17
	ldp x29, x30, [sp], 0x10
_hook_trampoline_template_jmpback:
	nop // b <orig>
	nop // Keep each copied target naturally aligned.
_hook_trampoline_template_target:
	.quad 0
_hook_trampoline_template_end:
#endif
