#ifndef ELLEKIT_HOOKD
#define ELLEKIT_HOOKD

#include <stdint.h>

/* 0 exposes the Frida memory API; 1 restores the legacy syscall and thread hooks. */
#ifndef RELAXIN_LEGACY_FRIDA_HOOKS
#define RELAXIN_LEGACY_FRIDA_HOOKS 0
#endif

#if RELAXIN_LEGACY_FRIDA_HOOKS
extern uint32_t shcstash[];
extern uint32_t shcstash_end[];

extern uint32_t hook_trampoline_template[];
extern uint32_t hook_trampoline_template_jmpback[];
extern uint32_t hook_trampoline_template_target[];
extern uint32_t hook_trampoline_template_end[];
#endif

void init_memory_hooks(void);
void init_hookd_external_support(void);
#if RELAXIN_LEGACY_FRIDA_HOOKS
void hookd_intercept_syscall(void);
#endif

#endif
