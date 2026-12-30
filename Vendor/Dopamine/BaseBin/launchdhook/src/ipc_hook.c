#include <sandbox.h>
#include <substrate.h>

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/roothider.h>

int (*sandbox_check_by_audit_token_orig)(audit_token_t auditToken, const char *operation, int filterType, ...);

int sandbox_check_by_audit_token_hook(audit_token_t auditToken, const char *operation, int filterType, ...) {
    va_list arguments;
    va_start(arguments, filterType);
    const char *name = va_arg(arguments, const char *);
    const void *argument2 = va_arg(arguments, void *);
    const void *argument3 = va_arg(arguments, void *);
    const void *argument4 = va_arg(arguments, void *);
    const void *argument5 = va_arg(arguments, void *);
    const void *argument6 = va_arg(arguments, void *);
    const void *argument7 = va_arg(arguments, void *);
    const void *argument8 = va_arg(arguments, void *);
    const void *argument9 = va_arg(arguments, void *);
    const void *argument10 = va_arg(arguments, void *);
    va_end(arguments);
    if (name && operation && strcmp(operation, "mach-lookup") == 0
        && (strncmp(name, "cy:", 3) == 0 || strncmp(name, "lh:", 3) == 0) && !isBlacklistedToken(&auditToken)) {
        return 0;
    }

    return sandbox_check_by_audit_token_orig(auditToken,
                                             operation,
                                             filterType,
                                             name,
                                             argument2,
                                             argument3,
                                             argument4,
                                             argument5,
                                             argument6,
                                             argument7,
                                             argument8,
                                             argument9,
                                             argument10);
}

void init_ipc_hooks(void) {
    MSHookFunction(&sandbox_check_by_audit_token,
                   (void *)sandbox_check_by_audit_token_hook,
                   (void **)&sandbox_check_by_audit_token_orig);
}
