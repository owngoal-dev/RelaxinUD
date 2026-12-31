#include <mach/mach.h>
#include <sys/types.h>

/*
 * What opainject exits with. None of these is an errno or a Mach code: what those were is in
 * the output. If a signal ends the child on arm64e, the exit code is 128 + the signal.
 */
enum {
    INJECT_BAD_ARGUMENTS = 1,
    INJECT_NO_DYLIB = 2,      /* the dylib cannot be read */
    INJECT_NO_TASK = 3,       /* no task port for the process */
    INJECT_NO_CHILD = 4,      /* arm64e: the child with the PAC keys of the process did not start */
    INJECT_NO_CALL = 5,       /* functions could not be found or called in the process */
    INJECT_DLOPEN_FAILED = 6, /* dlopen in the process failed, for the reason in the output */
};

/* Returns 0 or one of the codes above. */
extern int injectDylibViaRop(task_t task, pid_t pid, const char *dylibPath, vm_address_t allImageInfoAddr);
