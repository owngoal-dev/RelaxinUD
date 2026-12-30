#ifndef JAILBREAKD_H
#define JAILBREAKD_H

#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

typedef enum {
#if DEBUG
    JBD_MSG_TEST_CALL = 101,
#endif
    JBD_MSG_SPAWN_PATCH_CHILD = 1001,
    JBD_MSG_SPAWN_EXEC_START = 1002,
    JBD_MSG_SPAWN_EXEC_CANCEL = 1003,
    JBD_MSG_EXEC_TRACE_START = 1004,
    JBD_MSG_EXEC_TRACE_CANCEL = 1005,
    JBD_MSG_SPINLOCK_FIX_ONLY = 1006,
    JBD_MSG_IOREGISTRY_SNAPSHOT = 1007,
    JBD_MSG_TXM_EXEC_TRUST_BEGIN = 1101,
    JBD_MSG_TXM_EXEC_TRUST_END = 1102,
} JBD_MESSAGE_ID;

#if DEBUG
typedef enum {
    JBD_TEST_ACTION_SIGNAL_ABORT = 1,
    JBD_TEST_ACTION_MACH_BAD_ACCESS = 2,
    JBD_TEST_ACTION_MACH_BREAKPOINT = 3,
    JBD_TEST_ACTION_MACH_BAD_INSTRUCTION = 4,
    JBD_TEST_ACTION_OBJC_EXCEPTION = 5,
} JBD_TEST_ACTION;
#endif

int initJailbreakd(bool firstLoad);

mach_port_t jailbreakdClientPort(void);
mach_port_t jailbreakdServerPort(void);

#if DEBUG
int jbdTestCall(JBD_TEST_ACTION action);
#endif

int jbdSpawnPatchChild(int pid, bool resume);
int jbdSpawnPrepare(const char *path,
                    const posix_spawnattr_t *attributes,
                    bool usesSPTM,
                    bool setExec,
                    bool resume,
                    uint64_t *trustRequestIDOut);
int jbdSpawnComplete(bool setExec, uint64_t trustRequestID, int spawnResult, pid_t spawnedPID, bool resume);
int jbdExecTraceStart(const char *execfile, bool *traced);
int jbdExecTraceCancel(const char *execfile, bool *detached);
int jbdSpinlockFixOnly(int pid, bool resume);
int jbdIORegistrySnapshot(char *stageOut, size_t stageCapacity);

#endif // JAILBREAKD_H
