#ifndef TXM_EXEC_TRUST_H
#define TXM_EXEC_TRUST_H

#include <libjailbreak/signatures.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

int txm_exec_trust_begin(pid_t ownerPID,
                         int ownerPIDVersion,
                         const char *path,
                         const preferredArchInfo *preferredArch,
                         uint64_t *requestIDOut);
int txm_exec_trust_end(pid_t ownerPID, int ownerPIDVersion, uint64_t requestID, pid_t spawnedPID);
int txm_exec_trust_complete_exec(pid_t ownerPID, bool didExec, uint64_t requestID);

#endif /* TXM_EXEC_TRUST_H */
