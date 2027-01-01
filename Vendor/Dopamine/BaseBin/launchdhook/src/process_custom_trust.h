#ifndef PROCESS_CUSTOM_TRUST_H
#define PROCESS_CUSTOM_TRUST_H

#include <mach/mach.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

// Applies "jb.pmap_cs.custom_trust" to an existing process. Callers that
// reconcile a freshly exec'd child must keep it suspended until this returns.
int process_custom_trust_apply(audit_token_t *processToken);
int process_custom_trust_apply_to_pid(pid_t pid);

// Re-applies the SPTM local-signing trust without touching the PMAP_CS or
// process-flag state. Used when a process is about to remap its executable.
int process_custom_trust_reconcile_sptm(audit_token_t *processToken);

#ifdef __cplusplus
}
#endif

#endif
