#ifndef JBDOMAIN_SYSTEMWIDE_H
#define JBDOMAIN_SYSTEMWIDE_H

#include <mach/mach.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct siginfo;

int systemwide_process_checkin(audit_token_t *processToken,
                               char **rootPathOut,
                               char **bootUUIDOut,
                               char **sandboxExtensionsOut,
                               bool *fullyDebuggedOut,
                               bool *usesSPTMOut);
int systemwide_trust_file(audit_token_t *processToken, int rfd, struct siginfo *siginfo, size_t siginfoSize);
int systemwide_fork_fix_prepare(audit_token_t *parentToken);
int systemwide_fork_fix_restore(audit_token_t *parentToken);
int systemwide_fork_fix(audit_token_t *parentToken, uint64_t childPid);

#ifdef __cplusplus
}
#endif

#endif
