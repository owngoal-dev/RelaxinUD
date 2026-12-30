#ifndef ROOT_CREDENTIAL_HELPER_H
#define ROOT_CREDENTIAL_HELPER_H

#include <stdint.h>
#include <sys/types.h>

struct root_credential_helper {
    pid_t pid;
    int controlFd;
};

#define ROOT_CREDENTIAL_HELPER_INITIALIZER \
    {                                       \
        .controlFd = -1,                    \
    }

int root_credential_helper_spawn(pid_t callerPid, struct root_credential_helper *helperOut);
int root_credential_helper_set_ruid(struct root_credential_helper *helper, uid_t ruid);
int root_credential_helper_set_euid(struct root_credential_helper *helper, uid_t euid);
int root_credential_helper_fork(struct root_credential_helper *helper, pid_t *childPidOut);
int root_credential_helper_release_parent(struct root_credential_helper *helper);
int root_credential_helper_exit(struct root_credential_helper *helper);
void root_credential_helper_abort(struct root_credential_helper *helper);

#endif
