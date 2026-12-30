#ifndef LIBJAILBREAK_CREDENTIAL_ESCROW_H
#define LIBJAILBREAK_CREDENTIAL_ESCROW_H

#include <stdint.h>
#include <sys/types.h>

#define JB_CREDENTIAL_ESCROW_MAGIC 0x4352454445534352ULL
#define JB_CREDENTIAL_ESCROW_ARGUMENT "__RELAXIN_CREDENTIAL_ESCROW_V2__"

enum {
    JB_CREDENTIAL_ESCROW_ARG_MARKER = 1,
    JB_CREDENTIAL_ESCROW_ARG_CONTROL_FD,
    JB_CREDENTIAL_ESCROW_ARG_CALLER_PID,
    JB_CREDENTIAL_ESCROW_FIXED_ARGC,
};

enum jb_credential_escrow_command {
    JB_CREDENTIAL_ESCROW_FORK = 1,
    JB_CREDENTIAL_ESCROW_RELEASE_PARENT,
    JB_CREDENTIAL_ESCROW_SET_EUID,
    JB_CREDENTIAL_ESCROW_EXIT,
    JB_CREDENTIAL_ESCROW_SET_RUID,
};

struct jb_credential_escrow_message {
    uint64_t magic;
    int32_t status;
    int32_t command;
    pid_t parentPid;
    pid_t childPid;
    uint64_t value;
};

#endif
