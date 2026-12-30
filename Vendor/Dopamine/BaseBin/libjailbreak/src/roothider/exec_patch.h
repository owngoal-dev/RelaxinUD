//
// Created by Ylarod on 2024/3/15.
//

#ifndef EXEC_PATCH_H
#define EXEC_PATCH_H

#import <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

typedef int (*exec_patch_completion_t)(pid_t pid, bool didExec, uint64_t context);

int spawnExecPatchAdd(int pid, bool resume, exec_patch_completion_t completion, uint64_t context);
int spawnExecPatchDel(int pid);

int execTraceProcess(pid_t pid, uint64_t traced);
int execTraceCancel(pid_t pid, uint64_t detached);

#endif //EXEC_PATCH_H
