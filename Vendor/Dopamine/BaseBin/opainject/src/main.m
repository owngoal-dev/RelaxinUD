#import "dyld.h"
#import "rop_inject.h"

#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#import <errno.h>
#import <limits.h>
#import <mach-o/dyld.h>
#import <mach-o/getsect.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach-o/reloc.h>
#import <mach/mach.h>
#import <sandbox.h>
#import <spawn.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <sys/utsname.h>
#import <sys/wait.h>
#import <unistd.h>

char *resolvePath(char *pathToResolve) {
    if (strlen(pathToResolve) == 0)
        return NULL;
    if (pathToResolve[0] == '/') {
        return strdup(pathToResolve);
    } else {
        char absolutePath[PATH_MAX];
        if (realpath(pathToResolve, absolutePath) == NULL) {
            perror("[resolvePath] realpath");
            return NULL;
        }
        return strdup(absolutePath);
    }
}

#ifdef __arm64e__
extern int posix_spawnattr_set_ptrauth_task_port_np(posix_spawnattr_t *__restrict attr, mach_port_t port);

static int spawnPacChild(int argc, char *argv[]) {
    char **argsToPass = malloc(sizeof(char *) * (argc + 2));
    if (!argsToPass)
        return INJECT_NO_CHILD;
    for (int i = 0; i < argc; i++) {
        argsToPass[i] = argv[i];
    }
    argsToPass[argc] = "pac";
    argsToPass[argc + 1] = NULL;

    pid_t targetPid = atoi(argv[1]);
    mach_port_t task;
    kern_return_t kr = KERN_SUCCESS;
    kr = task_for_pid(mach_task_self(), targetPid, &task);
    if (kr != KERN_SUCCESS) {
        printf("[spawnPacChild] Failed to obtain task port: %d (%s)\n", kr, mach_error_string(kr));
        free(argsToPass);
        return INJECT_NO_TASK;
    }
    printf("[spawnPacChild] Got task port %d for pid %d\n", task, targetPid);

    posix_spawnattr_t attr = NULL;
    int status = posix_spawnattr_init(&attr);
    if (status == 0)
        status = posix_spawnattr_set_ptrauth_task_port_np(&attr, task);
    if (status != 0) {
        printf("[spawnPacChild] Failed to configure PAC task port: %d (%s)\n", status, strerror(status));
        if (attr)
            posix_spawnattr_destroy(&attr);
        mach_port_deallocate(mach_task_self(), task);
        free(argsToPass);
        return INJECT_NO_CHILD;
    }

    uint32_t executablePathSize = 0;
    _NSGetExecutablePath(NULL, &executablePathSize);
    char *executablePath = malloc(executablePathSize);
    if (!executablePath || _NSGetExecutablePath(executablePath, &executablePathSize) != 0) {
        printf("[spawnPacChild] Failed to resolve executable path\n");
        posix_spawnattr_destroy(&attr);
        mach_port_deallocate(mach_task_self(), task);
        free(argsToPass);
        free(executablePath);
        return INJECT_NO_CHILD;
    }

    pid_t pid;
    int rc = posix_spawn(&pid, executablePath, NULL, &attr, argsToPass, NULL);

    posix_spawnattr_destroy(&attr);
    mach_port_deallocate(mach_task_self(), task);
    free(argsToPass);
    free(executablePath);

    if (rc != 0) {
        printf("[spawnPacChild] posix_spawn failed: %d (%s)\n", rc, strerror(rc));
        return INJECT_NO_CHILD;
    }

    int waitStatus = 0;
    while (waitpid(pid, &waitStatus, 0) == -1) {
        if (errno == EINTR)
            continue;
        printf("[spawnPacChild] waitpid failed: %d (%s)\n", errno, strerror(errno));
        return INJECT_NO_CHILD;
    }

    if (WIFEXITED(waitStatus)) {
        int exitStatus = WEXITSTATUS(waitStatus);
        printf("[spawnPacChild] Child exited with status %d\n", exitStatus);
        return exitStatus;
    }
    if (WIFSIGNALED(waitStatus)) {
        int exitStatus = 128 + WTERMSIG(waitStatus);
        printf("[spawnPacChild] Child terminated by signal %d\n", WTERMSIG(waitStatus));
        return exitStatus;
    }
    return INJECT_NO_CHILD;
}
#endif

int main(int argc, char *argv[], char *envp[]) {
    @autoreleasepool {
        setlinebuf(stdout);
        setlinebuf(stderr);
        if (argc < 3 || argc > 4) {
            printf("Usage: opainject <pid> <path/to/dylib>\n");
            return INJECT_BAD_ARGUMENTS;
        }

#ifdef __arm64e__
        char *pacArg = NULL;
        if (argc >= 4) {
            pacArg = argv[3];
        }
        if (!pacArg || (strcmp("pac", pacArg) != 0)) {
            return spawnPacChild(argc, argv);
        }
#endif

        printf("OPAINJECT HERE WE ARE\n");
        printf("RUNNING AS %d\n", getuid());

        pid_t targetPid = atoi(argv[1]);
        kern_return_t kret = 0;
        task_t procTask = MACH_PORT_NULL;
        char *dylibPath = resolvePath(argv[2]);
        if (!dylibPath)
            return INJECT_NO_DYLIB;
        if (access(dylibPath, R_OK) < 0) {
            printf("ERROR: Can't access passed dylib at %s: %s\n", dylibPath, strerror(errno));
            return INJECT_NO_DYLIB;
        }

        // get task port
        kret = task_for_pid(mach_task_self(), targetPid, &procTask);
        if (kret != KERN_SUCCESS) {
            printf("ERROR: task_for_pid failed with error code %d (%s)\n", kret, mach_error_string(kret));
            return INJECT_NO_TASK;
        }
        if (!MACH_PORT_VALID(procTask)) {
            printf("ERROR: Got invalid task port (%d)\n", procTask);
            return INJECT_NO_TASK;
        }

        printf("Got task port %d for pid %d!\n", procTask, targetPid);

        // get aslr slide
        task_dyld_info_data_t dyldInfo;
        uint32_t count = TASK_DYLD_INFO_COUNT;
        task_info(procTask, TASK_DYLD_INFO, (task_info_t)&dyldInfo, &count);

        int injectionStatus = injectDylibViaRop(procTask, targetPid, dylibPath, dyldInfo.all_image_info_addr);

        mach_port_deallocate(mach_task_self(), procTask);

        return injectionStatus;
    }
}
