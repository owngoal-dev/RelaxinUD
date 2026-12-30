//
//  RLXCommand.m
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#import "RLXCommand.h"

#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <unistd.h>

#include <libjailbreak/jbroot.h>
#include <libjailbreak/roothider/common.h>
#include <libjailbreak/util.h>

extern char **environ;

/* Above the standard descriptors, so that the child can move them there. */
static int rlx_open_output_pipe(int descriptors[2]) {
    int original[2];
    if (pipe(original) != 0) {
        return errno;
    }
    int status = 0;
    for (int index = 0; index < 2; index++) {
        descriptors[index] = fcntl(original[index], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
        if (descriptors[index] < 0) {
            status = errno;
        }
        close(original[index]);
    }
    if (status != 0) {
        for (int index = 0; index < 2; index++) {
            if (descriptors[index] >= 0) {
                close(descriptors[index]);
            }
        }
    }
    return status;
}

static NSString *_Nullable rlx_read_output(int descriptor) {
    NSMutableData *data = [NSMutableData data];
    uint8_t buffer[4096];
    for (;;) {
        ssize_t count = read(descriptor, buffer, sizeof(buffer));
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            break;
        }
        [data appendBytes:buffer length:(NSUInteger)count];
    }
    NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    text = [text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    return text.length != 0 ? text : nil;
}

int rlx_run_command(char *const arguments[], NSString **output) {
    if (output) {
        *output = nil;
    }

    int descriptors[2];
    int status = rlx_open_output_pipe(descriptors);
    if (status != 0) {
        return status;
    }

    pid_t pid = -1;
    posix_spawn_file_actions_t actions;
    status = posix_spawn_file_actions_init(&actions);
    if (status == 0) {
        status = posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDOUT_FILENO);
        if (status == 0) {
            status = posix_spawn_file_actions_adddup2(&actions, descriptors[1], STDERR_FILENO);
        }
        if (status == 0) {
            status = exec_cmd_roothide_spawn(&pid, arguments[0], &actions, NULL, arguments, environ);
        }
        posix_spawn_file_actions_destroy(&actions);
    }
    close(descriptors[1]);

    if (status == 0) {
        NSString *text = rlx_read_output(descriptors[0]);
        status = cmd_wait_for_exit(pid);
        if (output) {
            *output = text;
        }
    }
    close(descriptors[0]);
    return status;
}

int rlx_run_icli(NSArray<NSString *> *arguments, NSString **output) {
    const char *path = JBROOT_PATH("/basebin/icli");
    if (!path) {
        return ENOENT;
    }
    char *command[arguments.count + 2];
    command[0] = (char *)path;
    for (NSUInteger index = 0; index < arguments.count; index++) {
        command[index + 1] = (char *)arguments[index].fileSystemRepresentation;
    }
    command[arguments.count + 1] = NULL;
    return rlx_run_command(command, output);
}
