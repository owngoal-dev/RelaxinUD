//
// Created by Ylarod on 2024/3/15.
//

#import <Foundation/Foundation.h>
#include <sys/event.h>

#include "../libjailbreak.h"
#include "../log.h"
#include "common.h"
#include "exec_patch.h"

int gExecPatchKqueue = -1;
dispatch_queue_t gExecPatchDataQueue = nil;
NSMutableDictionary *gExecPatchRecords = nil;

@interface ExecPatchRecord : NSObject
@property(nonatomic) bool resume;
@property(nonatomic) exec_patch_completion_t completion;
@property(nonatomic) uint64_t context;
@end

@implementation ExecPatchRecord
@end

void exec_patch_event_handler(int kqueueDescriptor) {
    while (true) {
        struct kevent event = {0};
        int result = kevent(kqueueDescriptor, NULL, 0, &event, 1, NULL);
        assert(result == 1);
        assert(event.filter == EVFILT_PROC);

        pid_t pid = (pid_t)event.ident;

        __block ExecPatchRecord *record;
        dispatch_sync(gExecPatchDataQueue, ^{
            record = gExecPatchRecords[@(pid)];
            if (record)
                [gExecPatchRecords removeObjectForKey:@(pid)];
        });

        if (!record) {
            JBLogError("[execPatch] no record for process: %d", pid);
            continue;
        }

        bool didExec = (event.fflags & NOTE_EXEC) != 0;
        int status = 0;
        if (didExec) {
            status = roothide_patch_proc(pid);
            if (status != 0)
                JBLogError("[execPatch] failed to patch for process: %d", pid);
        }
        if (record.completion) {
            int completionStatus = record.completion(pid, didExec, record.context);
            if (status == 0)
                status = completionStatus;
        }
        if (didExec) {
            if (status == 0) {
                if (record.resume)
                    kill(pid, SIGCONT);
            } else {
                kill(pid, SIGQUIT); // Core dump.
                kill(pid, SIGKILL);
            }
        }
    }
}

void init_exec_patch() {
    static dispatch_queue_t queue;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        gExecPatchRecords = [[NSMutableDictionary alloc] init];
        gExecPatchDataQueue = dispatch_queue_create("roothide.execpatch.data-queue", DISPATCH_QUEUE_SERIAL);

        gExecPatchKqueue = kqueue();
        assert(gExecPatchKqueue != -1);

        queue = dispatch_queue_create("roothide.execpatch.event-queue", DISPATCH_QUEUE_SERIAL);
        dispatch_async(queue, ^{
            exec_patch_event_handler(gExecPatchKqueue);
        });
    });
}

int spawnExecPatchAdd(int pid, bool resume, exec_patch_completion_t completion, uint64_t context) {
    init_exec_patch();

    ExecPatchRecord *record = [[ExecPatchRecord alloc] init];
    record.resume = resume;
    record.completion = completion;
    record.context = context;

    __block bool stored = false;
    dispatch_sync(gExecPatchDataQueue, ^{
        if (!gExecPatchRecords[@(pid)]) {
            gExecPatchRecords[@(pid)] = record;
            stored = true;
        }
    });
    if (!stored) {
        JBLogError("[spawnExecPatchAdd] already has record for process: %d", pid);
        errno = EALREADY;
        return -1;
    }

    struct kevent eventRegistration;
    EV_SET(&eventRegistration, pid, EVFILT_PROC, EV_ADD | EV_ENABLE | EV_ONESHOT, NOTE_EXEC | NOTE_EXIT, 0, NULL);
    if (kevent(gExecPatchKqueue, &eventRegistration, 1, NULL, 0, NULL) == -1) {
        int error = errno;
        dispatch_sync(gExecPatchDataQueue, ^{
            [gExecPatchRecords removeObjectForKey:@(pid)];
        });
        if (error != ESRCH)
            JBLogError("add kevent failed for pid: %d", pid);
        errno = error;
        return -1;
    }
    return 0;
}

int spawnExecPatchDel(int pid) {
    init_exec_patch();

    struct kevent eventRegistration;
    EV_SET(&eventRegistration, pid, EVFILT_PROC, EV_DELETE, 0, 0, NULL);
    if (kevent(gExecPatchKqueue, &eventRegistration, 1, NULL, 0, NULL) == -1) {
        JBLogError("delete kevent failed for pid: %d", pid);
        return -1;
    }

    __block int result = -1;

    // Synchronous deletion.
    dispatch_sync(gExecPatchDataQueue, ^{
        if ([gExecPatchRecords objectForKey:@(pid)] != nil) {
            [gExecPatchRecords removeObjectForKey:@(pid)];
            result = 0;
        } else {
            JBLogError("[spawnExecPatchDel] no record for process: %d", pid);
        }
    });

    return result;
}
