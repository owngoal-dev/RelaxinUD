#include <assert.h>
#include <bsm/libbsm.h>
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/param.h>
#include <unistd.h>
#include <xpc/xpc.h>

#include "../libjailbreak.h"
#include "../log.h"
#include "common.h"
#include "jailbreakd.h"

int posix_spawnattr_setspecialport_np(posix_spawnattr_t *attr, mach_port_t new_port, int which);
int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t *__restrict attr,
                                            mach_port_t portarray[],
                                            uint32_t count);

static bool gFirstLoad = false;
static bool gJailbreakdInitialized = false;
mach_port_t gJailbreakdPort = MACH_PORT_NULL;

#define JAILBREAKD_CLIENT_PORT_FAST_GET

int register_server_port() {
    assert(getpid() == 1);

    // Deallocate the previous port if it exists.
    if (MACH_PORT_VALID(gJailbreakdPort)) {
        mach_port_deallocate(mach_task_self(), gJailbreakdPort);
        gJailbreakdPort = MACH_PORT_NULL;
    }

    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &gJailbreakdPort);
    mach_port_insert_right(mach_task_self(), gJailbreakdPort, gJailbreakdPort, MACH_MSG_TYPE_MAKE_SEND);

#ifdef JAILBREAKD_CLIENT_PORT_FAST_GET
    mach_port_t hostPort = mach_host_self();
    kern_return_t status = host_set_special_port(hostPort, HOST_LAUNCHCTL_PORT, gJailbreakdPort);
    mach_port_deallocate(mach_task_self(), hostPort);
#endif

    return status == KERN_SUCCESS ? 0 : -1;
}

#ifdef JAILBREAKD_CLIENT_PORT_FAST_GET
mach_port_t jailbreakd_client_port_fast_get() {
    mach_port_t port = MACH_PORT_NULL;
    mach_port_t hostPort = mach_host_self();
    kern_return_t status = host_get_special_port(hostPort, HOST_LOCAL_NODE, HOST_LAUNCHCTL_PORT, &port);
    mach_port_deallocate(mach_task_self(), hostPort);
    if (status != KERN_SUCCESS)
        return MACH_PORT_NULL;
    return port;
}
#endif

static void set_jailbreakd_process(pid_t pid) {
    // Reclaim the previous jailbreakd zombie process.
    const char *pidEnvironmentValue = getenv("JAILBREAKD_PID");
    if (pidEnvironmentValue) {
        pid_t oldPID = atoi(pidEnvironmentValue);
        if (oldPID != pid) {
            waitpid(oldPID, NULL, 0);
            unsetenv("JAILBREAKD_PID");
        }
    }

    char pidBuffer[32];
    snprintf(pidBuffer, sizeof(pidBuffer), "%d", pid);
    setenv("JAILBREAKD_PID", pidBuffer, 1);
}

int spawn_jailbreakd() {
    assert(getpid() == 1);

    static mach_port_t bootstrapPort = MACH_PORT_NULL;

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &bootstrapPort);
        mach_port_insert_right(mach_task_self(), bootstrapPort, bootstrapPort, MACH_MSG_TYPE_MAKE_SEND);
        static dispatch_source_t source; // Retain the dispatch source.
        source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV,
                                        (uintptr_t)bootstrapPort,
                                        0,
                                        dispatch_get_global_queue(0, 0));
        dispatch_source_set_event_handler(source, ^{
            xpc_object_t message = NULL;
            int error = xpc_pipe_receive(bootstrapPort, &message);
            if (error == 0) {
                abort(); // The XPC hook should handle jbclient messages; execution should never reach here.
                // jbserver_received_xpc_message(&gGlobalServer, message);
                xpc_release(message);
            }
        });
        dispatch_resume(source);
    });

    pid_t pid;
    posix_spawnattr_t attributes = NULL;
    posix_spawnattr_init(&attributes);
    posix_spawnattr_set_registered_ports_np(&attributes,
                                            (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, bootstrapPort},
                                            3);
    int result = posix_spawn(&pid,
                             JBROOT_PATH("/basebin/jailbreakd"),
                             NULL,
                             &attributes,
                             (char *[]){"jailbreakd", NULL},
                             gFirstLoad ? NULL : ((char *[]){"RESPAWN_REQUIRED=1", NULL}));
    posix_spawnattr_destroy(&attributes);

    if (result != 0) {
        JBLogError("posix_spawn jailbreakd failed: %d", result);
        return result;
    }

    // Do not wait for jailbreakd to initialize because opainject will suspend all other threads.

    set_jailbreakd_process(pid);

    return 0;
}

int initJailbreakd(bool firstLoad) {
    assert(getpid() == 1);

    assert(gJailbreakdInitialized == false);

    gFirstLoad = firstLoad;

    if (register_server_port() != 0) {
        JBLogError("register_server_port failed");
        return -1;
    }

    gJailbreakdInitialized = true;

    return spawn_jailbreakd();
}

mach_port_t reactivate_jailbreakd_port() {
    // Restarting jailbreakd may cause it to lose its previous internal state, so only do this during development.
#if !DEBUG
    //launchd_panic("jailbreakd crashed");
    abort();
#endif

    assert(getpid() == 1);

    // Prevent jailbreakdClientPort from running before initJailbreakd.
    assert(gJailbreakdInitialized);

    mach_port_t port = MACH_PORT_NULL;

    static pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&mutex);

    // Check whether another thread reactivated the port while the mutex was acquired.

    kern_return_t status = mach_port_mod_refs(mach_task_self(), gJailbreakdPort, MACH_PORT_RIGHT_SEND, 1);
    if (status == KERN_SUCCESS) {
        port = gJailbreakdPort;
    } else {
        // Make jailbreakd crashes perceptible.
        sleep(5);

        // Register the server port before spawning jailbreakd.
        if (register_server_port() == 0) {
            // Acquire the send right first.
            status = mach_port_mod_refs(mach_task_self(), gJailbreakdPort, MACH_PORT_RIGHT_SEND, 1);
            if (status == KERN_SUCCESS) {
                port = gJailbreakdPort;

                // Try to restart jailbreakd
                if (spawn_jailbreakd() != 0) {
                    JBLogError("spawn_jailbreakd failed");
                }
            } else {
                JBLogError("jailbreakdClientPort failed");
            }
        } else {
            JBLogError("register_server_port failed");
        }
    }

    pthread_mutex_unlock(&mutex);

    return port;
}

mach_port_t jailbreakdServerPort() {
    assert(getpid() == 1);

    return gJailbreakdPort;
}

mach_port_t jailbreakdClientPort() {
    mach_port_t port = MACH_PORT_NULL;

    if (getpid() == 1) {
        kern_return_t status = mach_port_mod_refs(mach_task_self(), gJailbreakdPort, MACH_PORT_RIGHT_SEND, 1);
        if (status == KERN_SUCCESS) {
            port = gJailbreakdPort;
        } else {
            JBLogError("jailbreakd port dead: %x,%s port=%x", status, mach_error_string(status), gJailbreakdPort);
            port = reactivate_jailbreakd_port();
        }
    } else {

#ifdef JAILBREAKD_CLIENT_PORT_FAST_GET
        port = jailbreakd_client_port_fast_get();
        if (!MACH_PORT_VALID(port)) {
#endif

            port = jbclient_jailbreakd_lookup();
            if (!MACH_PORT_VALID(port)) {
                JBLogError("jailbreakd client port lookup failed source=fast-and-fallback");
            }

#ifdef JAILBREAKD_CLIENT_PORT_FAST_GET
        }
#endif
    }

    return port;
}

xpc_object_t jailbreakd_xpc_request(xpc_object_t message) {
    mach_port_t port = jailbreakdClientPort();
    if (!MACH_PORT_VALID(port))
        return NULL;

    xpc_object_t reply = NULL;
    xpc_object_t pipe = xpc_pipe_create_from_port(port, 0);
    if (pipe) {
        int error = xpc_pipe_routine(pipe, message, &reply);
        if (error != 0) {
            JBLogError("jailbreakd request failed domain=%llu action=%llu status=%d error=%s",
                       xpc_dictionary_get_uint64(message, "jb-domain"),
                       xpc_dictionary_get_uint64(message, "action"),
                       error,
                       xpc_strerror(error));
            if (reply)
                xpc_release(reply);
            reply = NULL;
        };
    } else {
        JBLogError("xpc_pipe_create_from_port failed");
    }

    mach_port_deallocate(mach_task_self(), port);

    xpc_release(pipe);
    return reply;
}

#if DEBUG
int jbdTestCall(JBD_TEST_ACTION action) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_TEST_CALL);
    xpc_dictionary_set_int64(message, "value", action);

    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);

    if (!reply)
        return -100;

    int result = xpc_dictionary_get_int64(reply, "result");
    xpc_release(reply);
    return result;
}
#endif

int jbdIORegistrySnapshot(char *stageOut, size_t stageCapacity) {
    if (stageOut && stageCapacity)
        stageOut[0] = '\0';
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_IOREGISTRY_SNAPSHOT);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    if (!reply) {
        if (stageOut && stageCapacity)
            strlcpy(stageOut, "transport", stageCapacity);
        return EPIPE;
    }
    int result = EPROTO;
    const char *stage = NULL;
    bool validReply = false;
    if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
        xpc_object_t resultValue = xpc_dictionary_get_value(reply, "result");
        stage = xpc_dictionary_get_string(reply, "stage");
        if (resultValue && xpc_get_type(resultValue) == XPC_TYPE_INT64 && stage && stage[0]) {
            result = (int)xpc_dictionary_get_int64(reply, "result");
            validReply = true;
        }
    }
    if (stageOut && stageCapacity)
        strlcpy(stageOut, validReply ? stage : "protocol", stageCapacity);
    xpc_release(reply);
    return result;
}

int jbdSpawnPatchChild(int pid, bool resume) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_SPAWN_PATCH_CHILD);
    xpc_dictionary_set_int64(message, "pid", pid);
    xpc_dictionary_set_bool(message, "resume", resume);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    int64_t result = -1;
    if (reply) {
        result = xpc_dictionary_get_int64(reply, "result");
        xpc_release(reply);
    }
    return result;
}

int jbdSpinlockFixOnly(int pid, bool resume) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_SPINLOCK_FIX_ONLY);
    xpc_dictionary_set_int64(message, "pid", pid);
    xpc_dictionary_set_bool(message, "resume", resume);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    int64_t result = -1;
    if (reply) {
        result = xpc_dictionary_get_int64(reply, "result");
        xpc_release(reply);
    }
    return result;
}

static int jbd_txm_exec_trust_begin(const char *path, const posix_spawnattr_t *attributes, uint64_t *requestIDOut) {
    if (!path || !requestIDOut)
        return EINVAL;
    *requestIDOut = 0;

    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_TXM_EXEC_TRUST_BEGIN);
    xpc_dictionary_set_string(message, "execfile", path);
    cpu_type_t preferredTypes[4] = {0};
    cpu_subtype_t preferredSubtypes[4] = {0};
    size_t preferredCount = 0;
    int status = posix_spawnattr_getarchpref_np(attributes, 4, preferredTypes, preferredSubtypes, &preferredCount);
    if (status != 0 || preferredCount > 4) {
        xpc_release(message);
        return status != 0 ? status : EINVAL;
    }
    xpc_dictionary_set_data(message, "preferred-types", preferredTypes, preferredCount * sizeof(*preferredTypes));
    xpc_dictionary_set_data(message,
                            "preferred-subtypes",
                            preferredSubtypes,
                            preferredCount * sizeof(*preferredSubtypes));
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    if (!reply)
        return EPIPE;

    int result = (int)xpc_dictionary_get_int64(reply, "result");
    if (result == 0)
        *requestIDOut = xpc_dictionary_get_uint64(reply, "request-id");
    xpc_release(reply);
    return result;
}

static int jbd_txm_exec_trust_end(uint64_t requestID, pid_t spawnedPID) {
    if (requestID == 0)
        return 0;
    if (spawnedPID < 0)
        return EINVAL;

    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_TXM_EXEC_TRUST_END);
    xpc_dictionary_set_uint64(message, "request-id", requestID);
    xpc_dictionary_set_int64(message, "spawned-pid", spawnedPID);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    if (!reply)
        return EPIPE;

    int result = (int)xpc_dictionary_get_int64(reply, "result");
    xpc_release(reply);
    return result;
}

static int jbd_spawn_exec_start(bool resume, uint64_t trustRequestID) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_SPAWN_EXEC_START);
    xpc_dictionary_set_bool(message, "resume", resume);
    xpc_dictionary_set_uint64(message, "request-id", trustRequestID);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    int64_t result = -1;
    if (reply) {
        result = xpc_dictionary_get_int64(reply, "result");
        xpc_release(reply);
    }
    return result;
}

static int jbd_spawn_exec_cancel(void) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_SPAWN_EXEC_CANCEL);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);
    int64_t result = -1;
    if (reply) {
        result = xpc_dictionary_get_int64(reply, "result");
        xpc_release(reply);
    }
    return result;
}

int jbdSpawnPrepare(const char *path,
                    const posix_spawnattr_t *attributes,
                    bool usesSPTM,
                    bool setExec,
                    bool resume,
                    uint64_t *trustRequestIDOut) {
    *trustRequestIDOut = 0;
    if (usesSPTM) {
        int status = jbd_txm_exec_trust_begin(path, attributes, trustRequestIDOut);
        if (status != 0)
            return 201;
    }
    if (!setExec || jbd_spawn_exec_start(resume, *trustRequestIDOut) == 0)
        return 0;

    jbd_txm_exec_trust_end(*trustRequestIDOut, 0);
    *trustRequestIDOut = 0;
    return 202;
}

int jbdSpawnComplete(bool setExec, uint64_t trustRequestID, int spawnResult, pid_t spawnedPID, bool resume) {
    if (setExec) {
        jbd_spawn_exec_cancel();
        jbd_txm_exec_trust_end(trustRequestID, 0);
        return spawnResult;
    }

    pid_t targetPID = spawnResult == 0 && spawnedPID > 0 ? spawnedPID : 0;
    if (jbd_txm_exec_trust_end(trustRequestID, targetPID) != 0) {
        if (targetPID > 0) {
            kill(targetPID, SIGQUIT);
            kill(targetPID, SIGKILL);
        }
        return 203;
    }
    if (targetPID > 0 && jbdSpawnPatchChild(targetPID, resume) != 0) {
        JBLogError("Failed to patch spawned process: %d", targetPID);
        kill(targetPID, SIGQUIT);
        kill(targetPID, SIGKILL);
        return 204;
    }
    return spawnResult;
}

int jbdExecTraceStart(const char *execfile, bool *traced) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_EXEC_TRACE_START);

    xpc_dictionary_set_string(message, "execfile", execfile);
    xpc_dictionary_set_uint64(message, "traced", (uint64_t)(void *)traced);

    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);

    if (!reply)
        return -100;

    int result = xpc_dictionary_get_int64(reply, "result");
    xpc_release(reply);
    return result;
}

int jbdExecTraceCancel(const char *execfile, bool *detached) {
    xpc_object_t message = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(message, "id", JBD_MSG_EXEC_TRACE_CANCEL);

    xpc_dictionary_set_string(message, "execfile", execfile);
    xpc_dictionary_set_uint64(message, "detached", (uint64_t)(void *)detached);
    xpc_object_t reply = jailbreakd_xpc_request(message);
    xpc_release(message);

    if (!reply)
        return -100;

    int result = xpc_dictionary_get_int64(reply, "result");
    xpc_release(reply);
    return result;
}
