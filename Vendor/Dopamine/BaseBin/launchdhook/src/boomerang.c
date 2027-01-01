#include <libjailbreak/jbserver.h>
#include <libjailbreak/jbserver_boomerang.h>
#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/roothider.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

#define BOOMERANG_WAIT_SECONDS 60

int posix_spawnattr_set_registered_ports_np(posix_spawnattr_t *__restrict attr,
                                            mach_port_t portarray[],
                                            uint32_t count);

// The new launchd starts suspended and only boomerang lets it run. Without boomerang the device would hang without a
// message, so end with a panic that says why.
static void wait_for_boomerang(dispatch_semaphore_t boomerangDone, pid_t boomerangPid) {
    for (int second = 0; second < BOOMERANG_WAIT_SECONDS; second++) {
        if (dispatch_semaphore_wait(boomerangDone, dispatch_time(DISPATCH_TIME_NOW, NSEC_PER_SEC)) == 0)
            return;

        int boomerangStatus = 0;
        if (waitpid(boomerangPid, &boomerangStatus, WNOHANG) == boomerangPid) {
            launchd_panic("Relaxin: boomerang ended before it took over the primitives (status 0x%x).",
                          boomerangStatus);
            return;
        }
    }
    launchd_panic("Relaxin: boomerang did not take over the primitives within %d seconds.", BOOMERANG_WAIT_SECONDS);
}

void boomerang_stash_primitives() {
    dispatch_semaphore_t boomerangDone = dispatch_semaphore_create(0);

    mach_port_t serverPort = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);

    // Small server provided to boomerang to obtain exploit primitives.
    dispatch_source_t serverSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV,
                                                            (uintptr_t)serverPort,
                                                            0,
                                                            dispatch_get_main_queue());
    dispatch_source_set_event_handler(serverSource, ^{
        xpc_object_t messageDictionary = NULL;
        if (!xpc_pipe_receive(serverPort, &messageDictionary)) {
            if (jbserver_received_boomerang_xpc_message(&gBoomerangServer, messageDictionary) == JBS_BOOMERANG_DONE) {
                dispatch_semaphore_signal(boomerangDone);
            }
            xpc_release(messageDictionary);
        }
    });
    dispatch_resume(serverSource);

    // Spawn boomerang process
    pid_t boomerangPid = 0;
    posix_spawnattr_t attr = NULL;
    posix_spawnattr_init(&attr);
    posix_spawnattr_set_registered_ports_np(&attr, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3);
    const char *boomerangPath = JBROOT_PATH("/basebin/boomerang");
    int spawnStatus = posix_spawn(&boomerangPid, boomerangPath, NULL, &attr, NULL, NULL);
    posix_spawnattr_destroy(&attr);
    if (spawnStatus != 0) {
        launchd_panic("Relaxin: boomerang could not be started (error %d).", spawnStatus);
        return;
    }

    // Wait for boomerang to retrieve the primitives from launchd (handled in server above)
    wait_for_boomerang(boomerangDone, boomerangPid);
    dispatch_source_cancel(serverSource);
    mach_port_deallocate(mach_task_self(), serverPort);

    // Stash the boomerang PID in the environment so waitpid can use it later.
    char pidBuffer[10];
    snprintf(pidBuffer, sizeof(pidBuffer), "%d", boomerangPid);
    setenv("BOOMERANG_PID", pidBuffer, 1);
}

int boomerang_recover_primitives(bool firstRetrieval) {
    // Mach port to boomerang should be stored in our registeredPorts[2]
    // Use it to recover primitives, afterwards replace it with MACH_PORT_NULL to make launchd happy
    mach_port_t *registeredPorts;
    mach_msg_type_number_t registeredPortsCount = 0;
    if (mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount) != 0 || registeredPortsCount < 3)
        return -1;
    mach_port_t boomerangPort = registeredPorts[2];
    if (boomerangPort == MACH_PORT_NULL)
        return -2;
    jbclient_xpc_set_custom_port(boomerangPort);
    registeredPorts[2] = MACH_PORT_NULL;
    mach_ports_register(mach_task_self(), registeredPorts, registeredPortsCount);

    // Recover the boomerang PID from the environment.
    pid_t boomerangPid = 0;
    const char *pidBuffer = getenv("BOOMERANG_PID");
    if (pidBuffer) {
        boomerangPid = atoi(pidBuffer);
        unsetenv("BOOMERANG_PID");
    }

    // The live launchd needs a short first handoff; later use the SoC transport policy.
    int primitiveStatus = jbclient_initialize_kernel_access_internal(firstRetrieval);
    if (primitiveStatus != 0)
        return primitiveStatus;

    // Send done message to boomerang.
    int doneStatus = jbclient_boomerang_done();
    if (doneStatus != 0)
        return doneStatus;

    // Remove boomerang zombie proc if needed.
    if (boomerangPid != 0) {
        int boomerangStatus;
        waitpid(boomerangPid, &boomerangStatus, WEXITED);
        waitpid(boomerangPid, &boomerangStatus, 0);
    }

    return 0;
}
