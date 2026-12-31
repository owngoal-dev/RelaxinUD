#include "launchd_release.h"

#include <libjailbreak/jbserver_boomerang.h>
#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/log.h>
#include <libjailbreak/physrw_pte.h>
#include <mach/mach.h>

#include <libjailbreak/roothider.h>

int main(int argc, char *argv[]) {
    crashreporter_start();

    setsid();

    mach_port_t serverPort = MACH_PORT_NULL;
    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &serverPort);
    mach_port_insert_right(mach_task_self(), serverPort, serverPort, MACH_MSG_TYPE_MAKE_SEND);

    // The post-userspace-reboot launchd uses this Boomerang server to recover the primitives.
    dispatch_source_t serverSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV,
                                                            (uintptr_t)serverPort,
                                                            0,
                                                            dispatch_get_main_queue());
    dispatch_source_set_event_handler(serverSource, ^{
        xpc_object_t message = NULL;
        if (!xpc_pipe_receive(serverPort, &message)) {
            if (jbserver_received_boomerang_xpc_message(&gBoomerangServer, message) == JBS_BOOMERANG_DONE) {
                dispatch_source_cancel(serverSource);
                mach_port_deallocate(mach_task_self(), serverPort);
                physrw_pte_prepare_for_process_exit();
                exit(0);
            }
            xpc_release(message);
        }
    });
    dispatch_resume(serverSource);

    // When spawning, launchd should have stored a port to its server in Boomerang's registeredPorts[2].
    // Initialize jbclient with that port.
    mach_port_t *registeredPorts;
    mach_msg_type_number_t registeredPortsCount = 0;
    kern_return_t status = mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount);
    if (status != KERN_SUCCESS || registeredPortsCount < 3) {
        JBLogError("boomerang startup failed phase=registered-ports status=%d count=%u", status, registeredPortsCount);
        return -1;
    }
    jbclient_xpc_set_custom_port(registeredPorts[2]);

    // Stash our server port inside launchd's registeredPorts[2]
    task_t launchdTaskPort = MACH_PORT_NULL;
    status = task_for_pid(mach_task_self(), 1, &launchdTaskPort);
    if (status != KERN_SUCCESS || launchdTaskPort == MACH_PORT_NULL) {
        JBLogError("boomerang startup failed phase=launchd-task status=%d port=%x", status, launchdTaskPort);
        return -1;
    }
    status = mach_ports_register(launchdTaskPort, (mach_port_t[]){MACH_PORT_NULL, MACH_PORT_NULL, serverPort}, 3);
    if (status != KERN_SUCCESS) {
        JBLogError("boomerang startup failed phase=register-server status=%d", status);
        return -1;
    }
    mach_port_deallocate(mach_task_self(), launchdTaskPort);

    // Retrieve kernel access using the active SoC transport policy. Optional consumers initialize their own capabilities.
    int kernelAccessStatus = jbclient_initialize_kernel_access();
    if (kernelAccessStatus != 0) {
        JBLogError("boomerang primitive handoff failed status=%d", kernelAccessStatus);
        return kernelAccessStatus;
    }
    // Send the completion message to launchd.
    int doneStatus = jbclient_boomerang_done();
    if (doneStatus != 0) {
        JBLogError("boomerang launchd handoff failed status=%d", doneStatus);
        return doneStatus;
    }

    /******************* RootHide specific **********************/
    // Patch the new launchd process, which starts suspended, and let it run.
    int patchStatus = unrestrict(1, roothide_patch_proc, true);
    if (patchStatus != 0)
        JBLogError("boomerang launchd patch failed status=%d", patchStatus);

    // Nobody else resumes launchd. Look again until it asks for the primitives, whatever became of the first attempt.
    dispatch_source_t releaseTimer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,
                                                            0,
                                                            0,
                                                            dispatch_get_main_queue());
    dispatch_source_set_timer(releaseTimer,
                              dispatch_time(DISPATCH_TIME_NOW, LAUNCHD_RELEASE_INTERVAL_MS * NSEC_PER_MSEC),
                              LAUNCHD_RELEASE_INTERVAL_MS * NSEC_PER_MSEC,
                              0);
    dispatch_source_set_event_handler(releaseTimer, ^{
        launchd_release_if_suspended();
    });
    dispatch_resume(releaseTimer);
    /******************* RootHide specific **********************/

    // Run the server so launchd can recover everything.
    dispatch_main();
    return 0;
}
