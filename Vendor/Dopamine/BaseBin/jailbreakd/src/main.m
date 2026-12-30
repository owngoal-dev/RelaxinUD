#include <Foundation/Foundation.h>
#include <errno.h>
#include <kern_memorystatus.h>
#include <libproc.h>
#include <signal.h>

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/log.h>
#include <libjailbreak/physrw_pte.h>
#include <libjailbreak/roothider.h>

void jailbreakd_received_message(mach_port_t port);

void set_jetsam_limit(uint32_t sizeInMB, bool isFatalLimit) {
    uint32_t command = isFatalLimit ? MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT
                                    : MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK;
    int status = memorystatus_control(command, getpid(), sizeInMB, NULL, 0);
    if (status < 0) {
        JBLogError("jailbreakd: memorystatus_control failed status=%d errno=%d", status, errno);
        exit(status);
    }
}

int main(int argc, char *argv[]) {
    crashreporter_start();

    set_jetsam_limit(50, false);

    @autoreleasepool {

        mach_port_t *registeredPorts = NULL;
        mach_msg_type_number_t registeredPortsCount = 0;
        kern_return_t lookupStatus = mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount);
        if (lookupStatus != KERN_SUCCESS || registeredPortsCount < 3) {
            JBLogError("mach_ports_lookup failed count=%d status=%x error=%s",
                       registeredPortsCount,
                       lookupStatus,
                       mach_error_string(lookupStatus));
            return 1;
        }
        mach_port_t bootstrapPort = registeredPorts[2];
        if (!MACH_PORT_VALID(bootstrapPort)) {
            JBLogError("Invalid bootstrap port.");
            return 2;
        }
        registeredPorts[2] = MACH_PORT_NULL;
        mach_ports_register(mach_task_self(), registeredPorts, registeredPortsCount);

        jbclient_xpc_set_custom_port(bootstrapPort);
        int initializationStatus = jbclient_initialize_kernel_access();
        if (initializationStatus != 0) {
            JBLogError("Failed to initialize jailbreak kernel access: %d", initializationStatus);
            return 3;
        }

        // Clear synthetic single-PTE entries before teardown on SIGTERM (e.g. userspace reboot).
        signal(SIGTERM, SIG_IGN);
        static dispatch_source_t terminationSource = nil;
        terminationSource = dispatch_source_create(DISPATCH_SOURCE_TYPE_SIGNAL,
                                                   SIGTERM,
                                                   0,
                                                   dispatch_get_main_queue());
        if (terminationSource) {
            dispatch_source_set_event_handler(terminationSource, ^{
                physrw_pte_prepare_for_process_exit();
                exit(0);
            });
            dispatch_resume(terminationSource);
        }
        int memorystatusStatus = proc_set_memorystatus_skip(getpid());
        if (memorystatusStatus != 0) {
            JBLogError("Failed to mark jailbreakd as memorystatus-skip: %d", memorystatusStatus);
            return 4;
        }
        if (getenv("RESPAWN_REQUIRED")) {
            unsetenv("RESPAWN_REQUIRED");
        }

        mach_port_t serverPort = jbclient_jailbreakd_checkin();
        if (!MACH_PORT_VALID(serverPort)) {
            JBLogError("Failed to check in server port");
            return 6;
        }

        dispatch_source_t source = dispatch_source_create(DISPATCH_SOURCE_TYPE_MACH_RECV,
                                                          (uintptr_t)serverPort,
                                                          0,
                                                          dispatch_get_main_queue());
        dispatch_source_set_event_handler(source, ^{
            jailbreakd_received_message(serverPort);
        });
        dispatch_resume(source);

        dispatch_main();
    }

    return 0;
}
