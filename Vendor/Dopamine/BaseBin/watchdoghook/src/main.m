#include <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <libjailbreak/jbclient_xpc.h>
#include <mach-o/dyld.h>
#include <xpc/xpc.h>

#include <substrate.h>

int reboot3(uint64_t flags, ...);
#define RB2_USERREBOOT (0x2000000000000000llu)

kern_return_t (*IOConnectCallStructMethod_orig)(mach_port_t connection,
                                                uint32_t selector,
                                                const void *inputStruct,
                                                size_t inputStructCnt,
                                                void *outputStruct,
                                                size_t *outputStructCnt) = NULL;
kern_return_t (*IOServiceOpen_orig)(io_service_t service, task_port_t owningTask, uint32_t type, io_connect_t *connect);
mach_port_t gIOWatchdogConnection = MACH_PORT_NULL;

kern_return_t IOServiceOpen_hook(io_service_t service,
                                 task_port_t owningTask,
                                 uint32_t type,
                                 io_connect_t *connectionOut) {
    kern_return_t originalResult = IOServiceOpen_orig(service, owningTask, type, connectionOut);
    if (originalResult == KERN_SUCCESS && connectionOut) {
        if (IOObjectConformsTo(service, "IOWatchdog")) {
            // Save the IOWatchdog Mach port for later checks.
            gIOWatchdogConnection = *connectionOut;
        }
    }
    return originalResult;
}

kern_return_t IOConnectCallStructMethod_hook(mach_port_t connection,
                                             uint32_t selector,
                                             const void *inputStruct,
                                             size_t inputStructSize,
                                             void *outputStruct,
                                             size_t *outputStructSizeOut) {
    if (connection == gIOWatchdogConnection) {
        if (selector == 2) {
            int result = jbclient_watchdog_intercept_userspace_panic((const char *)inputStruct);
            if (result == 0) {
                reboot3(RB2_USERREBOOT);
            }
            return result;
        }
    }
    return IOConnectCallStructMethod_orig(connection,
                                          selector,
                                          inputStruct,
                                          inputStructSize,
                                          outputStruct,
                                          outputStructSizeOut);
}

__attribute__((constructor)) static void watchdog_hook_initialize(void) {
    /////////////////////////////
    if (access("/var/log/.disable_watchdoghook", F_OK) == 0) {
        return;
    }
    ///////////////////////////////

    MSHookFunction(IOServiceOpen, (void *)&IOServiceOpen_hook, (void **)&IOServiceOpen_orig);
    MSHookFunction(IOConnectCallStructMethod,
                   (void *)&IOConnectCallStructMethod_hook,
                   (void **)&IOConnectCallStructMethod_orig);
}
