#include "ioregistry_id_open.h"

#include <IOKit/IOKitLib.h>
#include <dlfcn.h>
#include <stdbool.h>
#include <unistd.h>

#include <libjailbreak/codesign.h>
#include <libjailbreak/jbclient_xpc.h>
#include <litehook.h>

static kern_return_t (*gOriginalIOServiceOpen)(io_service_t, task_port_t, uint32_t, io_connect_t *);
static _Thread_local bool gInsideIORegistryOpen;

static kern_return_t rhid_IOServiceOpen(io_service_t service,
                                        task_port_t owningTask,
                                        uint32_t type,
                                        io_connect_t *connectionOut) {
    kern_return_t result = gOriginalIOServiceOpen(service, owningTask, type, connectionOut);
    if (result != KERN_SUCCESS || !connectionOut || !MACH_PORT_VALID(*connectionOut) || gInsideIORegistryOpen)
        return result;

    gInsideIORegistryOpen = true;
    xpc_object_t args = xpc_dictionary_create_empty();
    xpc_dictionary_set_uint64(args, "connection", *connectionOut);
    xpc_dictionary_set_uint64(args, "provider", service);
    xpc_object_t reply = jbserver_xpc_send(JBS_DOMAIN_PLATFORM, JBS_PLATFORM_IOREGISTRY_RESTORE_CONNECTION, args);
    if (reply)
        xpc_release(reply);
    xpc_release(args);
    gInsideIORegistryOpen = false;
    return result; // A restore failure never changes the system API's result.
}

void rhid_ioregistry_open_install(void) {
    if (__builtin_available(iOS 17.0, tvOS 17.0, visionOS 1.0, *))
        return;

    uint32_t csflags = 0;
    if (csops(getpid(), CS_OPS_STATUS, &csflags, sizeof(csflags)) != 0 || (csflags & CS_PLATFORM_BINARY) == 0)
        return;

    gOriginalIOServiceOpen = dlsym(RTLD_DEFAULT, "IOServiceOpen");
    if (!gOriginalIOServiceOpen)
        return;

    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, (void *)gOriginalIOServiceOpen, (void *)rhid_IOServiceOpen, NULL);
}
