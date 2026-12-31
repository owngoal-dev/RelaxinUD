#import <Foundation/Foundation.h>
#import <libjailbreak/libjailbreak.h>
#import <mach-o/dyld.h>
#import <substrate.h>
#import <sys/stat.h>
#import <sys/types.h>
#import <unistd.h>
#import <xpc/xpc.h>

extern xpc_object_t xpc_create_from_plist(const void *buffer, size_t length);

void xpc_dictionary_add_launch_daemon_plist_at_path(xpc_object_t dictionary, const char *path) {
    int launchDaemonFD = open(path, O_RDONLY);
    if (launchDaemonFD >= 0) {
        struct stat fileInfo = {};
        if (fstat(launchDaemonFD, &fileInfo) != 0) {
            close(launchDaemonFD);
            return;
        }
        size_t dataLength = fileInfo.st_size;
        void *mappedAddress = mmap(NULL, dataLength, PROT_READ, MAP_FILE | MAP_PRIVATE, launchDaemonFD, 0);
        if (mappedAddress != MAP_FAILED) {
            xpc_object_t daemonDictionary = xpc_create_from_plist(mappedAddress, dataLength);
            if (daemonDictionary) {
                xpc_dictionary_set_value(dictionary, path, daemonDictionary);
            }
            munmap(mappedAddress, dataLength);
        }
        close(launchDaemonFD);
    }
}

xpc_object_t (*xpc_dictionary_get_value_orig)(xpc_object_t dictionary, const char *key);

xpc_object_t xpc_dictionary_get_value_hook(xpc_object_t dictionary, const char *key) {
    xpc_object_t originalValue = xpc_dictionary_get_value_orig(dictionary, key);
    if (!strcmp(key, "LaunchDaemons")) {
        if (xpc_get_type(originalValue) == XPC_TYPE_DICTIONARY) {
            for (NSString *daemonPlistName in
                 [[NSFileManager defaultManager] contentsOfDirectoryAtPath:JBROOT_PATH(@"/basebin/LaunchDaemons")
                                                                     error:nil]) {
                if ([daemonPlistName.pathExtension isEqualToString:@"plist"]) {
                    xpc_dictionary_add_launch_daemon_plist_at_path(originalValue,
                                                                   [JBROOT_PATH(@"/basebin/LaunchDaemons")
                                                                       stringByAppendingPathComponent:daemonPlistName]
                                                                       .fileSystemRepresentation);
                }
            }
            // Touch controller firmware was loaded at boot; reloading it after a userspace reboot
            // can leave touch unresponsive on some aftermarket displays.
            xpc_dictionary_set_value(originalValue, "/System/Library/LaunchDaemons/com.apple.mtmergeprops.plist", NULL);
        }
    } else if (!strcmp(key, "Paths")) {
        if (xpc_get_type(originalValue) == XPC_TYPE_ARRAY) {
            xpc_array_set_string(originalValue, XPC_ARRAY_APPEND, JBROOT_PATH("/basebin/LaunchDaemons"));
        }
    } else if (!strcmp(key, "com.apple.private.xpc.launchd.userspace-reboot")) {
        if (!originalValue || xpc_get_type(originalValue) == XPC_TYPE_BOOL) {
            bool originalBooleanValue = false;
            if (originalValue) {
                originalBooleanValue = xpc_bool_get_value(originalValue);
            }
            if (!originalBooleanValue) {
                // Allow watchdogd to perform userspace reboots.
                return xpc_dictionary_get_value_orig(dictionary, "com.apple.private.iowatchdog.user-access");
            }
        }
    }
    return originalValue;
}

void init_daemon_hooks(void) {
    MSHookFunction(&xpc_dictionary_get_value,
                   (void *)xpc_dictionary_get_value_hook,
                   (void **)&xpc_dictionary_get_value_orig);
}
