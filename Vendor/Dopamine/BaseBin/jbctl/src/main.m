#import "internal.h"
#import "wait_for_parent.h"

#import <libjailbreak/jbclient_mach.h>
#import <libjailbreak/jbclient_xpc.h>
#import <libjailbreak/libjailbreak.h>
#import <libjailbreak/stock_fixes.h>

#import <Foundation/Foundation.h>

#include <errno.h>
#include <limits.h>

#if DEBUG
typedef struct {
    const char *name;
    CRASHREPORTER_TEST_ACTION launchdAction;
    JBD_TEST_ACTION jailbreakdAction;
    bool supportsJailbreakd;
} JBCTL_CRASH_TEST;

static const JBCTL_CRASH_TEST gCrashReporterTests[] = {
    {"signal-abort", CRASHREPORTER_TEST_SIGNAL_ABORT, JBD_TEST_ACTION_SIGNAL_ABORT, true},
    {"mach-bad-access", CRASHREPORTER_TEST_MACH_BAD_ACCESS, JBD_TEST_ACTION_MACH_BAD_ACCESS, true},
    {"mach-breakpoint", CRASHREPORTER_TEST_MACH_BREAKPOINT, JBD_TEST_ACTION_MACH_BREAKPOINT, true},
    {"mach-bad-instruction", CRASHREPORTER_TEST_MACH_BAD_INSTRUCTION, JBD_TEST_ACTION_MACH_BAD_INSTRUCTION, true},
    {"objc-exception", CRASHREPORTER_TEST_OBJC_EXCEPTION, JBD_TEST_ACTION_OBJC_EXCEPTION, true},
    {"identity-mach-bad-access", CRASHREPORTER_TEST_IDENTITY_MACH_BAD_ACCESS, 0, false},
};

static const JBCTL_CRASH_TEST *jbctl_crashreporter_test(const char *name) {
    for (size_t i = 0; i < sizeof(gCrashReporterTests) / sizeof(gCrashReporterTests[0]); i++) {
        if (!strcmp(name, gCrashReporterTests[i].name))
            return &gCrashReporterTests[i];
    }
    return NULL;
}
#endif

int reboot3(uint64_t flags, ...);
#define RB2_USERREBOOT (0x2000000000000000llu)

static int jbctl_exit_status(int status) {
    return status > 0 && status <= UCHAR_MAX ? status : 1;
}

static const char *jbctl_existing_path(const char *requestedPath, const char *rootPath, char rootedPath[PATH_MAX]) {
    if (access(requestedPath, F_OK) == 0)
        return requestedPath;
    if (requestedPath[0] != '/' || !rootPath)
        return NULL;

    int length = snprintf(rootedPath, PATH_MAX, "%s%s", rootPath, requestedPath);
    if (length <= 0 || length >= PATH_MAX || access(rootedPath, F_OK) != 0)
        return NULL;
    return rootedPath;
}

static const char *jbctl_trustcache_source_name(uint64_t sourceKind) {
    switch (sourceKind) {
        case TRUSTCACHE_SOURCE_OS:
            return "OS signed trust cache";
        case TRUSTCACHE_SOURCE_APP:
            return "App signed trust cache";
        default:
            return "Unknown";
    }
}

static const char *jbctl_trustcache_layout_name(const char *state) {
    if (!state)
        return "Unknown";
    if (!strcmp(state, "pair"))
        return "A/B pair";
    if (!strcmp(state, "singleton"))
        return "Single bank";
    if (!strcmp(state, "collapsed"))
        return "Collapsed";
    if (!strcmp(state, "equal"))
        return "Ambiguous A/B pair";
    if (!strcmp(state, "malformed"))
        return "Malformed";
    if (!strcmp(state, "quarantined"))
        return "Quarantined";
    return state;
}

static xpc_object_t jbctl_trustcache_module_for_address(xpc_object_t modules, uint64_t address) {
    size_t moduleCount = xpc_array_get_count(modules);
    for (size_t index = 0; index < moduleCount; index++) {
        xpc_object_t module = xpc_array_get_dictionary(modules, index);
        if (module && xpc_dictionary_get_uint64(module, "address") == address)
            return module;
    }
    return NULL;
}

static int jbctl_print_trustcache_entries(xpc_object_t module, uint64_t expectedCount) {
    if (!module) {
        printf("  CDHashes: unavailable (active bank not identifiable)\n");
        return EPROTO;
    }

    int64_t moduleStatus = xpc_dictionary_get_int64(module, "status");
    if (moduleStatus != 0) {
        printf("  CDHashes: unavailable (status: %lld)\n", moduleStatus);
        return moduleStatus > 0 && moduleStatus <= INT_MAX ? (int)moduleStatus : EIO;
    }
    if (expectedCount == 0) {
        printf("  CDHashes: none\n");
        return 0;
    }

    uint64_t stride = xpc_dictionary_get_uint64(module, "stride");
    size_t entriesSize = 0;
    const uint8_t *entries = xpc_dictionary_get_data(module, "entries", &entriesSize);
    if (!entries || stride < sizeof(trustcache_entry_v1) || entriesSize % (size_t)stride != 0) {
        printf("  CDHashes: unavailable (invalid entry data)\n");
        return EPROTO;
    }

    size_t entryCount = entriesSize / (size_t)stride;
    int status = entryCount == expectedCount ? 0 : EPROTO;
    printf("  CDHashes:\n");
    for (size_t index = 0; index < entryCount; index++) {
        const uint8_t *entry = entries + index * (size_t)stride;
        char hashString[CS_CDHASH_LEN * 2 + 1] = {0};
        convert_data_to_hex_string(entry, CS_CDHASH_LEN, hashString);
        printf("    %3zu. %s  type=%u flags=0x%02x\n",
               index + 1,
               hashString,
               entry[CS_CDHASH_LEN],
               entry[CS_CDHASH_LEN + 1]);
    }
    if (status != 0) {
        printf("  WARNING: reported %llu entries but received %zu.\n", (unsigned long long)expectedCount, entryCount);
    }
    return status;
}

static int jbctl_print_trustcache_info(xpc_object_t info) {
    if (!info || xpc_get_type(info) != XPC_TYPE_DICTIONARY)
        return EPROTO;
    xpc_object_t sources = xpc_dictionary_get_dictionary(info, "sources");
    xpc_object_t groups = xpc_dictionary_get_array(info, "groups");
    xpc_object_t modules = xpc_dictionary_get_array(info, "modules");
    if (!sources || !groups || !modules)
        return EPROTO;

    bool complete = xpc_dictionary_get_bool(info, "complete");
    int64_t traversalStatus = xpc_dictionary_get_int64(info, "traversal-status");
    size_t groupCount = xpc_array_get_count(groups);
    printf("Jailbreak trust caches\n");
    printf("Status: %s", complete ? "complete" : "partial");
    if (!complete || traversalStatus != 0)
        printf(" (traversal status: %lld)", traversalStatus);
    printf("\n");
    printf("Signed sources: OS=%s, App=%s\n",
           xpc_dictionary_get_bool(sources, "os") ? "loaded" : "missing",
           xpc_dictionary_get_bool(sources, "app") ? "loaded" : "missing");
    printf("Managed trust caches: %zu\n", groupCount);

    int formatStatus = 0;
    for (size_t index = 0; index < groupCount; index++) {
        xpc_object_t group = xpc_array_get_dictionary(groups, index);
        if (!group) {
            printf("\nRelaxin trust cache %zu\n  Status: unavailable (malformed report)\n", index + 1);
            formatStatus = EPROTO;
            continue;
        }

        const char *state = xpc_dictionary_get_string(group, "state");
        const char *reason = xpc_dictionary_get_string(group, "reason");
        int64_t groupStatus = xpc_dictionary_get_int64(group, "status");
        uint64_t used = xpc_dictionary_get_uint64(group, "used");
        uint64_t capacity = xpc_dictionary_get_uint64(group, "capacity");
        uint64_t sourceKind = xpc_dictionary_get_uint64(group, "source-kind");
        bool writable = xpc_dictionary_get_bool(group, "writable");

        printf("\nRelaxin trust cache %zu\n", index + 1);
        printf("  Carrier: %s\n", jbctl_trustcache_source_name(sourceKind));
        printf("  Layout: %s\n", jbctl_trustcache_layout_name(state));
        printf("  Health: %s", groupStatus == 0 ? "healthy" : "error");
        if (groupStatus != 0)
            printf(" (status: %lld)", groupStatus);
        printf("\n");
        printf("  Appendable: %s\n", writable ? "yes" : "no");
        printf("  Entries: %llu / %llu\n", (unsigned long long)used, (unsigned long long)capacity);
        if (reason && reason[0])
            printf("  Detail: %s\n", reason);

        uint64_t latestModule = xpc_dictionary_get_uint64(group, "latest-module");
        xpc_object_t module = latestModule ? jbctl_trustcache_module_for_address(modules, latestModule) : NULL;
        int entryStatus = jbctl_print_trustcache_entries(module, used);
        if (formatStatus == 0 && entryStatus != 0)
            formatStatus = entryStatus;
    }
    if (groupCount == 0)
        printf("\nNo Relaxin trust caches found.\n");
    return formatStatus;
}

void print_usage(void) {
    printf(
        "Usage:\n" "  jbctl <command> [arguments]\n" "\n" "Commands:\n" "  proc_set_debugged <pid>       Mark the process with PID as debugged, allowing invalid code pages.\n" "  trustcache info               Print all jailbreak trust caches and their CDHashes.\n" "  trustcache add <path>         Add a Mach-O CDHash to the jailbreak trust cache.\n" "  update basebin <path>         Stage a BaseBin update and restart userspace.\n" "  reboot_userspace              Restart userspace.\n");
#if DEBUG
    printf("  crashreporter_test <type>     Crash launchd to validate its crash reporter.\n");
    printf(
        "  jailbreakd_crashreporter_test <type>\n" "                                Crash jailbreakd to validate its crash reporter.\n");
#endif
}

int main(int argc, char *argv[]) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    if (!strcmp(argv[argc - 1], "earlyboot")) {
        // If jbctl is spawned in "early boot" state, the jbserver port needs to be obtained from registeredPorts[0] instead
        mach_port_t *registeredPorts;
        mach_msg_type_number_t registeredPortsCount = 0;
        if (mach_ports_lookup(mach_task_self(), &registeredPorts, &registeredPortsCount) == KERN_SUCCESS) {
            jbclient_xpc_set_custom_port(registeredPorts[0]);

            for (mach_msg_type_number_t index = 1; index < registeredPortsCount; index++) {
                mach_port_deallocate(mach_task_self(), registeredPorts[index]);
            }
            vm_deallocate(mach_task_self(), (vm_address_t)registeredPorts, registeredPortsCount * sizeof(mach_port_t));
        }
    }

    setvbuf(stdout, NULL, _IOLBF, 0);

    if (getuid() != 0 && geteuid() == 0) {
        // When jailbroken, the Dopamine app cannot have UID 0 because it cannot drop it without losing it.
        // In some cases (for example, when setting up the accounts), jbctl must restore UID 0.
        setuid(0);
    }
    if (getuid() == 0 && (getgid() != 0 || getegid() != 0) && setgid(0) != 0) {
        int status = errno ?: EPERM;
        fprintf(stderr, "ERROR: Root group normalization failed (status: %d).\n", status);
        return jbctl_exit_status(status);
    }

    int waitStatus = jbctl_wait_for_parent(&argc, argv);
    if (waitStatus != 0) {
        fprintf(stderr, "ERROR: Parent handoff failed (status: %d).\n", waitStatus);
        return jbctl_exit_status(waitStatus);
    }

    const char *rootPath = jbclient_get_jbroot();
    if (rootPath) {
        gSystemInfo.jailbreakInfo.rootPath = strdup(rootPath);
    }

    char *command = argv[1];
    if (!strcmp(command, "proc_set_debugged")) {
        if (argc != 3) {
            print_usage();
            return 1;
        }
        char *end = NULL;
        errno = 0;
        long parsedPID = strtol(argv[2], &end, 10);
        if (errno != 0 || !end || *end != '\0' || parsedPID <= 0 || parsedPID > INT_MAX) {
            fprintf(stderr, "ERROR: PID must be a positive decimal integer.\n");
            return 2;
        }
        int pid = (int)parsedPID;
        int64_t result = jbclient_platform_set_process_debugged(pid, true);
        if (result == 0) {
            printf("Successfully marked process with PID %d as debugged.\n", pid);
        } else {
            fprintf(stderr, "ERROR: Failed to mark process with PID %d as debugged (status: %lld).\n", pid, result);
            return jbctl_exit_status((int)result);
        }
        return 0;
    } else if (!strcmp(command, "trustcache")) {
        if (argc < 3) {
            print_usage();
            return 2;
        }
        if (getuid() != 0) {
            printf("ERROR: The trustcache subcommand requires root.\n");
            return 3;
        }
        const char *trustCacheCommand = argv[2];
        if (!strcmp(trustCacheCommand, "info")) {
            xpc_object_t trustCacheInfo = nil;
            int status = trustcache_copy_info(&trustCacheInfo);
            if (!trustCacheInfo) {
                fprintf(stderr, "ERROR: Unable to read jailbreak trust cache info (status: %d).\n", status);
                return jbctl_exit_status(status);
            }
            int formatStatus = jbctl_print_trustcache_info(trustCacheInfo);
            if (formatStatus != 0) {
                fprintf(stderr, "ERROR: Unable to format complete trust cache info (status: %d).\n", formatStatus);
                return jbctl_exit_status(formatStatus);
            }
            if (status != 0)
                fprintf(stderr, "WARNING: Trust cache topology is partial (status: %d).\n", status);
            return status == 0 ? 0 : jbctl_exit_status(status);
        } else if (!strcmp(trustCacheCommand, "add")) {
            if (argc < 4) {
                print_usage();
                return 2;
            }

            /************************ RootHide specific ********************************/
            const char *requestedPath = argv[3];
            char rootedPath[PATH_MAX] = {0};
            const char *filePath = jbctl_existing_path(requestedPath, rootPath, rootedPath);
            if (!filePath) {
                printf("ERROR: The supplied Mach-O path does not exist.\n");
                printf("\n\n");
                print_usage();
                return 2;
            }
            int status = jbclient_trust_executable_recurse(filePath, NULL);
            if (status != 0) {
                fprintf(stderr, "ERROR: Failed to trust %s (status: %d).\n", requestedPath, status);
            }
            return status == 0 ? 0 : jbctl_exit_status(status);
            /************************ RootHide specific ********************************/
        }
        print_usage();
        return 2;
    } else if (!strcmp(command, "update")) {
        if (argc != 4 || strcmp(argv[2], "basebin") != 0) {
            print_usage();
            return 2;
        }

        const char *requestedPath = argv[3];
        char rootedPath[PATH_MAX] = {0};
        const char *updateFile = jbctl_existing_path(requestedPath, rootPath, rootedPath);
        if (!updateFile) {
            fprintf(stderr, "ERROR: File %s does not exist.\n", requestedPath);
            return 3;
        }

        int status = jbclient_platform_stage_jailbreak_update(updateFile);
        if (status != 0) {
            if (status == ENOTSUP) {
                fprintf(stderr, "ERROR: Incompatible BaseBin system-info profile; perform a full re-jailbreak.\n");
            } else if (status == EPROTO) {
                fprintf(stderr,
                        "ERROR: Incompatible or invalid BaseBin hot-update profile; perform a full re-jailbreak.\n");
            }
            fprintf(stderr, "ERROR: Staging BaseBin update failed (status: %d).\n", status);
            return jbctl_exit_status(status);
        }

        printf("Staged BaseBin update; restarting userspace now...\n");
        usleep(10000);
        return reboot3(RB2_USERREBOOT);
    } else if (!strcmp(command, "reboot_userspace")) {
        return reboot3(RB2_USERREBOOT);
#if DEBUG
    } else if (!strcmp(command, "crashreporter_test")) {
        if (argc != 3 || getuid() != 0) {
            print_usage();
            return 2;
        }

        const JBCTL_CRASH_TEST *test = jbctl_crashreporter_test(argv[2]);
        if (!test) {
            fprintf(stderr, "ERROR: Unknown crash reporter test type: %s.\n", argv[2]);
            return 2;
        }
        printf("Triggering launchd crash reporter test: %s.\n", argv[2]);
        int status = jbclient_root_crashreporter_test(test->launchdAction);
        fprintf(stderr, "ERROR: launchd remained reachable after crash reporter test (status: %d).\n", status);
        return jbctl_exit_status(status);
    } else if (!strcmp(command, "jailbreakd_crashreporter_test")) {
        if (argc != 3 || getuid() != 0) {
            print_usage();
            return 2;
        }

        const JBCTL_CRASH_TEST *test = jbctl_crashreporter_test(argv[2]);
        if (!test || !test->supportsJailbreakd) {
            fprintf(stderr, "ERROR: Unknown jailbreakd crash reporter test type: %s.\n", argv[2]);
            return 2;
        }
        printf("Triggering jailbreakd crash reporter test: %s.\n", argv[2]);
        int status = jbdTestCall(test->jailbreakdAction);
        if (status == -100) {
            printf("Jailbreakd test request ended without a reply; verify the crash report.\n");
            return 0;
        }
        fprintf(stderr, "ERROR: jailbreakd remained reachable after crash reporter test (status: %d).\n", status);
        return jbctl_exit_status(status);
#endif
    } else if (!strcmp(command, "internal")) {
        if (getuid() != 0)
            return 41;
        if (argc < 3)
            return 42;

        const char *internalCommand = argv[2];
        return jbctl_handle_internal(internalCommand, argc - 2, &argv[2]);
    }

    print_usage();
    return 2;
}
