#import <Foundation/Foundation.h>

#include <errno.h>
#include <libgen.h>
#include <libproc.h>
#include <sandbox.h>
#include <sys/proc.h>
#include <sys/proc_info.h>
#include <xpc/xpc.h>

#include "../codesign.h"
#include "../libjailbreak.h"
#include "../log.h"
#include "common.h"

NSDictionary *cachedJobInfo(pid_t pid, bool blacklisted) {
    static NSMutableDictionary *cachedData = nil;

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        cachedData = [NSMutableDictionary new];
    });

    volatile NSDictionary *jobInfo = nil;
    volatile uint64_t cacheKey = get_job_cache(pid);
    if (cacheKey == 0 && blacklisted) {
        // Launchd may not have registered this pid yet.
        register_job(pid);
        cacheKey = get_job_cache(pid);
    }
    if (cacheKey != 0) {
        @synchronized(cachedData) {
            jobInfo = cachedData[@(cacheKey)];
            if (!jobInfo) {
                char path[PATH_MAX] = {0};
                proc_get_path(pid, path);

                char identifier[255] = {0};
                proc_get_identifier(pid, identifier);

                jobInfo = @{
                    @"identifier" : @(identifier),
                    @"path" : @(path),
                };

                cachedData[@(cacheKey)] = jobInfo;
            }
        }
    }
    return (NSDictionary *)jobInfo;
}

// Prefix-match the raw path. realpath() would walk {jbroot}/var/... out to /var.
static bool check_path_in_jbroot(const char *real_path) {
    static char real_jbroot[PATH_MAX] = {0};

    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        assert(realpath(JBROOT_PATH("/"), real_jbroot) != NULL);
    });

    if (!string_has_prefix(real_path, real_jbroot))
        return false;

    return real_path[strlen(real_jbroot)] == '/';
}

xpc_object_t (*orig_xpc_dictionary_create_reply)(xpc_object_t original);

xpc_object_t new_xpc_dictionary_create_reply(xpc_object_t original) {
    xpc_object_t reply = orig_xpc_dictionary_create_reply(original);
    // Only return success if original is an XPC_TYPE_DICTIONARY.
    if (reply) {
        audit_token_t clientToken = {0};
        xpc_dictionary_get_audit_token(original, &clientToken);

        if (isBlacklistedToken(&clientToken)) {
            xpc_dictionary_set_value(reply, "roothide-blacklisted-process-request", original);
        }
    }

    return reply;
}

int (*orig_xpc_pipe_routine_reply)(xpc_object_t reply);

int new_xpc_pipe_routine_reply(xpc_object_t reply) {
    if (xpc_get_type(reply) == XPC_TYPE_DICTIONARY) {
        xpc_object_t original = xpc_dictionary_get_value(reply, "roothide-blacklisted-process-request");
        if (original) {
            xpc_dictionary_set_value(reply, "roothide-blacklisted-process-request", NULL);

            audit_token_t clientToken = {0};
            xpc_dictionary_get_audit_token(original, &clientToken);

            volatile uint64_t routine = xpc_dictionary_get_uint64(original, "routine");
            volatile uint64_t subsystem = xpc_dictionary_get_uint64(original, "subsystem");

            if (subsystem == 3 && routine == 829) {
                volatile int error = xpc_dictionary_get_int64(reply, "error");
                volatile const char *name = xpc_dictionary_get_string(reply, "name");
                volatile const char *bundleIdentifier = xpc_dictionary_get_string(reply, "bundle_identifier");

                volatile const char *bundle = bundleIdentifier ? bundleIdentifier : (name ? name : "");

                volatile int clientPid = audit_token_to_pid(clientToken);
                volatile const char *clientIdentifier = [cachedJobInfo(clientPid, true)[@"identifier"] UTF8String]
                    ?: "";

                volatile bool isSafeBundleIdentifier = is_safe_bundle_identifier((const char *)bundle);
                volatile bool isSelfBundleIdentifier = clientIdentifier[0]
                    && string_has_prefix((const char *)bundle, (const char *)clientIdentifier);

                if (error == 0 && !isSelfBundleIdentifier && !isSafeBundleIdentifier) {
                    xpc_dictionary_set_value(reply, "cid", NULL);
                    xpc_dictionary_set_value(reply, "name", NULL);
                    xpc_dictionary_set_value(reply, "bundle_identifier", NULL);
                    xpc_dictionary_set_value(reply, "resource-usage-blob", NULL);

                    xpc_dictionary_set_int64(reply, "error", 3);
                }
            }
        }
    }

    return orig_xpc_pipe_routine_reply(reply);
}

#define RB2_USERREBOOT (0x2000000000000000llu)

void check_usreboot_msg(xpc_object_t xmsg) {
    if (xpc_dictionary_get_uint64(xmsg, "flags") != RB2_USERREBOOT) {
        return;
    }
    if (xpc_dictionary_get_uint64(xmsg, "type") != 1) {
        return;
    }
    if (!xpc_dictionary_get_value(xmsg, "handle") || xpc_dictionary_get_uint64(xmsg, "handle") != 0) {
        return;
    }

    if (getpid() != 1) {
        JBLogError("usereboot message not from launchd?");
        return;
    }

    audit_token_t clientToken = {0};
    xpc_dictionary_get_audit_token(xmsg, &clientToken);

    uint32_t csflags = 0;
    csops(audit_token_to_pid(clientToken), CS_OPS_STATUS, &csflags, sizeof(csflags));

    if ((csflags & CS_PLATFORM_BINARY) == 0) {
        JBLogError("usereboot message not from platform process?");
        return;
    }

    struct statfs fsb = {0};
    if (statfs("/Developer", &fsb) != 0) {
        JBLogError("unable to statfs /Developer, already broken?");
        return;
    }

    if (strcmp(fsb.f_mntonname, "/Developer") != 0)
        return;

    // fix Xcode debugging being broken after the userspace reboot
    // for iOS15 it is too late by the time launchd re-execs itself

    int retval = unmount("/Developer", MNT_FORCE);

    if (retval != 0) {
        JBLogError("unmount /Developer : %d %d,%s", retval, errno, strerror(errno));
    }
}

bool roothide_handle_xpc_msg(xpc_object_t xmsg) {
    audit_token_t clientToken = {0};
    xpc_dictionary_get_audit_token(xmsg, &clientToken);

    if (isBlacklistedToken(&clientToken)) {
        volatile uint64_t routine = xpc_dictionary_get_uint64(xmsg, "routine");
        volatile uint64_t subsystem = xpc_dictionary_get_uint64(xmsg, "subsystem");
        if (subsystem == 2 && routine == 708) {
            volatile char *bundle = NULL;
            volatile const char *name = xpc_dictionary_get_string(xmsg, "name");
            if (name) {
                if (string_has_prefix((const char *)name, "UIKitApplication:")) {
                    bundle = (volatile char *)(name + sizeof("UIKitApplication:") - 1);
                    char *end = strchr((const char *)bundle, '[');
                    if (end) {
                        asprintf((char **)&bundle, "%.*s", (int)(end - (const char *)bundle), (const char *)bundle);
                    } else {
                        bundle = strdup((const char *)bundle);
                    }
                } else {
                    bundle = strdup((const char *)name);
                }
            } else {
                bundle = strdup("");
            }

            volatile int clientPid = audit_token_to_pid(clientToken);
            volatile const char *clientIdentifier = [cachedJobInfo(clientPid, true)[@"identifier"] UTF8String] ?: "";

            volatile bool isSafeBundleIdentifier = is_safe_bundle_identifier((const char *)bundle);
            volatile bool isSelfBundleIdentifier = clientIdentifier[0]
                && string_has_prefix((const char *)bundle, (const char *)clientIdentifier);

            if (name && !isSelfBundleIdentifier && !isSafeBundleIdentifier) {
                xpc_dictionary_set_string(xmsg, "name", "");
            }

            free((void *)bundle);
        } else if (subsystem == 6 && routine == 301) {
            volatile int pid = xpc_dictionary_get_int64(xmsg, "pid");
            volatile int clientPid = audit_token_to_pid(clientToken);

            volatile const char *path = [cachedJobInfo(pid, false)[@"path"] UTF8String] ?: "";
            volatile const char *processIdentifier = [cachedJobInfo(pid, false)[@"identifier"] UTF8String] ?: "";
            volatile const char *clientIdentifier = [cachedJobInfo(clientPid, true)[@"identifier"] UTF8String] ?: "";

            volatile bool isJailbrokenPath = !path[0] || check_path_in_jbroot((const char *)path);
            volatile bool isSafeBundleIdentifier = processIdentifier[0]
                && is_safe_bundle_identifier((const char *)processIdentifier);
            volatile bool isSelfBundleIdentifier = processIdentifier[0] && clientIdentifier[0]
                && string_has_prefix((const char *)processIdentifier, (const char *)clientIdentifier);

            if (pid > 0 && pid != clientPid
                && (isJailbrokenPath || (!isSafeBundleIdentifier && !isSelfBundleIdentifier))) {
                xpc_dictionary_set_int64(xmsg, "pid", INT_MAX);
            }
        } else if (subsystem == 3 && routine == 829) {
            // Coalition queries are censored on the reply path.
        } else {
            if (is_safe_bundle_identifier("com.roothide.manager") || is_safe_bundle_identifier("wiki.qaq.umbra")) {
                launchd_panic("consistency corruption");
            }
        }

        return true;
    }

#ifdef ENABLE_LOGS
    if (xpc_dictionary_get_value(xmsg, "jb-domain") && xpc_dictionary_get_value(xmsg, "action")) {
        const char *description = NULL;
        JBLogDebug("jbserver received xpc message from (%d) %s :\n%s",
                   audit_token_to_pid(clientToken),
                   proc_get_path(audit_token_to_pid(clientToken), NULL),
                   (description = xpc_copy_description(xmsg)));
        if (description)
            free((void *)description);
    }
#endif

    check_usreboot_msg(xmsg);
    return false;
}
