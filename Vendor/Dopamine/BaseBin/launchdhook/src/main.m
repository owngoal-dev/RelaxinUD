#import "litehook.h"

#import <Foundation/Foundation.h>
#import <dlfcn.h>
#import <errno.h>
#import <libjailbreak/display.h>
#import <libjailbreak/hookd.h>
#import <libjailbreak/kernel.h>
#import <libjailbreak/libjailbreak.h>
#import <libjailbreak/log.h>
#import <libjailbreak/roothider/crashreporter.h>
#import <libjailbreak/trustcache_runtime.h>
#import <libjailbreak/util.h>
#import <mach-o/dyld.h>
#import <os/alloc_once_private.h>
#import <pthread.h>
#import <spawn.h>
#import <substrate.h>
#import <sys/sysctl.h>

#import "../../systemhook/src/common.h"
#import "../../systemhook/src/hookd_external.h"
#import "asl.h"
#import "boomerang.h"
#import "daemon_hook.h"
#import "hookd_provider.h"
#import "ipc_hook.h"
#import "jetsam_hook.h"
#import "signed_trustcache_restore.h"
#import "spawn_hook.h"
#import "update.h"
#import "xpc_hook.h"

bool gInEarlyBoot = true;

#define abort_with_reason(reason_namespace, reason_code, reason_string, reason_flags)  launchd_panic("%s",reason_string)
void roothide_launchd_preinit();
void roothide_launchd_postinit(bool firstLoad);

static int launchd_reload_signed_source(void *context, uint8_t sourceKind) {
    (void)context;
    return launchd_reload_boot_trustcache(sourceKind);
}

// Boot logo drawing invokes IOKit code that can initialize os_log / ASL.
// Temporarily disable ASL so launchd can safely reinitialize logging later.
static void initialize_asl_context(void *rawContext) {
    struct asl_context *aslContext = rawContext;
    aslContext->programName = "unknown";
    aslContext->aslFD = -1;
}

static void exec_with_asl_disabled(void (^block)(void)) {
    struct asl_context *aslContext = os_alloc_once(OS_ALLOC_ONCE_KEY_LIBSYSTEM_PLATFORM_ASL,
                                                   sizeof(struct asl_context),
                                                   initialize_asl_context);
    bool wasEnabled = aslContext->aslEnabled;
    aslContext->aslEnabled = false;
    block();
    aslContext->aslEnabled = wasEnabled;
}

static struct drawctx *gBootLogoDrawContext;
bool gFreeBootLogoBeforeBackboardd;

static void draw_boot_logo(const char *bootLogoPath, const char *phase) {
    if (!bootLogoPath || access(bootLogoPath, R_OK) != 0) {
        JBLogDebug("boot-logo phase=%s skipped status=%d", phase, bootLogoPath ? errno : EINVAL);
        return;
    }

    // Prevent backboardd's teardown spinner from replacing the boot logo.
    terminate_backboardd();
    __block int status = 0;
    __block const char *operation = "create";
    exec_with_asl_disabled(^{
        if (!gBootLogoDrawContext)
            status = drawctx_create(&gBootLogoDrawContext);
        if (status == 0) {
            operation = "draw";
            status = drawctx_draw_image_path(gBootLogoDrawContext, bootLogoPath);
        }
    });
    if (status != 0)
        JBLogError("boot-logo phase=%s operation=%s status=%d", phase, operation, status);
    else
        JBLogDebug("boot-logo phase=%s operation=%s status=0", phase, operation);
}

void free_boot_logo(void) {
    drawctx_free(gBootLogoDrawContext);
    gBootLogoDrawContext = NULL;
}

int (*sysctlbyname_orig)(const char *name,
                         void *oldValue,
                         size_t *oldLengthOut,
                         void *newValue,
                         size_t newLength) = NULL;

int sysctlbyname_hook(const char *name, void *oldValue, size_t *oldLengthOut, void *newValue, size_t newLength) {
    /*********************** RootHide specific ********************/
#ifdef __arm64e__
    if (!__builtin_available(iOS 16.0, tvOS 16.0, visionOS 1.0, *)) {
        if (strcmp(name, "vm.shared_region_pivot") == 0) {
            return 0;
        }
    }
#endif
    /*************************************************************/

    int result = sysctlbyname_orig(name, oldValue, oldLengthOut, newValue, newLength);
    if (!strcmp(name, "kern.willuserspacereboot")) {
        draw_boot_logo(JBROOT_PATH("/basebin/bootlogo.jp2"), "reboot-request");
    }
    return result;
}

__attribute__((constructor)) static void launchdhook_initialize(void) {
    crashreporter_start();
    /********** RootHide specific ********/
    roothide_launchd_preinit();
    /********** RootHide specific ********/

    // Retrieve the jailbreak root path early from our dylib path (<JBROOT>/basebin/launchd) so JBROOT_PATH is
    // available before boomerang_recover_primitives.
    @autoreleasepool {
        Dl_info imageInfo;
        if (dladdr(&launchdhook_initialize, &imageInfo) != 0) {
            NSString *imagePath = [NSString stringWithUTF8String:imageInfo.dli_fname];
            gSystemInfo.jailbreakInfo.rootPath = strdup(
                imagePath.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent.fileSystemRepresentation);
        }
    }

    // Retrieve the jailbreak root path early from our dylib path (<JBROOT>/basebin/launchd) so JBROOT_PATH is
    // available before boomerang_recover_primitives.
    @autoreleasepool {
        Dl_info imageInfo;
        if (dladdr(&launchdhook_initialize, &imageInfo) != 0) {
            NSString *imagePath = [NSString stringWithUTF8String:imageInfo.dli_fname];
            gSystemInfo.jailbreakInfo.rootPath = strdup(
                imagePath.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent.fileSystemRepresentation);
        }
    }

    const char *previousUpdateVersion = getenv("JBUPDATE_PREV_VERSION");
    const char *newUpdateVersion = getenv("JBUPDATE_NEW_VERSION");

    bool firstLoad = false;
    if (getenv("RELAXIN_INITIALIZED") != 0) {
        // If Dopamine was initialized before, we assume we're coming from a userspace reboot

        // Stock bug: These prefs wipe themselves after a reboot (they contain a boot time and this is matched when they're loaded)
        // But on userspace reboots, they apparently do not get wiped as the boot time doesn't change
        // We could try to change the boot time ourselves, but I'm worried of potential side effects
        // So we just wipe the offending preferences ourselves
        // In practice this fixes nano launch daemons not being loaded after the userspace reboot, resulting in certain apple watch features breaking
        if (!access("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRRootCommander.volatile.plist", W_OK)) {
            remove("/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRRootCommander.volatile.plist");
        }
        if (!access(
                "/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRLaunchNotificationController.volatile.plist",
                W_OK)) {
            remove(
                "/var/mobile/Library/Preferences/com.apple.NanoRegistry.NRLaunchNotificationController.volatile.plist");
        }

        draw_boot_logo(JBROOT_PATH("/basebin/bootlogo.jp2"), "early-boot");
        gFreeBootLogoBeforeBackboardd = true;
    } else {
        // Here we should have been injected into a live launchd on the fly
        // In this case, we are not in early boot...
        gInEarlyBoot = false;
        firstLoad = true;
    }

    int recoveryStatus = boomerang_recover_primitives(firstLoad);
    if (recoveryStatus != 0) {
        JBLogError("launchdhook primitive recovery failed first-load=%u status=%d", firstLoad, recoveryStatus);
        if (previousUpdateVersion && newUpdateVersion && recoveryStatus == ENOTSUP) {
            const char *reason = "Relaxin: Incompatible BaseBin system-info profile; a full re-jailbreak is required.";
            abort_with_reason(7, 1, reason, 0);
            return;
        }
        char message[1000];
        snprintf(message,
                 sizeof(message),
                 "Relaxin: Failed to recover primitives (error %d), cannot continue.",
                 recoveryStatus);
        abort_with_reason(7, 1, message, 0);
        return;
    }
    if (previousUpdateVersion && newUpdateVersion) {
        jbupdate_finalize_stage2();
        unsetenv("JBUPDATE_PREV_VERSION");
        unsetenv("JBUPDATE_NEW_VERSION");
    }

    int ownerStatus = trustcache_owner_start(firstLoad, launchd_reload_signed_source, NULL);
    if (ownerStatus != 0) {
        JBLogError("launchdhook trust cache owner start failed first-load=%u status=%d", firstLoad, ownerStatus);
    }

    int codeSigningStatus = cs_allow_invalid(proc_self(), false);
    if (codeSigningStatus != 0) {
        JBLogError("launchdhook runtime code-signing enable failed status=%d", codeSigningStatus);
        return;
    }

    bool hookdAvailable = false;
    if (__builtin_available(iOS 19.0, tvOS 19.0, visionOS 3.0, *))
        hookdAvailable = true;
    if (hookdAvailable) {
        int providerStatus = hookd_provider_init();
        if (providerStatus != 0) {
            launchd_panic("launchdhook hookd provider failed status=%d", providerStatus);
            return;
        }
        litehook_hook_memory = litehook_hook_memory_hookd;
        litehook_hook_function(mach_vm_protect, mach_vm_protect_fixed);
        init_hookd_external_support();
    }

    init_xpc_hooks();
    init_daemon_hooks();
    init_spawn_hooks(firstLoad);
    init_ipc_hooks();
    init_jetsam_hook();
    MSHookFunction((void *)sysctlbyname, (void *)sysctlbyname_hook, (void **)&sysctlbyname_orig);

    // This will ensure launchdhook is always reinjected after userspace reboots
    // As this launchd will pass environ to the next launchd...
    setenv("DYLD_INSERT_LIBRARIES", JBROOT_PATH("/basebin/launchdhook.dylib"), 1);

    // Mark Dopamine as having been initialized before
    setenv("RELAXIN_INITIALIZED", "1", 1);

    // Set an identifier that uniquely identifies this userspace boot
    // Part of rootless v2 spec
    setenv("LAUNCHD_UUID", [NSUUID UUID].UUIDString.UTF8String, 1);

    /********** RootHide specific ********/
    roothide_launchd_postinit(firstLoad);
    /********** RootHide specific ********/
}
