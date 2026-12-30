#include "hookd_external.h"
#include "common.h"
#include "litehook.h"
#include "private.h"

#include <dlfcn.h>
#include <libjailbreak/jbroot.h>
#include <mach-o/dyld.h>
#include <mach-o/dyld_images.h>
#include <mach-o/getsect.h>
#include <os/log.h>
#include <paths.h>
#include <pthread.h>
#include <ptrauth.h>
#include <stdatomic.h>
#include <substrate.h>
#include <sys/stat.h>
#include <sys/syslimits.h>
#include <util.h>

// ElleKit exposes EKHookMemoryRaw, which can use hookd directly.
// The legacy Frida syscall and thread hooks are available only when explicitly enabled.

#if RELAXIN_LEGACY_FRIDA_HOOKS
#define HOOKD_TRAMPOLINE_PAGE_SIZE 0x4000
#define ARM64_SVC_80 0xd4001001

static uint32_t arm64_gen_b(vm_address_t origin, vm_address_t target) {
    int32_t offset = (target - origin) / 4;

    if (offset < 0) {
        if ((offset & 0b1111110000000000000000000000000) != 0b1111110000000000000000000000000) {
            return 0;
        }
    } else {
        if ((offset & 0b1111110000000000000000000000000) != 0) {
            return 0;
        }
    }

    return 0b00010100000000000000000000000000 | (offset & 0b00000011111111111111111111111111);
}

static int prepare_hookd_svc_trampoline(uint32_t *patchpoint,
                                        uint32_t *shellcode,
                                        uint32_t *trampoline,
                                        uint32_t *replacementInsn) {
    size_t oneShcSize = (size_t)(hook_trampoline_template_end - hook_trampoline_template);
    size_t jmpbackIdx = hook_trampoline_template_jmpback - hook_trampoline_template;
    size_t targetIdx = hook_trampoline_template_target - hook_trampoline_template;
    size_t addressWords = sizeof(uintptr_t) / sizeof(uint32_t);
    if (jmpbackIdx >= oneShcSize || targetIdx >= oneShcSize || oneShcSize - targetIdx < addressWords
        || targetIdx % addressWords != 0 || oneShcSize % addressWords != 0)
        return KERN_FAILURE;

    memcpy(trampoline, hook_trampoline_template, oneShcSize * sizeof(uint32_t));
    *replacementInsn = arm64_gen_b((vm_address_t)patchpoint, (vm_address_t)shellcode);

    uintptr_t intercept = (uintptr_t)ptrauth_strip((void *)hookd_intercept_syscall, ptrauth_key_function_pointer);
    memcpy(&trampoline[targetIdx], &intercept, sizeof(intercept));
    trampoline[jmpbackIdx] = arm64_gen_b((vm_address_t)&shellcode[jmpbackIdx], (vm_address_t)&patchpoint[1]);

    return *replacementInsn && trampoline[jmpbackIdx] ? KERN_SUCCESS : KERN_FAILURE;
}

static int apply_hookd_syscall_patches(uint32_t *textPtr, size_t textSize) {
    if (!textPtr)
        return KERN_INVALID_ARGUMENT;

    size_t trampolineWords = (size_t)(hook_trampoline_template_end - hook_trampoline_template);
    size_t trampolineBytes = trampolineWords * sizeof(uint32_t);
    if (trampolineWords == 0 || trampolineBytes > HOOKD_TRAMPOLINE_PAGE_SIZE)
        return KERN_FAILURE;

    size_t trampolineCapacity = HOOKD_TRAMPOLINE_PAGE_SIZE / trampolineBytes;
    uint32_t *patchpoints[trampolineCapacity];
    size_t patchpointCount = 0;
    for (size_t i = 0; i < (textSize / sizeof(uint32_t)); i++) {
        if (textPtr[i] != ARM64_SVC_80)
            continue;
        if (patchpointCount == trampolineCapacity)
            return KERN_NO_SPACE;
        patchpoints[patchpointCount++] = &textPtr[i];
    }
    if (patchpointCount == 0)
        return KERN_SUCCESS;

    vm_address_t shcPage = 0;
    int status = vm_allocate_nearby(mach_task_self(),
                                    (vm_address_t)textPtr,
                                    (vm_size_t)textSize,
                                    &shcPage,
                                    HOOKD_TRAMPOLINE_PAGE_SIZE,
                                    (1ULL << 27));
    if (status != KERN_SUCCESS)
        return status;

    uint32_t trampolines[patchpointCount * trampolineWords];
    uint32_t replacementInsns[patchpointCount];
    for (size_t i = 0; i < patchpointCount; i++) {
        uint32_t *shellcode = &((uint32_t *)shcPage)[i * trampolineWords];
        status = prepare_hookd_svc_trampoline(patchpoints[i],
                                              shellcode,
                                              &trampolines[i * trampolineWords],
                                              &replacementInsns[i]);
        if (status != KERN_SUCCESS)
            goto unpublished;
    }

    for (size_t i = 0; i < patchpointCount; i++) {
        uint32_t *shellcode = &((uint32_t *)shcPage)[i * trampolineWords];
        status = litehook_hook_memory(shellcode, &trampolines[i * trampolineWords], trampolineBytes);
        if (status != KERN_SUCCESS)
            goto unpublished;
    }

    for (size_t i = 0; i < patchpointCount; i++) {
        status = litehook_hook_memory(patchpoints[i], &replacementInsns[i], sizeof(replacementInsns[i]));
        if (status != KERN_SUCCESS)
            return status;
    }

    return KERN_SUCCESS;

unpublished:
    vm_deallocate(mach_task_self(), shcPage, HOOKD_TRAMPOLINE_PAGE_SIZE);
    return status;
}
#endif

static void image_loaded(const struct mach_header *mh, intptr_t vmaddr_slide) {
    Dl_info imageInfo;
    if (dladdr(mh, &imageInfo) == 0)
        return;

    if (_dyld_shared_cache_contains_path(imageInfo.dli_fname))
        return;

    void *handle = dlopen(imageInfo.dli_fname, RTLD_NOLOAD | RTLD_FIRST);
    if (!handle)
        return;

    void **EKHookMemoryRaw_ptr = dlsym(handle, "EKHookMemoryRaw");
    if (EKHookMemoryRaw_ptr) {
        *EKHookMemoryRaw_ptr = litehook_hook_memory_hookd;
    }
#if RELAXIN_LEGACY_FRIDA_HOOKS
    else {
        const char *paths_to_hook[] = {
            "/usr/lib/frida/frida-agent.dylib",
        };
        for (int k = 0; k < sizeof(paths_to_hook) / sizeof(*paths_to_hook); k++) {
            if (string_has_suffix(imageInfo.dli_fname, paths_to_hook[k])) {
                const struct section_64 *textSect = getsectbynamefromheader_64((const struct mach_header_64 *)mh,
                                                                               "__TEXT",
                                                                               "__text");
                uint32_t *textPtr = (uint32_t *)(textSect->addr + vmaddr_slide);
                apply_hookd_syscall_patches(textPtr, textSect->size);
                break;
            }
        }
    }
#endif
    dlclose(handle);
}

#if RELAXIN_LEGACY_FRIDA_HOOKS
static int find_frida_text(int (^foundHandler)(uint32_t *ptr, size_t size)) {
    mach_port_t task = mach_task_self();
    mach_vm_address_t start = 0x0;
    mach_vm_address_t end = -1;
    int depth = 0;
    for (bool first = true;; first = false) {
        mach_vm_address_t address = start;
        mach_vm_size_t size = 0;
        uint32_t depth0 = depth;
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(task,
                                                  &address,
                                                  &size,
                                                  &depth0,
                                                  (vm_region_recurse_info_t)&info,
                                                  &count);
        if (kr != KERN_SUCCESS || address > end) {
            break;
        }
        if (info.protection & VM_PROT_EXECUTE) {
            // If dyld knows about this region, we can skip it...
            // frida's region is unknown to dyld (hence we even need to find it in the first place)
            Dl_info info;
            if (dladdr((void *)address, &info) == 0) {
                // An easy way to figure out whether what we have is fridas text is to check whether the string "FridaAgent" appears within the first two pages
                if (size >= 0x8000) {
                    const char needle[] = "FridaAgent";
                    if (memmem((const void *)address, 0x8000, needle, sizeof(needle) - 1) != NULL) {
                        int status = foundHandler((uint32_t *)address, size);
                        if (status != KERN_SUCCESS)
                            return status;
                    }
                }
            }
        }
        start = address + size;
    }
    return KERN_SUCCESS;
}

struct frida_thread_start_context {
    atomic_bool in_use;
    void *(*start_routine)(void *);
    void *arg;
};

// Frida enters this hook before pthread TLS exists, so the handoff cannot use malloc.
static struct frida_thread_start_context gFridaThreadStartContexts[8];

static void *pthread_handler_hook(void *opaque) {
    struct frida_thread_start_context *context = opaque;
    void *(*start_routine)(void *) = context->start_routine;
    void *arg = context->arg;
    atomic_store_explicit(&context->in_use, false, memory_order_release);

    int status = find_frida_text(^int(uint32_t *fridaTextPtr, size_t fridaSize) {
        return apply_hookd_syscall_patches(fridaTextPtr, fridaSize);
    });
    if (status != KERN_SUCCESS)
        return NULL;

    return start_routine(arg);
}

int (*_pthread_create_orig)(pthread_t *restrict thread,
                            const pthread_attr_t *restrict attr,
                            typeof(void *(void *)) *start_routine,
                            void *restrict arg,
                            uint32_t whatever);

int _pthread_create_hook(pthread_t *restrict thread,
                         const pthread_attr_t *restrict attr,
                         typeof(void *(void *)) *start_routine,
                         void *restrict arg,
                         uint32_t whatever) {
    if (!get_tpidrr0_el0()) {
        // When frida calls it, it will always be from a thread that doesn't have TPIDRRO_EL0 set
        for (size_t i = 0; i < sizeof(gFridaThreadStartContexts) / sizeof(*gFridaThreadStartContexts); i++) {
            struct frida_thread_start_context *context = &gFridaThreadStartContexts[i];
            bool expected = false;
            if (!atomic_compare_exchange_strong_explicit(&context->in_use,
                                                         &expected,
                                                         true,
                                                         memory_order_acquire,
                                                         memory_order_relaxed)) {
                continue;
            }

            context->start_routine = start_routine;
            context->arg = arg;
            int status = _pthread_create_orig(thread, attr, pthread_handler_hook, context, whatever);
            if (status != 0)
                atomic_store_explicit(&context->in_use, false, memory_order_release);
            return status;
        }
    }

    return _pthread_create_orig(thread, attr, start_routine, arg, whatever);
}
#endif

void init_hookd_external_support(void) {
#if !RELAXIN_LEGACY_FRIDA_HOOKS
    init_memory_hooks();
#endif
    _dyld_register_func_for_add_image(image_loaded);

#if RELAXIN_LEGACY_FRIDA_HOOKS
    // Frida iOS 26 hackfix
    // Frida bundles it's own linker
    // It will remotely map it's agent in via a task port and then at some point invoke pthread_create to spawn a thread that will jump into the agent code
    // At this point we need to intervene by hooking pthread_create and scanning for the agent in memory
    // If we find it, we need to manually apply the hooks to inline syscalls to make it work on iOS 26

    void *_pthread_create_ptr = litehook_find_dsc_symbol("/usr/lib/system/libsystem_pthread.dylib", "__pthread_create");
    if (!_pthread_create_ptr)
        return;

    void *_pthread_create_ptr_unsigned = ptrauth_strip((void *)_pthread_create_ptr, ptrauth_key_function_pointer);

    vm_address_t shcPage;
    vm_allocate(mach_task_self(), &shcPage, 0x4000, VM_FLAGS_ANYWHERE);

    // We cannot get an allocation within 2^21 of _pthread_create, so we cannot use direct branches
    // Our only option is to use 4 mov's into x16 and a br x16
    // This orig trampoline assumes that the first 5 instructions of _pthread_create are PC-independent
    // They should always be, but if that at some point is not the case then we have a problem...
    uint32_t *fridaHookOrigShc = (uint32_t *)shcPage;
    memcpy(fridaHookOrigShc, _pthread_create_ptr_unsigned, sizeof(uint32_t) * 5);
    litehook_hook_function(ptrauth_sign_unauthenticated(&fridaHookOrigShc[5], ptrauth_key_function_pointer, 0),
                           ptrauth_sign_unauthenticated((void *)((uintptr_t)_pthread_create_ptr_unsigned
                                                                 + sizeof(uint32_t) * 5),
                                                        ptrauth_key_function_pointer,
                                                        0));
    _pthread_create_orig = (void *)ptrauth_sign_unauthenticated(fridaHookOrigShc, ptrauth_key_function_pointer, 0);

    litehook_hook_function(_pthread_create_ptr, _pthread_create_hook);
#endif
}
