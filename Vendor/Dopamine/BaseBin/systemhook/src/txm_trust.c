#include "txm_trust.h"

#include <libjailbreak/jbclient_mach.h>
#include <mach/mach.h>
#include <stdatomic.h>

#include "litehook.h"
#include "log.h"
#include "private.h"

static atomic_bool gReconcileFailureLogged = false;

static bool executable_source_mapping(mach_port_name_t sourceTask,
                                      mach_vm_address_t sourceAddress,
                                      mach_vm_size_t size) {
    if (sourceTask != mach_task_self() || size == 0)
        return false;

    mach_vm_address_t regionAddress = sourceAddress;
    mach_vm_size_t regionSize = 0;
    natural_t depth = 0;
    vm_region_submap_info_data_64_t info = {0};
    mach_msg_type_number_t count = VM_REGION_SUBMAP_INFO_COUNT_64;
    kern_return_t status = mach_vm_region_recurse(sourceTask,
                                                  &regionAddress,
                                                  &regionSize,
                                                  &depth,
                                                  (vm_region_recurse_info_t)&info,
                                                  &count);
    if (status != KERN_SUCCESS || regionAddress > sourceAddress || regionSize == 0)
        return false;
    if (sourceAddress - regionAddress >= regionSize)
        return false;
    return (info.protection & VM_PROT_EXECUTE) != 0;
}

static void reconcile_executable_source(mach_port_name_t targetTask,
                                        mach_port_name_t sourceTask,
                                        mach_vm_address_t sourceAddress,
                                        mach_vm_size_t size) {
    if (targetTask != mach_task_self() || !executable_source_mapping(sourceTask, sourceAddress, size))
        return;

    int status = jbclient_mach_reconcile_txm_trust();
    if (status == 0)
        return;

    bool expected = false;
    if (atomic_compare_exchange_strong(&gReconcileFailureLogged, &expected, true))
        SYSTEMHOOK_LOG_ERROR("TXM trust reconcile failed before vm_remap: %d", status);
}

static kern_return_t txm_vm_remap(vm_map_t targetTask,
                                  vm_address_t *targetAddress,
                                  vm_size_t size,
                                  vm_address_t mask,
                                  int flags,
                                  vm_map_t sourceTask,
                                  vm_address_t sourceAddress,
                                  boolean_t copy,
                                  vm_prot_t *currentProtection,
                                  vm_prot_t *maximumProtection,
                                  vm_inherit_t inheritance) {
    reconcile_executable_source(targetTask, sourceTask, sourceAddress, size);
    return vm_remap(targetTask,
                    targetAddress,
                    size,
                    mask,
                    flags,
                    sourceTask,
                    sourceAddress,
                    copy,
                    currentProtection,
                    maximumProtection,
                    inheritance);
}

static kern_return_t txm_mach_vm_remap(vm_map_t targetTask,
                                       mach_vm_address_t *targetAddress,
                                       mach_vm_size_t size,
                                       mach_vm_offset_t mask,
                                       int flags,
                                       vm_map_t sourceTask,
                                       mach_vm_address_t sourceAddress,
                                       boolean_t copy,
                                       vm_prot_t *currentProtection,
                                       vm_prot_t *maximumProtection,
                                       vm_inherit_t inheritance) {
    reconcile_executable_source(targetTask, sourceTask, sourceAddress, size);
    return mach_vm_remap(targetTask,
                         targetAddress,
                         size,
                         mask,
                         flags,
                         sourceTask,
                         sourceAddress,
                         copy,
                         currentProtection,
                         maximumProtection,
                         inheritance);
}

void txm_trust_runtime_init(void) {
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, vm_remap, txm_vm_remap, NULL);
    litehook_rebind_symbol(LITEHOOK_REBIND_GLOBAL, mach_vm_remap, txm_mach_vm_remap, NULL);
}
