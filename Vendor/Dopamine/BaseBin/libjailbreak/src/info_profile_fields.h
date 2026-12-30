#ifndef JBINFO_PROFILE_FIELDS_H
#define JBINFO_PROFILE_FIELDS_H

/*
 * Values that describe the running boot and cannot be rediscovered during a
 * userspace reboot. Every BaseBin update must receive these keys from the old
 * launchd through boomerang. Hardcoded and derivable fields deliberately stay
 * out of this list: the new libjailbreak rebuilds them after migration.
 *
 * Keep every newly consumed patch-found/runtime profile value here. The same
 * list is compiled into libjailbreak and emitted into the BaseBin archive for
 * the old launchd to validate before accepting an update.
 */
#define JBINFO_MIGRATION_PROFILE_FIELDS(iterator) \
	iterator(kernelConstant.slide) \
	iterator(kernelConstant.staticBase) \
	iterator(kernelConstant.staticSptmBase) \
	iterator(kernelConstant.sptmBase) \
	iterator(kernelConstant.staticTxmBase) \
	iterator(kernelConstant.txmBase) \
	iterator(kernelConstant.virtBase) \
	iterator(kernelConstant.physBase) \
	iterator(kernelConstant.physSize) \
	iterator(kernelConstant.cpuTTEP) \
	iterator(kernelConstant.kernel_el) \
	iterator(kernelConstant.pointer_mask) \
	iterator(kernelConstant.T1SZ_BOOT) \
	iterator(kernelConstant.ARM_TT_L1_INDEX_MASK) \
	iterator(kernelConstant.PT_INDEX_MAX) \
	iterator(kernelConstant.nsysent) \
	iterator(kernelConstant.mach_trap_count) \
	iterator(jailbreakInfo.jbrand) \
	iterator(kernelSymbol.nchashtbl) \
	iterator(kernelSymbol.nchashmask) \
	iterator(kernelSymbol.launch_env_logging) \
	iterator(kernelSymbol.developer_mode_status) \
	iterator(kernelSymbol.gIORegistryLastID) \
	iterator(kernelSymbol.perfmon_dev_open) \
	iterator(kernelSymbol.vn_kqfilter) \
	iterator(kernelSymbol.kalloc_data_external) \
	iterator(kernelSymbol.kfree_data_external) \
	iterator(kernelSymbol.perfmon_devices) \
	iterator(kernelSymbol.cdevsw) \
	iterator(kernelSymbol.allproc) \
	iterator(kernelSymbol.gPhysBase) \
	iterator(kernelSymbol.gPhysSize) \
	iterator(kernelSymbol.gVirtBase) \
	iterator(kernelSymbol.cpu_ttep) \
	iterator(kernelSymbol.ptov_table) \
	iterator(kernelSymbol.vm_first_phys) \
	iterator(kernelSymbol.vm_first_phys_ppnum) \
	iterator(kernelSymbol.vm_last_phys) \
	iterator(kernelSymbol.pv_head_table) \
	iterator(kernelSymbol.pp_attr_table) \
	iterator(kernelSymbol.vm_page_array_beginning_addr) \
	iterator(kernelSymbol.vm_page_array_ending_addr) \
	iterator(kernelSymbol.ppl_trust_cache_rt) \
	iterator(kernelSymbol.boot_os_tc_loaded) \
	iterator(kernelSymbol.boot_app_tc_loaded) \
	iterator(kernelSymbol.mach_kobj_count) \
	iterator(kernelSymbol.developer_mode_enabled) \
	iterator(kernelSymbol.sptm_args) \
	iterator(kernelSymbol.libsptm_frame_table) \
	iterator(kernelSymbol.txm_trustcache_root) \
	iterator(kernelSymbol.pmap_enter_options_addr) \
	iterator(kernelSymbol.pmap_remove_options) \
	iterator(kernelStruct.proc.struct_size) \
	iterator(kernelStruct.task.security_config) \
	iterator(kernelStruct.task.itk_space) \
	iterator(kernelStruct.vm_map.pmap) \
	iterator(kernelStruct.IOSurface.ranges) \
	iterator(kernelStruct.IOSurface.rangeCount)

/*
 * Version 3 adds gIORegistryLastID.  It is consumed after the first userspace
 * reboot, so both update directions must reject a profile generation that
 * cannot hand the symbol through boomerang.
 */
#define JBINFO_PROFILE_REQUIREMENTS_HEADER "relaxin-system-info-profile-v3"

#endif
