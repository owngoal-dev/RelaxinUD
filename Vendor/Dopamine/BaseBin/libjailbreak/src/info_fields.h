/*
 * Every fact about the running kernel and this jailbreak, one line each. This is the only
 * list: the struct in info.h, the serialization, the checks and the hand-over to a new
 * BaseBin all come from it. To add a fact, add a line here and set it where its origin says.
 * A value that follows from others has no line. It is a function in info.h.
 *
 *   KFIELD(type, group, name, origin, need, alignment)
 *
 * origin, the one place that sets the value:
 *   FOUND    the kernelcache; whoever analyses it hands it over by the name "group.name"
 *   LIVE     this boot: the running kernel, the access to it, or the installed bootstrap
 *   FIXED    known for a version of XNU, see info.c
 *   SETTING  chosen by the user or by us, set again by each launchd
 * FOUND and LIVE values cannot be had again after a userspace reboot, so an update of
 * BaseBin takes them over from the launchd before it.
 *
 * need: NEEDED if nothing works without the value, OPTIONAL if zero means that this kernel
 * does not have it. What only some kernels need is in check_layout in info_profile.c.
 * alignment is that of the value itself. Symbols are without the slide.
 *
 * No include guard: include this with KFIELD defined, and the other macros where needed.
 */
// clang-format off

#ifndef KGROUP_BEGIN
#define KGROUP_BEGIN(name)
#define KGROUP_END(name)
#endif
#ifndef KSTRUCT_BEGIN
#define KSTRUCT_BEGIN(name)
#define KSTRUCT_END(name)
#endif
#ifndef KVERSION
#define KVERSION(name, need)
#endif

KVERSION(components[0], NEEDED)
KVERSION(components[1], OPTIONAL)
KVERSION(components[2], OPTIONAL)
KVERSION(components[3], OPTIONAL)
KVERSION(components[4], OPTIONAL)
KVERSION(componentCount, OPTIONAL)
KVERSION(revision, OPTIONAL)

KGROUP_BEGIN(kernelConstant)
    KFIELD(uint64_t, kernelConstant, slide, LIVE, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, staticBase, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, staticSptmBase, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, sptmBase, LIVE, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, staticTxmBase, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, txmBase, LIVE, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, virtBase, LIVE, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, physBase, LIVE, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, physSize, LIVE, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, cpuTTEP, LIVE, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, kernel_el, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, T1SZ_BOOT, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelConstant, smrBase, FIXED, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, PT_INDEX_MAX, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, nsysent, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, mach_trap_count, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, PVH_HIGH_FLAGS, FIXED, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, SPTM_NESTED_TYPES, FIXED, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, SPTM_MAPPING_TYPES, FIXED, OPTIONAL, 1)
    KFIELD(uint64_t, kernelConstant, TFRO_PLATFORM, FIXED, OPTIONAL, 1)
KGROUP_END(kernelConstant)

KGROUP_BEGIN(jailbreakInfo)
    KFIELD(char *, jailbreakInfo, rootPath, SETTING, OPTIONAL, 1)
    KFIELD(uint64_t, jailbreakInfo, jbrand, LIVE, OPTIONAL, 1)
KGROUP_END(jailbreakInfo)

KGROUP_BEGIN(jailbreakSettings)
    KFIELD(bool, jailbreakSettings, markAppsAsDebugged, SETTING, OPTIONAL, 1)
    KFIELD(double, jailbreakSettings, jetsamMultiplier, SETTING, OPTIONAL, 1)
KGROUP_END(jailbreakSettings)

KGROUP_BEGIN(kernelSymbol)
    KFIELD(uint64_t, kernelSymbol, allproc, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, gPhysBase, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelSymbol, gPhysSize, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelSymbol, gVirtBase, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelSymbol, ptov_table, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelSymbol, vm_first_phys, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, vm_last_phys, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, pv_head_table, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, ppl_trust_cache_rt, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, boot_os_tc_loaded, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, boot_app_tc_loaded, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, mach_kobj_count, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, developer_mode_enabled, FOUND, NEEDED, 1)
    KFIELD(uint64_t, kernelSymbol, nchashtbl, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, nchashmask, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, sptm_args, FOUND, OPTIONAL, 8)
    KFIELD(uint64_t, kernelSymbol, libsptm_frame_table, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, txm_developer_mode_storage, FOUND, OPTIONAL, 1)
    KFIELD(uint64_t, kernelSymbol, txm_trustcache_root, FOUND, OPTIONAL, 1)
KGROUP_END(kernelSymbol)

KGROUP_BEGIN(kernelStruct)
KSTRUCT_BEGIN(proc)
    KFIELD(uint32_t, kernelStruct.proc, list_next, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, task, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, pptr, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, proc_ro, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.proc, svuid, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, svgid, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, pid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.proc, fd, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, flag, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.proc, textvp, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, ucred, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, csflags, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, memstat_state, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc, struct_size, FOUND, NEEDED, 8)
KSTRUCT_END(proc)

KSTRUCT_BEGIN(proc_ro)
    KFIELD(bool, kernelStruct.proc_ro, exists, FIXED, NEEDED, 1)
    KFIELD(uint32_t, kernelStruct.proc_ro, ucred, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.proc_ro, csflags, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.proc_ro, syscall_filter_mask, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc_ro, mach_trap_filter_mask, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc_ro, mach_kobj_filter_mask, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.proc_ro, t_flags_ro, FIXED, OPTIONAL, 4)
    KFIELD(uint32_t, kernelStruct.proc_ro, task_tokens, FIXED, OPTIONAL, 1)
KSTRUCT_END(proc_ro)

KSTRUCT_BEGIN(task_token_ro_data)
    KFIELD(uint32_t, kernelStruct.task_token_ro_data, audit_token, FIXED, OPTIONAL, 1)
KSTRUCT_END(task_token_ro_data)

KSTRUCT_BEGIN(filedesc)
    KFIELD(uint64_t, kernelStruct.filedesc, ofiles_start, FIXED, OPTIONAL, 1)
KSTRUCT_END(filedesc)

KSTRUCT_BEGIN(fileproc)
    KFIELD(uint32_t, kernelStruct.fileproc, glob, FIXED, OPTIONAL, 1)
KSTRUCT_END(fileproc)

KSTRUCT_BEGIN(fileglob)
    KFIELD(uint32_t, kernelStruct.fileglob, data, FIXED, OPTIONAL, 1)
KSTRUCT_END(fileglob)

KSTRUCT_BEGIN(ucred)
    KFIELD(uint32_t, kernelStruct.ucred, rw, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.ucred, ref, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.ucred, uid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.ucred, ruid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.ucred, svuid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.ucred, groups, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.ucred, rgid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.ucred, svgid, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.ucred, label, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.ucred, audit_session, FIXED, NEEDED, 8)
KSTRUCT_END(ucred)

KSTRUCT_BEGIN(ucred_rw)
    KFIELD(bool, kernelStruct.ucred_rw, exists, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.ucred_rw, weak_ref, FIXED, OPTIONAL, 1)
KSTRUCT_END(ucred_rw)

KSTRUCT_BEGIN(task)
    KFIELD(uint32_t, kernelStruct.task, map, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.task, itk_space, FOUND, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.task, task_tokens, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.task, flags, FIXED, OPTIONAL, 4)
    KFIELD(uint32_t, kernelStruct.task, task_can_transfer_memory_ownership, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.task, security_config, FOUND, OPTIONAL, 1)
KSTRUCT_END(task)

KSTRUCT_BEGIN(ipc_space)
    KFIELD(uint32_t, kernelStruct.ipc_space, table, FIXED, NEEDED, 8)
    KFIELD(bool, kernelStruct.ipc_space, table_uses_smr, FIXED, OPTIONAL, 1)
KSTRUCT_END(ipc_space)

KSTRUCT_BEGIN(ipc_entry)
    KFIELD(uint32_t, kernelStruct.ipc_entry, object, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.ipc_entry, struct_size, FIXED, NEEDED, 8)
KSTRUCT_END(ipc_entry)

KSTRUCT_BEGIN(ipc_port)
    KFIELD(uint32_t, kernelStruct.ipc_port, kobject, FIXED, NEEDED, 8)
KSTRUCT_END(ipc_port)

KSTRUCT_BEGIN(vm_map)
    KFIELD(uint32_t, kernelStruct.vm_map, hdr, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.vm_map, pmap, FOUND, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.vm_map, flags, FIXED, NEEDED, 4)
    KFIELD(uint32_t, kernelStruct.vm_map, flags_switch_protect, FIXED, NEEDED, 1)
    KFIELD(uint32_t, kernelStruct.vm_map, flags_cs_debugged, FIXED, NEEDED, 1)
KSTRUCT_END(vm_map)

KSTRUCT_BEGIN(vm_map_header)
    KFIELD(uint32_t, kernelStruct.vm_map_header, first, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.vm_map_header, nentries, FIXED, NEEDED, 4)
KSTRUCT_END(vm_map_header)

KSTRUCT_BEGIN(vm_map_entry)
    KFIELD(uint32_t, kernelStruct.vm_map_entry, links, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.vm_map_entry, flags, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.vm_map_entry, flags_prot, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.vm_map_entry, flags_maxprot, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.vm_map_entry, flags_xnu_user_debug, FIXED, OPTIONAL, 1)
KSTRUCT_END(vm_map_entry)

KSTRUCT_BEGIN(vm_map_links)
    KFIELD(uint32_t, kernelStruct.vm_map_links, next, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.vm_map_links, min, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.vm_map_links, max, FIXED, NEEDED, 8)
KSTRUCT_END(vm_map_links)

KSTRUCT_BEGIN(pmap)
    KFIELD(uint32_t, kernelStruct.pmap, tte, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap, ttep, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.pmap, pmap_cs_main, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap, txm_addr_space, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap, txm_trust_level, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap, sw_asid, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap, wx_allowed, FIXED, OPTIONAL, 1)
KSTRUCT_END(pmap)

KSTRUCT_BEGIN(txm_address_space)
    KFIELD(uint32_t, kernelStruct.txm_address_space, allows_invalid_code, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.txm_address_space, region_tree_root, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.txm_address_space, main_region, FIXED, OPTIONAL, 1)
KSTRUCT_END(txm_address_space)

KSTRUCT_BEGIN(txm_region)
    KFIELD(uint32_t, kernelStruct.txm_region, code_signature, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.txm_region, left, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.txm_region, right, FIXED, OPTIONAL, 1)
KSTRUCT_END(txm_region)

KSTRUCT_BEGIN(txm_code_signature)
    KFIELD(uint32_t, kernelStruct.txm_code_signature, code_directory_bytes, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.txm_code_signature, fork_trust_pair, FIXED, OPTIONAL, 1)
KSTRUCT_END(txm_code_signature)

KSTRUCT_BEGIN(vnode)
    KFIELD(uint32_t, kernelStruct.vnode, ubc_info, FIXED, OPTIONAL, 1)
KSTRUCT_END(vnode)

KSTRUCT_BEGIN(ubc_info)
    KFIELD(uint32_t, kernelStruct.ubc_info, cs_blobs, FIXED, OPTIONAL, 1)
KSTRUCT_END(ubc_info)

KSTRUCT_BEGIN(cs_blob)
    KFIELD(uint32_t, kernelStruct.cs_blob, next, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.cs_blob, base_offset, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.cs_blob, csm_obj, FIXED, OPTIONAL, 1)
KSTRUCT_END(cs_blob)

KSTRUCT_BEGIN(pmap_cs_region)
    KFIELD(uint32_t, kernelStruct.pmap_cs_region, pmap_cs_region_next, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_region, pmap_cs_region_right, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_region, cd_entry, FIXED, OPTIONAL, 1)
KSTRUCT_END(pmap_cs_region)

KSTRUCT_BEGIN(pmap_cs_code_directory)
    KFIELD(uint32_t, kernelStruct.pmap_cs_code_directory, pmap_cs_code_directory_next, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_code_directory, signing_identifier, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_code_directory, team_identifier, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_code_directory, main_binary, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pmap_cs_code_directory, trust, FIXED, OPTIONAL, 1)
KSTRUCT_END(pmap_cs_code_directory)

KSTRUCT_BEGIN(pt_desc)
    KFIELD(uint32_t, kernelStruct.pt_desc, pmap, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pt_desc, va, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.pt_desc, ptd_info, FIXED, OPTIONAL, 1)
KSTRUCT_END(pt_desc)

KSTRUCT_BEGIN(trustcache)
    KFIELD(uint32_t, kernelStruct.trustcache, nextptr, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.trustcache, prevptr, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.trustcache, type, FIXED, NEEDED, 1)
    KFIELD(uint32_t, kernelStruct.trustcache, size, FIXED, OPTIONAL, 8)
    KFIELD(uint32_t, kernelStruct.trustcache, fileptr, FIXED, NEEDED, 8)
    KFIELD(uint32_t, kernelStruct.trustcache, struct_size, FIXED, NEEDED, 8)
KSTRUCT_END(trustcache)

KSTRUCT_BEGIN(IOSurface)
    KFIELD(uint32_t, kernelStruct.IOSurface, memoryDescriptor, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.IOSurface, ranges, FOUND, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.IOSurface, rangeCount, FOUND, OPTIONAL, 1)
KSTRUCT_END(IOSurface)

KSTRUCT_BEGIN(IOMachPort)
    KFIELD(uint32_t, kernelStruct.IOMachPort, object, FIXED, OPTIONAL, 1)
KSTRUCT_END(IOMachPort)

KSTRUCT_BEGIN(sptm_frame)
    KFIELD(uint32_t, kernelStruct.sptm_frame, type, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.sptm_frame, level, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.sptm_frame, nested_refcnt, FIXED, OPTIONAL, 1)
    KFIELD(uint32_t, kernelStruct.sptm_frame, mapping_refcnt, FIXED, OPTIONAL, 1)
KSTRUCT_END(sptm_frame)
KGROUP_END(kernelStruct)

#undef KFIELD
#undef KVERSION
#undef KGROUP_BEGIN
#undef KGROUP_END
#undef KSTRUCT_BEGIN
#undef KSTRUCT_END
