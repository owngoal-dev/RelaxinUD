#ifndef LJB_UTIL_H
#define LJB_UTIL_H

#include "info.h"
#include "jbclient_xpc.h"
#include "jbroot.h"
#include "log.h"
#include "status.h"

#include <spawn.h>
#include <stdbool.h>
#include <stddef.h>

#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 1
extern int posix_spawnattr_set_persona_np(const posix_spawnattr_t *__restrict, uid_t, uint32_t);
extern int posix_spawnattr_set_persona_uid_np(const posix_spawnattr_t *__restrict, uid_t);
extern int posix_spawnattr_set_persona_gid_np(const posix_spawnattr_t *__restrict, uid_t);
extern int posix_spawnattr_set_persona_groups_np(const posix_spawnattr_t *__restrict, int, gid_t *__restrict, uid_t);

#include "roothider.h"

#define min(a, b) (((a) < (b)) ? (a) : (b))
#define max(a, b) (((a) > (b)) ? (a) : (b))

const struct mach_header *get_mach_header(const char *name);
void proc_iterate(void (^itBlock)(uint64_t, bool *));

uint64_t proc_self(void);
uint64_t proc_fd_vnode(uint64_t proc, int fd);
uint64_t task_self(void);
uint64_t vm_map_self(void);
uint64_t pmap_self(void);
uint64_t ttep_self(void);
uint64_t tte_self(void);

uint64_t task_get_ipc_port_table_entry(uint64_t task, mach_port_t port);
uint64_t task_get_ipc_port_object(uint64_t task, mach_port_t port);
uint64_t task_get_ipc_port_kobject(uint64_t task, mach_port_t port);

uint64_t alloc_page_table_unassigned(void);
uint64_t pmap_alloc_page_table(uint64_t pmap, uint8_t level, uint64_t va);
int pmap_expand_range(uint64_t pmap, uint64_t vaStart, uint64_t size);
int pmap_map_in(uint64_t pmap, uint64_t uaStart, uint64_t paStart, uint64_t size);

#ifdef __arm64e__
uint64_t pmap_find_main_binary_code_dir(uint64_t pmap);
uint64_t proc_find_main_binary_code_dir(uint64_t proc);
void proc_set_pmap_cs_custom_trust(uint64_t proc, uint32_t trust);
#endif

uint32_t pmap_cs_trust_string_to_int(const char *trustString);

int proc_allow_all_syscalls(uint64_t proc);
int proc_remove_msg_filter(uint64_t proc);
int proc_ucred_update(uint64_t proc, uint64_t newUcred);
int proc_copy_ucred(uint64_t procCopyFrom, uint64_t procCopyTo);

struct proc_ucred_identity {
    uid_t euid;
    uid_t ruid;
    uid_t svuid;
    gid_t egid;
    gid_t rgid;
    gid_t svgid;
    uid_t gmuid;
    uint32_t flags;
    uint16_t ngroups;
    gid_t groups[NGROUPS_MAX];
};

enum proc_ucred_audit_policy {
    PROC_UCRED_AUDIT_PRESERVE,
    PROC_UCRED_AUDIT_SYNCHRONIZE,
};

int proc_read_ucred_identity(uint64_t proc, struct proc_ucred_identity *identityOut);
int proc_ucred_update_content(uint64_t proc,
                              const char *procPath,
                              const struct proc_ucred_identity *identity,
                              mach_port_t auditSessionPort,
                              enum proc_ucred_audit_policy auditPolicy);

void killall(const char *executablePath, int signal);
int libarchive_read_entry(const char *archivePath,
                          const char *entryPath,
                          void *buffer,
                          size_t bufferSize,
                          size_t *sizeOut);
int libarchive_read_entry_allocated(const char *archivePath, const char *entryPath, void **bufferOut, size_t *sizeOut);
int libarchive_unarchive(const char *fileToExtract, const char *extractionPath);

void thread_caffeinate_start(void);
void thread_caffeinate_stop(void);

void convert_data_to_hex_string(const void *data, size_t size, char *outBuf);
int convert_hex_string_to_data(const char *string, void *outBuf);

/* These return a status (see status.h). The ones that wait include how the process ended. */
int cmd_wait_for_exit(pid_t pid);
int exec_cmd(const char *binary, ...);
int exec_cmd_nowait(pid_t *pidOut, const char *binary, ...);
int exec_cmd_suspended(pid_t *pidOut, const char *binary, ...);
int exec_cmd_env(char **envp, const char *binary, ...);

int jbctl_earlyboot(mach_port_t earlyBootServer, ...);

#define exec_cmd_trusted(x, args...) ({ \
    int retval; \
    int trustStatus = jbclient_trust_file_by_path(x); \
    if(trustStatus == 0) { \
		retval = exec_cmd(x, args); \
	} else { \
		JBLogError("exec_cmd_trusted: trust failed binary=%s: %s; spawn blocked", x, jbstatus_string(trustStatus)); \
		retval = trustStatus; \
	} \
    retval; \
})

char *boot_manifest_hash(void);

#define prebootUUIDPath(path) ({ \
	static char outPath[PATH_MAX]; \
	strlcpy(outPath, "/private/preboot/", PATH_MAX); \
	strlcat(outPath, boot_manifest_hash(), PATH_MAX); \
	strlcat(outPath, path, PATH_MAX); \
	(outPath); \
})

#ifdef __arm64e__
// Kernel vm_map_protect uses UBFX #7,#3; bit 10 is used_for_tpro, not prot.
#define VM_FLAGS_PROT_MASK 0x7ULL
#define VM_FLAGS_USED_FOR_TPRO_BIT 10
#else
#define VM_FLAGS_PROT_MASK 0xFULL
#endif
#define VM_FLAGS_GET_PROT(x)    ((x >> koffsetof(vm_map_entry, flags_prot))    & VM_FLAGS_PROT_MASK)
#define VM_FLAGS_GET_MAXPROT(x) ((x >> koffsetof(vm_map_entry, flags_maxprot)) & 0xFULL);
#define VM_FLAGS_SET_PROT(x, p) \
    x = ((x & ~(VM_FLAGS_PROT_MASK << koffsetof(vm_map_entry, flags_prot))) \
         | (((uint64_t)(p) & VM_FLAGS_PROT_MASK) << koffsetof(vm_map_entry, flags_prot)))
#define VM_FLAGS_SET_MAXPROT(x, p) x = ((x & ~(0xFULL << koffsetof(vm_map_entry, flags_maxprot))) | (((uint64_t)p) << koffsetof(vm_map_entry, flags_maxprot)))
#define VM_FLAGS_GET_XNU_USER_DEBUG(x) ((bool)((x >> koffsetof(vm_map_entry, flags_xnu_user_debug)) & 0x1))
#define VM_FLAGS_SET_XNU_USER_DEBUG(x, b) x = (x & ~(0x1 << koffsetof(vm_map_entry, flags_xnu_user_debug))) | (((uint64_t)b) << koffsetof(vm_map_entry, flags_xnu_user_debug))
#ifdef __arm64e__
#define VM_FLAGS_GET_USED_FOR_TPRO(x) ((bool)(((x) >> VM_FLAGS_USED_FOR_TPRO_BIT) & 1))
#define VM_FLAGS_SET_USED_FOR_TPRO(x, b) \
    x = (((x) & ~(1ULL << VM_FLAGS_USED_FOR_TPRO_BIT)) | ((uint64_t)(!!(b)) << VM_FLAGS_USED_FOR_TPRO_BIT))
#endif

#ifdef __OBJC__
NSString *NSPrebootUUIDPath(NSString *relativePath);
#endif

void JBFixMobilePermissions(void);
int JBSetNonDefaultSystemAppsVisible(bool visible);

#endif
