#include "jbdomain_systemwide.h"
#include "fork_fix_reprotect.h"
#include "jbserver_global.h"
#include "jbsettings.h"
#include "process_custom_trust.h"

#include <errno.h>
#include <libjailbreak/info.h>
#include <libproc.h>
#include <sandbox.h>
#include <sys/proc_info.h>

#include <libjailbreak/codesign.h>
#include <libjailbreak/jbroot.h>
#include <libjailbreak/kernel.h>
#include <libjailbreak/log.h>
#include <libjailbreak/physrw.h>
#include <libjailbreak/physrw_pte.h>
#include <libjailbreak/primitives.h>
#include <libjailbreak/roothider/signature_policy.h>
#include <libjailbreak/signatures.h>
#include <libjailbreak/trustcache_runtime.h>
#include <libjailbreak/util.h>

#include <bsm/audit.h>
#include <fcntl.h>
#include <libjailbreak/roothider.h>
#include <mach/mach.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <unistd.h>

#include "../../../systemhook/src/relaxin_executable_path.h"

extern au_asid_t audit_token_to_asid(audit_token_t token);

extern bool string_has_prefix(const char *str, const char *prefix);

static int systemwide_get_jbroot(char **rootPathOut) {
    *rootPathOut = strdup(jbinfo(rootPath));
    return 0;
}

static int systemwide_get_boot_uuid(char **bootUUIDOut) {
    const char *launchdUUID = getenv("LAUNCHD_UUID");
    *bootUUIDOut = launchdUUID ? strdup(launchdUUID) : NULL;
    return 0;
}

CS_SuperBlob *siginfo_resolve_superblob(struct siginfo *siginfo, int pid, int fd) {
    if (!siginfo)
        return NULL;
    if (siginfo->source != SIGNATURE_SOURCE_FILE && siginfo->source != SIGNATURE_SOURCE_PROC) {
        return NULL;
    }
    if (siginfo->signature.fs_blob_size == 0 || siginfo->signature.fs_blob_size > CODE_SIGNATURE_MAX_BLOB_SIZE) {
        return NULL;
    }

    size_t superblobSize = siginfo->signature.fs_blob_size;
    CS_SuperBlob *superblob = malloc(superblobSize);
    if (!superblob)
        return NULL;

    bool success = false;

    switch (siginfo->source) {
        case SIGNATURE_SOURCE_FILE: {
            struct stat st = {};

            if (fstat(fd, &st) != 0 || st.st_size < 0)
                break;
            uint64_t fileSize = (uint64_t)st.st_size;
            uint64_t superblobStart = 0;
            if (!roothide_signature_resolve_file_range(siginfo->signature.fs_file_start,
                                                       (uintptr_t)siginfo->signature.fs_blob_start,
                                                       superblobSize,
                                                       fileSize,
                                                       &superblobStart))
                break;

            size_t totalRead = 0;
            while (totalRead < superblobSize) {
                ssize_t amount = pread(fd,
                                       (uint8_t *)superblob + totalRead,
                                       superblobSize - totalRead,
                                       (off_t)(superblobStart + totalRead));
                if (amount > 0) {
                    totalRead += (size_t)amount;
                    continue;
                }
                if (amount < 0 && errno == EINTR)
                    continue;
                break;
            }
            if (totalRead != superblobSize)
                break;

            success = true;
            break;
        }
        case SIGNATURE_SOURCE_PROC: {
            if (!siginfo->signature.fs_blob_start)
                break;
            uint64_t proc = proc_find(pid);

            if (!proc)
                break;
            int readStatus = proc_vreadbuf(proc, siginfo->signature.fs_blob_start, superblob, superblobSize);
            proc_rele(proc);
            if (readStatus != 0)
                break;

            success = true;
            break;
        }
    }
    if (success && !code_signature_superblob_is_valid(superblob, superblobSize)) {
        success = false;
    }

    if (!success) {
        free(superblob);
        superblob = NULL;
    }

    return superblob;
}

int systemwide_trust_file(audit_token_t *processToken, int rfd, struct siginfo *siginfo, size_t siginfoSize) {
    if (siginfo && siginfoSize != sizeof(struct siginfo)) {
        JBLogError("systemwide trust rejected phase=validate-siginfo size=%zu expected=%zu status=%d",
                   siginfoSize,
                   sizeof(struct siginfo),
                   EINVAL);
        return EINVAL;
    }

    pid_t pid = -1;
    int fd = -1;
    if (!processToken) {
        pid = 1;
        fd = dup(rfd);
    } else {
        pid = audit_token_to_pid(*processToken);
        struct vnode_fdinfowithpath vnodeInfo;
        int ok = proc_pidfdinfo(pid, rfd, PROC_PIDFDVNODEPATHINFO, &vnodeInfo, sizeof(vnodeInfo));
        if (ok > 0) {
            fd = open(vnodeInfo.pvip.vip_path, O_RDONLY);
        }
    }

    if (fd < 0) {
        int status = errno ? errno : EBADF;
        JBLogError("systemwide trust failed phase=acquire-fd pid=%d remote-fd=%d status=%d", pid, rfd, status);
        return status;
    }

    char trustPath[PATH_MAX] = {0};
    if (fcntl(fd, F_GETPATH, trustPath) != 0) {
        strlcpy(trustPath, "(fd)", sizeof(trustPath));
    }
    struct statfs fsb;
    int fsr = fstatfs(fd, &fsb);
    if (fsr == 0) {
        // Anything on the rootfs or fakelib mount point can be ignored because it is guaranteed to be in the trust cache.
        if (!strcmp(fsb.f_mntonname, "/") /*|| !strcmp(fsb.f_mntonname, "/usr/lib")*/) {
            close(fd);
            return 0;
        }
    }

    cdhash_t *cdhashes = NULL;
    uint32_t cdhashesCount = 0;
    int preparationStatus = 0;
    bool signatureEligibleForTrust = true;

    if (siginfo) {
        // If siginfo was provided, get the superblob CDHash from it.
        CS_SuperBlob *superblob = siginfo_resolve_superblob(siginfo, pid, fd);
        if (superblob) {
            cdhash_t cdhash;
            if (code_signature_calculate_adhoc_cdhash(superblob, siginfo->signature.fs_blob_size, cdhash)) {
                if (siginfo->source == SIGNATURE_SOURCE_FILE) {
                    char filepath[PATH_MAX] = {0};
                    if (fcntl(fd, F_GETPATH, filepath) != 0) {
                        preparationStatus = errno ? errno : EBADF;
                    } else if (string_has_prefix(filepath, "/private/preboot/Cryptexes/")) {
                        signatureEligibleForTrust = false;
                    } else if (isRemovableBundlePath(filepath) && !hasTrollstoreLiteMarker(filepath)) {
                        signatureEligibleForTrust = false;
                    } else if (ensure_randomized_cdhash_for_slice(filepath,
                                                                  (uint64_t)siginfo->signature.fs_file_start,
                                                                  cdhash)
                               != 0) {
                        preparationStatus = errno ? errno : ENOEXEC;
                        JBLogError("Failed to prepare RootHide signature for %s", filepath);
                    }
                } else if (system_info_uses_sptm()) {
                    // A process-memory blob has no safe on-disk object to normalize.
                    preparationStatus = ENOTSUP;
                }

                bool found = false;
                if (signatureEligibleForTrust && preparationStatus == 0)
                    preparationStatus = trustcache_query_cdhash(cdhash, &found);
                if (signatureEligibleForTrust && preparationStatus == 0 && !found) {
                    cdhashes = malloc(sizeof(cdhash_t));
                    if (cdhashes) {
                        cdhashesCount = 1;
                        memcpy(cdhashes[0], cdhash, sizeof(cdhash));
                    } else {
                        preparationStatus = ENOMEM;
                    }
                }
            }
            free(superblob);
        } else {
            preparationStatus = EINVAL;
        }
    } else {
        // If siginfo was not provided, get the CDHashes of all slices.
        preparationStatus = file_collect_untrusted_cdhashes(fd, &cdhashes, &cdhashesCount);
    }

    int trustStatus = preparationStatus;
    if (trustStatus == 0 && cdhashes && cdhashesCount > 0) {
        trustStatus = trustcache_append_cdhashes(cdhashes, cdhashesCount);
    }
    free(cdhashes);

    if (trustStatus != 0) {
        JBLogError("systemwide trust failed phase=publish pid=%d path=%s entries=%u status=%d",
                   pid,
                   trustPath,
                   cdhashesCount,
                   trustStatus);
    }
    close(fd);
    return trustStatus;
}

static int systemwide_copy_audit_session_port(audit_token_t processToken, mach_port_t *portOut) {
    if (!portOut)
        return EINVAL;
    *portOut = MACH_PORT_NULL;

    if (__builtin_available(iOS 17.0, *)) {
        au_asid_t asid = audit_token_to_asid(processToken);
        if (asid == AU_DEFAUDITSID)
            return 0;
        if (audit_session_port(asid, portOut) != 0) {
            return errno ? errno : EIO;
        }
        return MACH_PORT_VALID(*portOut) ? 0 : EIO;
    }
    return 0;
}

static int systemwide_update_proc_saved_ids(uint64_t proc,
                                            pid_t pid,
                                            const char *procPath,
                                            const struct proc_ucred_identity *identity,
                                            bool updateUid,
                                            bool updateGid) {
    if (!proc || !procPath || !identity)
        return EINVAL;

    int status = 0;
    if (updateUid) {
        status = kwrite32(proc + koffsetof(proc, svuid), identity->svuid);
        uint32_t observedSvuid = 0;
        if (status == 0) {
            status = kreadbuf(proc + koffsetof(proc, svuid), &observedSvuid, sizeof(observedSvuid));
            if (status == 0 && observedSvuid != identity->svuid) {
                status = EIO;
            }
        }
        if (status != 0) {
            JBLogError("identity finalize failed phase=saved-id " "field=svuid " "pid=%d path=%s value=%u status=%d",
                       pid,
                       procPath,
                       identity->svuid,
                       status);
            return status;
        }
    }
    if (updateGid) {
        status = kwrite32(proc + koffsetof(proc, svgid), identity->svgid);
        uint32_t observedSvgid = 0;
        if (status == 0) {
            status = kreadbuf(proc + koffsetof(proc, svgid), &observedSvgid, sizeof(observedSvgid));
            if (status == 0 && observedSvgid != identity->svgid) {
                status = EIO;
            }
        }
        if (status != 0) {
            JBLogError("identity finalize failed phase=saved-id " "field=svgid " "pid=%d path=%s value=%u status=%d",
                       pid,
                       procPath,
                       identity->svgid,
                       status);
            return status;
        }
    }
    return 0;
}

static int systemwide_clear_proc_sugid(uint64_t proc, pid_t pid, const char *procPath) {
    if (!proc || !procPath)
        return EINVAL;

    uint32_t flag = 0;
    int status = kreadbuf(proc + koffsetof(proc, flag), &flag, sizeof(flag));
    if (status != 0) {
        JBLogError("identity finalize failed phase=p-sugid-read " "pid=%d path=%s status=%d", pid, procPath, status);
        return status;
    }

    if ((flag & P_SUGID) != 0) {
        status = kwrite32(proc + koffsetof(proc, flag), flag & ~P_SUGID);
        if (status != 0) {
            JBLogError("identity finalize failed phase=p-sugid-write " "pid=%d path=%s status=%d",
                       pid,
                       procPath,
                       status);
            return status;
        }
    }

    uint32_t observedFlag = 0;
    status = kreadbuf(proc + koffsetof(proc, flag), &observedFlag, sizeof(observedFlag));
    if (status == 0 && (observedFlag & P_SUGID) != 0)
        status = EIO;
    if (status != 0) {
        JBLogError("identity finalize failed phase=p-sugid-verify " "pid=%d path=%s flag=0x%x status=%d",
                   pid,
                   procPath,
                   observedFlag,
                   status);
        return status;
    }

    return 0;
}

int systemwide_process_checkin(audit_token_t *processToken,
                               char **rootPathOut,
                               char **bootUUIDOut,
                               char **sandboxExtensionsOut,
                               bool *fullyDebuggedOut,
                               bool *usesSPTMOut) {
    // Fetch process info
    pid_t pid = audit_token_to_pid(*processToken);
    char procPath[4 * MAXPATHLEN];
    if (proc_pidpath(pid, procPath, sizeof(procPath)) <= 0) {
        return -1;
    }

    // Find proc in kernelspace
    uint64_t proc = proc_find(pid);
    if (!proc) {
        return -1;
    }

    // Get the jailbreak root and boot UUID.
    systemwide_get_jbroot(rootPathOut);
    systemwide_get_boot_uuid(bootUUIDOut);

    /************************************ RootHide specific ************************************************/
    uint32_t csflags = 0;
    csops(pid, CS_OPS_STATUS, &csflags, sizeof(csflags));
    bool isPlatformProcess = (csflags & CS_PLATFORM_BINARY) != 0;

    // Generate sandbox extensions for the requesting process
    *sandboxExtensionsOut = generate_sandbox_extensions(processToken, isPlatformProcess);
    if (!(*sandboxExtensionsOut)) {
        JBLogError("Failed to generate sandbox extensions for process %d", pid);
        proc_rele(proc);
        return EACCES;
    }

    bool isApplication = isRemovableBundlePath(procPath) || isSubPathOf(procPath, JBROOT_PATH("/Applications"));
    bool fullyDebugged = false;
    if (isApplication) {
        /*************************************** RootHide specific *********************************/

        // This is an app, enable CS_DEBUGGED based on user preference
        if (jbsetting(markAppsAsDebugged)) {
            fullyDebugged = true;
        }
    }
    *fullyDebuggedOut = fullyDebugged;
    *usesSPTMOut = system_info_uses_sptm();

    // Allow invalid pages
    int status = cs_allow_invalid(proc, fullyDebugged);
    if (status != 0) {
        JBLogError("process checkin failed phase=codesign pid=%d path=%s status=%d", pid, procPath, status);
        proc_rele(proc);
        return status;
    }

    // Fix setuid
    struct stat sb;
    int statStatus = stat(procPath, &sb);
    if (statStatus == 0) {
        if (S_ISREG(sb.st_mode) && (sb.st_mode & (S_ISUID | S_ISGID))) {
            struct proc_ucred_identity originalIdentity = {0};
            status = proc_read_ucred_identity(proc, &originalIdentity);
            if (status != 0) {
                JBLogError("process checkin failed phase=ucred-read pid=%d path=%s status=%d", pid, procPath, status);
                proc_rele(proc);
                return status;
            }
            struct proc_ucred_identity desiredIdentity = originalIdentity;
            if (sb.st_mode & S_ISUID) {
                desiredIdentity.euid = sb.st_uid;
                desiredIdentity.svuid = sb.st_uid;
            }
            if (sb.st_mode & S_ISGID) {
                desiredIdentity.egid = sb.st_gid;
                desiredIdentity.svgid = sb.st_gid;
                desiredIdentity.groups[0] = sb.st_gid;
            }
            bool identityChanged = originalIdentity.euid != desiredIdentity.euid
                || originalIdentity.svuid != desiredIdentity.svuid || originalIdentity.egid != desiredIdentity.egid
                || originalIdentity.svgid != desiredIdentity.svgid
                || originalIdentity.groups[0] != desiredIdentity.groups[0];
            if (identityChanged) {
                mach_port_t auditSessionPort = MACH_PORT_NULL;
                status = systemwide_copy_audit_session_port(*processToken, &auditSessionPort);
                if (status != 0) {
                    JBLogError("process checkin failed phase=audit-session " "pid=%d path=%s asid=%u status=%d",
                               pid,
                               procPath,
                               audit_token_to_asid(*processToken),
                               status);
                    proc_rele(proc);
                    return status;
                }
                status = proc_ucred_update_content(proc,
                                                   procPath,
                                                   &desiredIdentity,
                                                   auditSessionPort,
                                                   PROC_UCRED_AUDIT_PRESERVE);
                if (MACH_PORT_VALID(auditSessionPort)) {
                    mach_port_deallocate(mach_task_self(), auditSessionPort);
                }
                if (status != 0) {
                    JBLogError("process checkin failed phase=setid pid=%d path=%s status=%d", pid, procPath, status);
                    proc_rele(proc);
                    return status;
                }
            }

            status = systemwide_update_proc_saved_ids(proc,
                                                      pid,
                                                      procPath,
                                                      &desiredIdentity,
                                                      (sb.st_mode & S_ISUID) != 0,
                                                      (sb.st_mode & S_ISGID) != 0);
            if (status != 0) {
                proc_rele(proc);
                return status;
            }

            status = systemwide_clear_proc_sugid(proc, pid, procPath);
            if (status != 0) {
                proc_rele(proc);
                return status;
            }
        }
    } else {
        JBLogError("process checkin phase=stat pid=%d path=%s errno=%d", pid, procPath, errno);
    }

    if (__builtin_available(iOS 16.0, *)) {
        // In iOS 16+ there is a super annoying security feature called Protobox
        // Amongst other things, it allows for a process to have a syscall mask
        // If a process calls a syscall it's not allowed to call, it immediately crashes
        // Because for tweaks and hooking this is unacceptable, we update these masks to be 1 for all syscalls on all processes
        // That will at least get rid of the syscall mask part of Protobox
        status = proc_allow_all_syscalls(proc);
        if (status != 0) {
            JBLogError("process checkin failed phase=syscall-filter pid=%d path=%s status=%d", pid, procPath, status);
            proc_rele(proc);
            return status;
        }

        // Some processes also have a filter for mach messages, fortunately there is one allowed message id that can be used for the check-in
        // Then we remove the filter to make other message ids accessible afterwards aswell
        status = proc_remove_msg_filter(proc);
        if (status != 0) {
            JBLogError("process checkin failed phase=message-filter pid=%d path=%s status=%d", pid, procPath, status);
            proc_rele(proc);
            return status;
        }
    }

    // For whatever reason after SpringBoard has restarted, AutoFill and other stuff stops working
    // The fix is to always also restart the kbd daemon alongside SpringBoard
    // Seems to be something sandbox related where kbd doesn't have the right extensions until restarted
    if (strcmp(procPath, "/System/Library/CoreServices/SpringBoard.app/SpringBoard") == 0) {
        static bool springboardStartedBefore = false;
        if (!springboardStartedBefore) {
            // Ignore the first SpringBoard launch after userspace reboot
            // This fix only matters when SpringBoard gets restarted during runtime
            springboardStartedBefore = true;
        } else {
            dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{
                killall("/System/Library/TextInput/kbd", SIGKILL);
            });
        }
    }
    // Relaxin is spawned with saved root; remove its sandbox and grant CS_PLATFORM_BINARY.
    // This lets its buttons work when jailbroken.
    else if (isRemovableBundlePath(procPath) && is_relaxin_executable_path(procPath)) {
        // platformize
        status = proc_csflags_set(proc, CS_PLATFORM_BINARY);
        if (status != 0) {
            proc_rele(proc);
            return status;
        }

        /********************* RootHide specific ********************/
        status = proc_csflags_set(proc, CS_INSTALLER);
        if (status != 0) {
            proc_rele(proc);
            return status;
        }
        /*************************************************************/
    }

#ifdef __arm64e__
    // On arm64e every image has a trust level associated with it. Allow ad hoc
    // signed binaries to request a different level through the
    // "jb.pmap_cs.custom_trust" entitlement.
    int customTrustStatus = process_custom_trust_apply(processToken);
    if (customTrustStatus != 0) {
        JBLogError("process checkin failed phase=txm-custom-trust pid=%d path=%s status=%d",
                   pid,
                   procPath,
                   customTrustStatus);
    }
#endif

    proc_rele(proc);
    return 0;
}

static int systemwide_read_pointer(uint64_t address, uint64_t *value) {
    uint64_t rawValue = 0;
    int status = kreadbuf(address, &rawValue, sizeof(rawValue));
    if (status != 0)
        return status;
    *value = UNSIGN_PTR(rawValue);
    return 0;
}

struct fork_fix_attempt {
    const char *failureStage;
    int failureStatus;
    bool retryable;
    unsigned attemptNumber;
    uint32_t parentEntryCount;
    uint32_t childEntryCount;
    uint32_t parentIndex;
    uint32_t childIndex;
    uint64_t parentEntry;
    uint64_t childEntry;
    uint64_t failureAddress;
    size_t failureSize;
    uint64_t failureStart;
    uint64_t failureEnd;
    uint64_t failureNext;
};

struct fork_fix_entry {
    uint64_t next;
    uint64_t start;
    uint64_t end;
    uint64_t flags;
};

static void fork_fix_log_failure(const struct fork_fix_attempt *attempt, pid_t parentPid, pid_t childPid) {
    char resolvedParentPath[PROC_PIDPATHINFO_MAXSIZE] = {0};
    const char *parentPath = proc_pidpath(parentPid, resolvedParentPath, sizeof(resolvedParentPath)) > 0
        ? resolvedParentPath
        : "unknown";

    physrw_pte_diagnostics pte = {
        .lastReclaimGroup = -1,
    };
    int pteStatus = physrw_pte_copy_diagnostics(&pte);
    JBLogError(
        "forkfix failure stage=%s status=%d mode=%s parent=%d child=%d path=%s " "attempt=%u retryable=%u entries=%u/%u index=%u/%u entry=0x%llx/0x%llx " "address=0x%llx size=%zu start=0x%llx end=0x%llx next=0x%llx pte-status=%d pte-cache=%llu pte-fresh=%llu " "pte-reclaimed=%llu pte-reclaims=%llu/%llu/%llu pte-acquire-failures=%llu " "pte-last-status=%d pte-last-pa=0x%llx pte-last-reclaim=%d/%d/%d/%u",
        attempt->failureStage ?: "unknown",
        attempt->failureStatus,
        system_info_uses_sptm() ? "sptm" : "ppl",
        parentPid,
        childPid,
        parentPath,
        attempt->attemptNumber,
        attempt->retryable,
        attempt->parentEntryCount,
        attempt->childEntryCount,
        attempt->parentIndex,
        attempt->childIndex,
        attempt->parentEntry,
        attempt->childEntry,
        attempt->failureAddress,
        attempt->failureSize,
        attempt->failureStart,
        attempt->failureEnd,
        attempt->failureNext,
        pteStatus,
        pte.cacheHits,
        pte.freshSlotAssignments,
        pte.reclaimedSlotAssignments,
        pte.reclaimAttempts,
        pte.reclaimSuccesses,
        pte.reclaimFailures,
        pte.acquireFailures,
        pte.lastAcquireStatus,
        pte.lastFailedPhysicalAddress,
        pte.lastReclaimGroup,
        pte.lastReclaimStatus,
        pte.lastReclaimMachStatus,
        pte.lastReclaimStage);
}

static int fork_fix_note_failure(struct fork_fix_attempt *attempt, const char *stage, int status) {
    if (!attempt->failureStage) {
        attempt->failureStage = stage;
        attempt->failureStatus = status;
    }
    return status;
}

static int fork_fix_read(struct fork_fix_attempt *attempt,
                         const char *stage,
                         uint64_t address,
                         void *value,
                         size_t size) {
    int status = kreadbuf(address, value, size);
    if (status == 0)
        return 0;
    if (!attempt->failureStage) {
        attempt->failureAddress = address;
        attempt->failureSize = size;
    }
    return fork_fix_note_failure(attempt, stage, status);
}

static int fork_fix_read_pointer(struct fork_fix_attempt *attempt,
                                 const char *stage,
                                 uint64_t address,
                                 uint64_t *value) {
    uint64_t rawValue = 0;
    int status = fork_fix_read(attempt, stage, address, &rawValue, sizeof(rawValue));
    if (status == 0)
        *value = UNSIGN_PTR(rawValue);
    return status;
}

static int fork_fix_read_map(struct fork_fix_attempt *attempt,
                             const char *stage,
                             uint64_t proc,
                             uint64_t *firstEntry,
                             uint32_t *entryCount,
                             uint64_t *headerOut) {
    uint64_t task = proc_task(proc);
    if (!task)
        return fork_fix_note_failure(attempt, stage, EFAULT);

    uint64_t map = 0;
    int status = fork_fix_read_pointer(attempt, stage, task + koffsetof(task, map), &map);
    if (status != 0)
        return status;
    if (!map)
        return fork_fix_note_failure(attempt, stage, EFAULT);

    uint64_t header = map + koffsetof(vm_map, hdr);
    if (headerOut)
        *headerOut = header;
    status = fork_fix_read(attempt,
                           stage,
                           header + koffsetof(vm_map_header, nentries),
                           entryCount,
                           sizeof(*entryCount));
    if (status != 0)
        return status;
    return fork_fix_read_pointer(attempt, stage, header + koffsetof(vm_map_header, first), firstEntry);
}

static uint64_t fork_fix_dependent_address(uint64_t address, uint64_t previousValue) {
    if (!physrw_full_handoff_enabled() || gPrimitives.kreadbuf || gPrimitives.physreadbuf != physrw_physreadbuf) {
        return address;
    }

    uint64_t dependency = previousValue | 1;
    const uint64_t multiplier = UINT64_C(0x9e3779b97f4a7c15);
    // Delay each entry-field address behind the previous load to disrupt a
    // repeated stride. Paired XORs restore the exact original address.
    asm volatile(
        "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "mul %x1, %x1, %x2\n\t" "eor %x0, %x0, %x1\n\t" "eor %x0, %x0, %x1"
        : "+&r"(address), "+&r"(dependency)
        : "r"(multiplier)
        : "memory");
    return address;
}

static int fork_fix_read_entry(struct fork_fix_attempt *attempt,
                               const char *stage,
                               uint64_t address,
                               struct fork_fix_entry *entry) {
    uint64_t links = address + koffsetof(vm_map_entry, links);
    /* start/end are virtual addresses, not pointers: do not run them through
     * UNSIGN_PTR(), which masks any 39-bit user range endpoint such as the
     * arm64e 0x8000000000 map max_offset down to zero. */
    int status = fork_fix_read_pointer(attempt, stage, links + koffsetof(vm_map_links, next), &entry->next);
    if (status != 0)
        return status;
    status = fork_fix_read(attempt,
                           stage,
                           fork_fix_dependent_address(links + koffsetof(vm_map_links, min), entry->next),
                           &entry->start,
                           sizeof(entry->start));
    if (status != 0)
        return status;
    status = fork_fix_read(attempt,
                           stage,
                           fork_fix_dependent_address(links + koffsetof(vm_map_links, max), entry->start),
                           &entry->end,
                           sizeof(entry->end));
    if (status != 0)
        return status;
    status = fork_fix_read(attempt,
                           stage,
                           fork_fix_dependent_address(address + koffsetof(vm_map_entry, flags), entry->end),
                           &entry->flags,
                           sizeof(entry->flags));
    if (status != 0)
        return status;
    if (entry->end <= entry->start) {
        attempt->failureAddress = address;
        attempt->failureSize = sizeof(*entry);
        attempt->failureStart = entry->start;
        attempt->failureEnd = entry->end;
        attempt->failureNext = entry->next;
        return fork_fix_note_failure(attempt, stage, EFAULT);
    }
    return 0;
}

static int fork_fix_revalidate_entry(struct fork_fix_attempt *attempt,
                                     const char *stage,
                                     uint64_t address,
                                     struct fork_fix_entry *entry) {
    struct fork_fix_entry current = {0};
    int status = fork_fix_read_entry(attempt, stage, address, &current);
    if (status != 0)
        return status;
    if (current.next != entry->next || current.start != entry->start || current.end != entry->end) {
        attempt->failureAddress = address;
        attempt->failureSize = sizeof(current);
        return fork_fix_note_failure(attempt, stage, EAGAIN);
    }

    *entry = current;
    return 0;
}

static uint64_t fork_fix_copy_flags(uint64_t parentFlags, uint64_t childFlags) {
    uint8_t parentProtection = VM_FLAGS_GET_PROT(parentFlags);
    uint8_t parentMaxProtection = VM_FLAGS_GET_MAXPROT(parentFlags);
    VM_FLAGS_SET_PROT(childFlags, parentProtection);
    VM_FLAGS_SET_MAXPROT(childFlags, parentMaxProtection);
#ifdef __arm64e__
    VM_FLAGS_SET_USED_FOR_TPRO(childFlags, VM_FLAGS_GET_USED_FOR_TPRO(parentFlags));
#endif
    if (__builtin_available(iOS 16.0, *))
        VM_FLAGS_SET_XNU_USER_DEBUG(childFlags, VM_FLAGS_GET_XNU_USER_DEBUG(parentFlags));
    return childFlags;
}

static bool fork_fix_flags_match(uint64_t leftFlags, uint64_t rightFlags) {
    return fork_fix_copy_flags(leftFlags, 0) == fork_fix_copy_flags(rightFlags, 0);
}

static int fork_fix_write_changed_flag_bytes(struct fork_fix_attempt *attempt,
                                             uint64_t address,
                                             uint64_t oldFlags,
                                             uint64_t newFlags) {
    // Do not replay unrelated bytes if the entry becomes stale after revalidation.
    uint64_t changedBits = oldFlags ^ newFlags;
    for (size_t byteIndex = 0; changedBits != 0; byteIndex++, changedBits >>= 8) {
        uint8_t changedByte = (uint8_t)changedBits;
        if (changedByte == 0)
            continue;

        uint8_t currentByte = 0;
        uint64_t byteAddress = address + byteIndex;
        int status = fork_fix_read(attempt,
                                   "child-entry-flags-recheck",
                                   byteAddress,
                                   &currentByte,
                                   sizeof(currentByte));
        if (status != 0)
            return status;

        uint8_t desiredByte = (uint8_t)(newFlags >> (byteIndex * 8));
        uint8_t updatedByte = (currentByte & ~changedByte) | (desiredByte & changedByte);
        if (updatedByte == currentByte)
            continue;
        status = kwrite8(byteAddress, updatedByte);
        if (status != 0) {
            attempt->failureAddress = byteAddress;
            attempt->failureSize = sizeof(updatedByte);
            return fork_fix_note_failure(attempt, "child-entry-flags-write", status);
        }
    }

    uint64_t observedFlags = 0;
    int status = fork_fix_read(attempt, "child-entry-flags-readback", address, &observedFlags, sizeof(observedFlags));
    if (status != 0)
        return status;
    if (!fork_fix_flags_match(observedFlags, newFlags)) {
        attempt->retryable = true;
        attempt->failureAddress = address;
        attempt->failureSize = sizeof(observedFlags);
        return fork_fix_note_failure(attempt, "child-entry-flags-readback", EAGAIN);
    }
    return 0;
}

struct fork_trust_lease {
    struct fork_trust_lease *next;
    struct cs_trust_state state;
    size_t holderCount;
};

struct fork_trust_transaction {
    struct fork_trust_transaction *next;
    pid_t pid;
    uint32_t pidVersion;
    struct fork_trust_lease *lease;
};

static pthread_mutex_t forkTrustLock = PTHREAD_MUTEX_INITIALIZER;
static struct fork_trust_transaction *forkTrustTransactions;
static struct fork_trust_lease *forkTrustLeases;

static struct fork_trust_transaction **fork_trust_transaction_slot(pid_t pid, uint32_t pidVersion) {
    struct fork_trust_transaction **slot = &forkTrustTransactions;
    while (*slot && ((*slot)->pid != pid || (*slot)->pidVersion != pidVersion)) {
        slot = &(*slot)->next;
    }
    return slot;
}

static struct fork_trust_lease **fork_trust_lease_slot(uint64_t trustPairAddress) {
    struct fork_trust_lease **slot = &forkTrustLeases;
    while (*slot && (*slot)->state.trust_pair_address != trustPairAddress) {
        slot = &(*slot)->next;
    }
    return slot;
}

int systemwide_fork_fix_prepare(audit_token_t *parentToken) {
    if (!parentToken)
        return EINVAL;
    if (!system_info_uses_sptm())
        return 0;

    pid_t parentPid = audit_token_to_pid(*parentToken);
    if (parentPid <= 0)
        return ESRCH;
    uint32_t parentPidVersion = parentToken->val[7];

    uint64_t parentProc = proc_find(parentPid);
    if (!parentProc)
        return ESRCH;

    struct fork_trust_transaction *transaction = calloc(1, sizeof(*transaction));
    struct fork_trust_lease *newLease = calloc(1, sizeof(*newLease));
    if (!transaction || !newLease) {
        free(transaction);
        free(newLease);
        proc_rele(parentProc);
        return ENOMEM;
    }
    transaction->pid = parentPid;
    transaction->pidVersion = parentPidVersion;

    pthread_mutex_lock(&forkTrustLock);
    struct fork_trust_transaction **existing = fork_trust_transaction_slot(parentPid, parentPidVersion);
    struct cs_trust_state state = {0};
    int status = *existing ? EALREADY : cs_fork_trust_prepare(parentProc, &state);
    if (status == 0) {
        struct fork_trust_lease **leaseSlot = fork_trust_lease_slot(state.trust_pair_address);
        struct fork_trust_lease *lease = *leaseSlot;
        if (!lease) {
            newLease->state = state;
            newLease->holderCount = 1;
            newLease->next = forkTrustLeases;
            forkTrustLeases = newLease;
            lease = newLease;
            newLease = NULL;
        } else {
            lease->holderCount++;
        }
        transaction->lease = lease;
    }
    if (status == 0) {
        transaction->next = forkTrustTransactions;
        forkTrustTransactions = transaction;
        transaction = NULL;
    }
    pthread_mutex_unlock(&forkTrustLock);

    free(transaction);
    free(newLease);
    proc_rele(parentProc);
    if (status != 0) {
        struct fork_fix_attempt attempt = {
            .failureStage = "prepare",
            .failureStatus = status,
        };
        fork_fix_log_failure(&attempt, parentPid, 0);
    }
    return status;
}

int systemwide_fork_fix_restore(audit_token_t *parentToken) {
    if (!parentToken)
        return EINVAL;
    if (!system_info_uses_sptm())
        return 0;

    pid_t parentPid = audit_token_to_pid(*parentToken);
    if (parentPid <= 0)
        return ESRCH;
    uint32_t parentPidVersion = parentToken->val[7];

    pthread_mutex_lock(&forkTrustLock);
    struct fork_trust_transaction **slot = fork_trust_transaction_slot(parentPid, parentPidVersion);
    struct fork_trust_transaction *transaction = *slot;
    struct fork_trust_lease *releasedLease = NULL;
    int status = transaction ? 0 : ENOENT;
    if (status == 0 && transaction->lease->holderCount == 1) {
        struct fork_trust_lease **leaseSlot = fork_trust_lease_slot(transaction->lease->state.trust_pair_address);
        if (*leaseSlot != transaction->lease) {
            status = EFAULT;
        } else {
            status = cs_trust_restore(&transaction->lease->state);
        }
        if (status == 0) {
            releasedLease = transaction->lease;
            *leaseSlot = releasedLease->next;
        }
    } else if (status == 0) {
        transaction->lease->holderCount--;
    }
    if (status == 0) {
        *slot = transaction->next;
    }
    pthread_mutex_unlock(&forkTrustLock);

    if (status == 0) {
        free(releasedLease);
        free(transaction);
    } else {
        struct fork_fix_attempt attempt = {
            .failureStage = "restore",
            .failureStatus = status,
        };
        fork_fix_log_failure(&attempt, parentPid, 0);
    }
    return status;
}

static int fork_fix_pass(struct fork_fix_attempt *attempt,
                         uint64_t parentProc,
                         uint64_t childProc,
                         struct fork_fix_reprotect_list *reprotectList) {
    int status = 0;
    uint32_t childNentries = 0;
    uint64_t childEntry = 0;
    uint64_t childHeader = 0;
    status = fork_fix_read_map(attempt, "child-map", childProc, &childEntry, &childNentries, &childHeader);
    if (status != 0)
        return status;
    attempt->childEntryCount = childNentries;

    uint32_t parentNentries = 0;
    uint64_t parentEntry = 0;
    uint64_t parentHeader = 0;
    status = fork_fix_read_map(attempt, "parent-map", parentProc, &parentEntry, &parentNentries, &parentHeader);
    if (status != 0)
        return status;

    attempt->parentEntryCount = parentNentries;

    uint64_t childFirstEntry = childEntry;
    uint64_t parentFirstEntry = parentEntry;
    uint32_t childIdx = 0;
    uint32_t parentIdx = 0;

    // Hop cap is vm_map_entry count, not Mach-O size: one binary is O(LOAD
    // segments). nentries is an unsynchronized uint32 and is not a watchdog bound.
    enum { kForkFixHopLimit = 16384 };

    while (parentEntry != 0 && childEntry != 0 && parentEntry != parentHeader && childEntry != childHeader
           && (parentIdx == 0 || parentEntry != parentFirstEntry)
           && (childIdx == 0 || childEntry != childFirstEntry) && parentIdx < parentNentries
           && childIdx < childNentries) {
        attempt->parentIndex = parentIdx;
        attempt->childIndex = childIdx;
        attempt->parentEntry = parentEntry;
        attempt->childEntry = childEntry;
        if (parentIdx >= kForkFixHopLimit || childIdx >= kForkFixHopLimit)
            return fork_fix_note_failure(attempt, "entry-walk-limit", EFAULT);

        struct fork_fix_entry childInfo = {0};
        status = fork_fix_read_entry(attempt, "child-entry-snapshot", childEntry, &childInfo);
        if (status != 0)
            return status;

        struct fork_fix_entry parentInfo = {0};
        status = fork_fix_read_entry(attempt, "parent-entry-snapshot", parentEntry, &parentInfo);
        if (status != 0)
            return status;

        if (parentInfo.end <= childInfo.start) {
            parentEntry = parentInfo.next;
            parentIdx++;
            continue;
        }
        if (childInfo.end <= parentInfo.start) {
            childEntry = childInfo.next;
            childIdx++;
            continue;
        }

        if (parentInfo.start > childInfo.start) {
            attempt->retryable = true;
            return fork_fix_note_failure(attempt, "child-entry-parent-gap", EAGAIN);
        }

        uint64_t sourceFlags = parentInfo.flags;
        uint64_t coveredThrough = childInfo.start;
        uint64_t scanParentEntry = parentEntry;
        uint32_t scanParentIdx = parentIdx;
        uint64_t scanFirstEntry = scanParentEntry;
        struct fork_fix_entry scanParentInfo = parentInfo;
        while (coveredThrough < childInfo.end && scanParentEntry != 0 && scanParentEntry != parentHeader
               && scanParentIdx < parentNentries) {
            if (scanParentIdx >= kForkFixHopLimit)
                return fork_fix_note_failure(attempt, "parent-entry-coverage-limit", EFAULT);
            if (scanParentIdx != parentIdx && scanParentEntry == scanFirstEntry)
                return fork_fix_note_failure(attempt, "parent-entry-coverage-cycle", EFAULT);
            if (scanParentInfo.start > coveredThrough || scanParentInfo.end <= coveredThrough) {
                attempt->retryable = true;
                return fork_fix_note_failure(attempt, "child-entry-parent-gap", EAGAIN);
            }
            if (!fork_fix_flags_match(scanParentInfo.flags, sourceFlags))
                return fork_fix_note_failure(attempt, "child-entry-parent-permissions", ENOTSUP);

            coveredThrough = scanParentInfo.end < childInfo.end ? scanParentInfo.end : childInfo.end;
            if (scanParentInfo.end <= childInfo.end) {
                scanParentEntry = scanParentInfo.next;
                scanParentIdx++;
                if (coveredThrough < childInfo.end && scanParentEntry != 0 && scanParentEntry != parentHeader
                    && scanParentIdx < parentNentries) {
                    attempt->parentIndex = scanParentIdx;
                    attempt->parentEntry = scanParentEntry;
                    status = fork_fix_read_entry(attempt, "parent-entry-coverage", scanParentEntry, &scanParentInfo);
                    if (status != 0)
                        return status;
                }
            }
        }
        if (coveredThrough != childInfo.end) {
            attempt->retryable = true;
            return fork_fix_note_failure(attempt, "child-entry-parent-coverage", EAGAIN);
        }

        uint64_t desiredChildFlags = fork_fix_copy_flags(sourceFlags, childInfo.flags);
        if (desiredChildFlags != childInfo.flags) {
            status = fork_fix_revalidate_entry(attempt, "parent-entry-recheck", parentEntry, &parentInfo);
            if (status != 0 || !fork_fix_flags_match(parentInfo.flags, sourceFlags)) {
                attempt->retryable = true;
                return status != 0 ? status : fork_fix_note_failure(attempt, "parent-entry-recheck", EAGAIN);
            }
            status = fork_fix_revalidate_entry(attempt, "child-entry-recheck", childEntry, &childInfo);
            if (status != 0) {
                attempt->retryable = status == EAGAIN || status == EFAULT;
                return status;
            }
            desiredChildFlags = fork_fix_copy_flags(parentInfo.flags, childInfo.flags);
            sourceFlags = parentInfo.flags;
            status = fork_fix_write_changed_flag_bytes(attempt,
                                                       childEntry + koffsetof(vm_map_entry, flags),
                                                       childInfo.flags,
                                                       desiredChildFlags);
            if (status != 0)
                return status;
        }

        if (reprotectList != NULL) {
            uint8_t effectiveProt = VM_FLAGS_GET_PROT(sourceFlags);
            uint8_t effectiveMaxProt = VM_FLAGS_GET_MAXPROT(sourceFlags);
            status = fork_fix_reprotect_collect_entry(reprotectList,
                                                      childInfo.start,
                                                      childInfo.end,
                                                      effectiveProt,
                                                      effectiveMaxProt,
                                                      VM_FLAGS_GET_XNU_USER_DEBUG(sourceFlags));
            if (status != 0) {
                attempt->failureAddress = childInfo.start;
                attempt->failureSize = (size_t)(childInfo.end - childInfo.start);
                return fork_fix_note_failure(attempt, "child-reprotect-alloc", status);
            }
        }

        parentEntry = scanParentEntry;
        parentIdx = scanParentIdx;
        childEntry = childInfo.next;
        childIdx++;
    }

    return 0;
}

static int fork_fix_original(pid_t parentPid, pid_t childPid, uint64_t parentProc, uint64_t childProc) {
    int status = cs_allow_invalid(childProc, false);
    if (status != 0) {
        struct fork_fix_attempt attempt = {
            .failureStage = "allow-invalid",
            .failureStatus = status,
        };
        fork_fix_log_failure(&attempt, parentPid, childPid);
        return status;
    }

    bool needsExecReprotect = fork_fix_needs_exec_reprotect();
    struct fork_fix_reprotect_list reprotectList = {0};

    for (unsigned retry = 0; retry <= 3; retry++) {
        struct fork_fix_attempt attempt = {
            .attemptNumber = retry + 1,
        };
        fork_fix_reprotect_list_reset(&reprotectList);
        status = fork_fix_pass(&attempt, parentProc, childProc, needsExecReprotect ? &reprotectList : NULL);
        if (status == 0) {
            if (needsExecReprotect && reprotectList.count > 0) {
                struct fork_fix_reprotect_error reprotectError = {0};
                status = fork_fix_reprotect_child(childPid, &reprotectList, &reprotectError);
                if (status != 0) {
                    attempt.failureAddress = reprotectError.address;
                    attempt.failureSize = reprotectError.size;
                    fork_fix_note_failure(&attempt,
                                          reprotectError.stage ?: "child-reprotect",
                                          reprotectError.status ?: status);
                    fork_fix_log_failure(&attempt, parentPid, childPid);
                }
            }
            fork_fix_reprotect_list_free(&reprotectList);
            return status;
        }
        if (!attempt.retryable || retry == 3) {
            if (!attempt.failureStage) {
                attempt.failureStage = "unknown";
                attempt.failureStatus = status;
            }
            fork_fix_log_failure(&attempt, parentPid, childPid);
            fork_fix_reprotect_list_free(&reprotectList);
            return status;
        }
    }
    fork_fix_reprotect_list_free(&reprotectList);
    return status;
}

// Search both PIDs in one allproc traversal when possible.
// Keep proc_find's five-attempt limit for a concurrently changing list.
static void systemwide_find_proc_pair(pid_t firstPid, pid_t secondPid, uint64_t *firstProc, uint64_t *secondProc) {
    *firstProc = 0;
    *secondProc = 0;
    for (unsigned attempt = 0; attempt < 5 && (!*firstProc || !*secondProc); attempt++) {
        proc_iterate(^(uint64_t proc, bool *stop) {
            pid_t pid = kread32(proc + koffsetof(proc, pid));
            if (pid == firstPid && !*firstProc)
                *firstProc = proc;
            if (pid == secondPid && !*secondProc)
                *secondProc = proc;
            *stop = *firstProc && *secondProc;
        });
    }
}

int systemwide_fork_fix(audit_token_t *parentToken, uint64_t childPid) {
    int retval = 3;
    pid_t parentPid = audit_token_to_pid(*parentToken);
    struct fork_fix_attempt attempt = {0};
    uint64_t parentProc = 0, childProc = 0;
    systemwide_find_proc_pair(parentPid, (pid_t)childPid, &parentProc, &childProc);

    if (!childProc || !parentProc) {
        attempt.failureStage = "proc-lookup";
        attempt.failureStatus = retval;
        fork_fix_log_failure(&attempt, parentPid, (pid_t)childPid);
        goto out;
    }

    retval = 2;
    uint64_t observedParentProc = 0;
    int status = fork_fix_read_pointer(&attempt,
                                       "child-parent",
                                       childProc + koffsetof(proc, pptr),
                                       &observedParentProc);
    if (status != 0) {
        retval = status;
        fork_fix_log_failure(&attempt, parentPid, (pid_t)childPid);
        goto out;
    }
    // Safety check to ensure we are actually coming from fork.
    if (observedParentProc != parentProc) {
        retval = EACCES;
        attempt.failureStage = "child-parent-mismatch";
        attempt.failureStatus = retval;
        attempt.failureAddress = childProc + koffsetof(proc, pptr);
        attempt.failureSize = sizeof(observedParentProc);
        fork_fix_log_failure(&attempt, parentPid, (pid_t)childPid);
        goto out;
    }

    retval = fork_fix_original(parentPid, (pid_t)childPid, parentProc, childProc);

out:
    if (childProc)
        proc_rele(childProc);
    if (parentProc)
        proc_rele(parentProc);

    return retval;
}

static int systemwide_cs_revalidate(audit_token_t *callerToken) {
    uint64_t callerPid = audit_token_to_pid(*callerToken);
    if (callerPid > 0) {
        uint64_t callerProc = proc_find(callerPid);
        if (callerProc) {
            int status = proc_csflags_set(callerProc, CS_VALID);
            proc_rele(callerProc);
            return status;
        }
    }
    return ESRCH;
}

static int systemwide_validate_direct_child(pid_t callerPid, uint64_t callerProc, pid_t childPid, uint64_t childProc) {
    uint64_t liveCallerProc = 0, liveChildProc = 0;
    systemwide_find_proc_pair(callerPid, childPid, &liveCallerProc, &liveChildProc);
    int status = 0;

    if (!liveCallerProc || !liveChildProc || liveCallerProc != callerProc || liveChildProc != childProc) {
        status = ESRCH;
        goto out;
    }

    uint64_t observedParentProc = 0;
    status = systemwide_read_pointer(childProc + koffsetof(proc, pptr), &observedParentProc);
    if (status == 0 && observedParentProc != callerProc) {
        status = EACCES;
    }

out:
    if (liveChildProc)
        proc_rele(liveChildProc);
    if (liveCallerProc)
        proc_rele(liveCallerProc);
    return status;
}

static int systemwide_persona_fix(audit_token_t *callerToken,
                                  int childPid,
                                  uid_t overwriteUid,
                                  gid_t overwriteGid,
                                  bool resumeChild) {
    bool hasPersonaMgmtEntitlement = false;
    xpc_object_t personaMgmtVal = xpc_copy_entitlement_for_token("com.apple.private.persona-mgmt", callerToken);
    if (personaMgmtVal) {
        if (xpc_get_type(personaMgmtVal) == XPC_TYPE_INT64) {
            hasPersonaMgmtEntitlement = xpc_int64_get_value(personaMgmtVal) == 1;
        } else if (xpc_get_type(personaMgmtVal) == XPC_TYPE_UINT64) {
            hasPersonaMgmtEntitlement = xpc_uint64_get_value(personaMgmtVal) == 1;
        } else if (xpc_get_type(personaMgmtVal) == XPC_TYPE_BOOL) {
            hasPersonaMgmtEntitlement = xpc_bool_get_value(personaMgmtVal);
        }
        xpc_release(personaMgmtVal);
    }

    if (!hasPersonaMgmtEntitlement)
        return EACCES;
    if (childPid <= 0)
        return EINVAL;

    pid_t callerPid = audit_token_to_pid(*callerToken);
    if (callerPid <= 0)
        return EINVAL;
    uint64_t callerProc = 0, childProc = 0;
    systemwide_find_proc_pair(callerPid, childPid, &callerProc, &childProc);
    if (!callerProc || !childProc) {
        if (childProc)
            proc_rele(childProc);
        if (callerProc)
            proc_rele(callerProc);
        return ESRCH;
    }

    int status = systemwide_validate_direct_child(callerPid, callerProc, childPid, childProc);
    if (status != 0) {
        if (status != ESRCH)
            JBLogError("persona fix failed phase=plan caller=%d child=%d " "status=%d", callerPid, childPid, status);
        proc_rele(childProc);
        proc_rele(callerProc);
        return status;
    }

    char childProcPath[4 * MAXPATHLEN] = "<unknown>";
    struct proc_ucred_identity originalIdentity = {0};
    struct proc_ucred_identity desiredIdentity = {0};
    bool identityChanged = false;
    if (proc_pidpath(childPid, childProcPath, sizeof(childProcPath)) <= 0) {
        status = ESRCH;
        goto out;
    }

    status = proc_read_ucred_identity(childProc, &originalIdentity);
    if (status != 0)
        goto out;
    desiredIdentity = originalIdentity;
    if (overwriteUid != (uid_t)-1) {
        desiredIdentity.euid = overwriteUid;
        desiredIdentity.ruid = overwriteUid;
        desiredIdentity.svuid = overwriteUid;
    }
    if (overwriteGid != (gid_t)-1) {
        desiredIdentity.egid = overwriteGid;
        desiredIdentity.rgid = overwriteGid;
        desiredIdentity.svgid = overwriteGid;
        desiredIdentity.groups[0] = overwriteGid;
    }
    identityChanged = originalIdentity.euid != desiredIdentity.euid || originalIdentity.ruid != desiredIdentity.ruid
        || originalIdentity.svuid != desiredIdentity.svuid || originalIdentity.egid != desiredIdentity.egid
        || originalIdentity.rgid != desiredIdentity.rgid || originalIdentity.svgid != desiredIdentity.svgid
        || originalIdentity.groups[0] != desiredIdentity.groups[0];
    if (identityChanged) {
        mach_port_t auditSessionPort = MACH_PORT_NULL;
        status = systemwide_copy_audit_session_port(*callerToken, &auditSessionPort);
        if (status != 0) {
            JBLogError("persona fix failed phase=audit-session caller=%d " "child=%d path=%s asid=%u status=%d",
                       callerPid,
                       childPid,
                       childProcPath,
                       audit_token_to_asid(*callerToken),
                       status);
            goto out;
        }
        status = proc_ucred_update_content(childProc,
                                           childProcPath,
                                           &desiredIdentity,
                                           auditSessionPort,
                                           PROC_UCRED_AUDIT_SYNCHRONIZE);
        if (MACH_PORT_VALID(auditSessionPort)) {
            mach_port_deallocate(mach_task_self(), auditSessionPort);
        }
        if (status != 0)
            goto out;
    }

    status = systemwide_update_proc_saved_ids(childProc,
                                              childPid,
                                              childProcPath,
                                              &desiredIdentity,
                                              overwriteUid != (uid_t)-1,
                                              overwriteGid != (gid_t)-1);
    if (status == 0 && identityChanged) {
        status = systemwide_clear_proc_sugid(childProc, childPid, childProcPath);
    }
    if (status == 0 && resumeChild) {
        status = systemwide_validate_direct_child(callerPid, callerProc, childPid, childProc);
        if (status != 0) {
            if (status != ESRCH) {
                JBLogError("persona fix failed phase=resume-validate caller=%d " "child=%d path=%s status=%d",
                           callerPid,
                           childPid,
                           childProcPath,
                           status);
            }
        } else if (kill(childPid, SIGCONT) != 0) {
            status = errno != 0 ? errno : EIO;
            if (status != ESRCH) {
                JBLogError("persona fix failed phase=resume caller=%d child=%d " "path=%s status=%d",
                           callerPid,
                           childPid,
                           childProcPath,
                           status);
            }
        }
    }

out:
    if (status != 0) {
        int cleanupStatus = 0;
        int validationStatus = systemwide_validate_direct_child(callerPid, callerProc, childPid, childProc);
        if (validationStatus != 0) {
            cleanupStatus = validationStatus;
        } else if (kill(childPid, SIGKILL) != 0 && errno != ESRCH) {
            cleanupStatus = errno != 0 ? errno : EIO;
        }
        if (status != ESRCH || validationStatus != ESRCH) {
            JBLogError(
                "persona fix phase=cleanup caller=%d child=%d path=%s " "validation-status=%d status=%d original-status=%d",
                callerPid,
                childPid,
                childProcPath,
                validationStatus,
                cleanupStatus,
                status);
        }
    }
    proc_rele(childProc);
    proc_rele(callerProc);
    return status;
}

struct jbserver_domain gSystemwideDomain = {
	.permissionHandler = NULL,
	.actions = {
		// JBS_SYSTEMWIDE_GET_JBROOT
		{
			.handler = systemwide_get_jbroot,
			.args = (jbserver_arg[]){
				{ .name = "root-path", .type = JBS_TYPE_STRING, .out = true },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_GET_BOOT_UUID
		{
			.handler = systemwide_get_boot_uuid,
			.args = (jbserver_arg[]){
				{ .name = "boot-uuid", .type = JBS_TYPE_STRING, .out = true },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_TRUST_FILE
		{
			.handler = systemwide_trust_file,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "fd", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "siginfo", .type = JBS_TYPE_DATA, .out = false },
				{ 0 }, // The length of siginfo, which has no name of its own.
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_PROCESS_CHECKIN
		{
			.handler = systemwide_process_checkin,
			.args = (jbserver_arg[]) {
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "root-path", .type = JBS_TYPE_STRING, .out = true },
				{ .name = "boot-uuid", .type = JBS_TYPE_STRING, .out = true },
				{ .name = "sandbox-extensions", .type = JBS_TYPE_STRING, .out = true },
				{ .name = "fully-debugged", .type = JBS_TYPE_BOOL, .out = true },
				{ .name = "uses-sptm", .type = JBS_TYPE_BOOL, .out = true },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_FORK_FIX
		{
			.handler = systemwide_fork_fix,
			.args = (jbserver_arg[]) {
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "child-pid", .type = JBS_TYPE_UINT64, .out = false },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_CS_REVALIDATE
		{
			.handler = systemwide_cs_revalidate,
			.args = (jbserver_arg[]) {
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_JBSETTINGS_GET
		{
			.handler = jbsettings_get,
			.args = (jbserver_arg[]){
				{ .name = "key", .type = JBS_TYPE_STRING, .out = false },
				{ .name = "value", .type = JBS_TYPE_XPC_GENERIC, .out = true },
				{ 0 },
			},
		},
		// JBS_SYSTEMWIDE_PERSONA_FIX
		{
			.handler = systemwide_persona_fix,
			.args = (jbserver_arg[]){
				{ .name = "caller-token", .type = JBS_TYPE_CALLER_TOKEN, .out = false },
				{ .name = "child-pid", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "overwrite-uid", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "overwrite-gid", .type = JBS_TYPE_UINT64, .out = false },
				{ .name = "resume-child", .type = JBS_TYPE_BOOL, .out = false },
				{ 0 },
			},
		},
		{ 0 },
	},
};
