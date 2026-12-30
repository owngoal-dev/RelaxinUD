#ifndef __INLINE_SVC_H
#define __INLINE_SVC_H

#include <mach/mach.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/wait.h>

pid_t wait4_inline(pid_t pid, int *stat_loc, int options, struct rusage *rusage);
int waitpid_inline(pid_t pid, int *result, int flags);
pid_t getpid_inline(void);
mach_msg_return_t mach_msg2_overwrite_inline(mach_msg_header_t *message,
                                             mach_msg_size_t sendSize,
                                             mach_msg_header_t *reply,
                                             mach_msg_size_t replySize,
                                             mach_port_name_t replyPort);
void inline_spin_lock(volatile uint32_t *lock);
void inline_spin_unlock(volatile uint32_t *lock);
void *memcpy_inline(void *destination, const void *source, size_t size);

#endif
