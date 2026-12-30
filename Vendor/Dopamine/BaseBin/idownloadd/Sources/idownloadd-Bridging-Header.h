#ifndef IDOWNLOADD_BRIDGING_HEADER_H
#define IDOWNLOADD_BRIDGING_HEADER_H

#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/physrw_pte.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

void bypass_jetsam_for_process(pid_t pid);
uint64_t rlx_idownload_kernel_slide(void);
uint64_t rlx_idownload_kernel_base(void);
bool rlx_idownload_kalloc_supported(void);
int rlx_idownload_kalloc(uint64_t *address, uint64_t size);

#endif
