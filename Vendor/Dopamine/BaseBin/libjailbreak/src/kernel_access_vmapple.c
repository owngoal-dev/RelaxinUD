#include "kernel_access.h"

#include <errno.h>

/*
 * The place for the client of the virtual machine's kernel extension. It has to fill in
 * every field of the source. Until it is here, no kernel access can be opened.
 */
int kernel_access_open_vmapple(struct kernel_access_source *source) {
    (void)source;
    return ENOTSUP;
}
