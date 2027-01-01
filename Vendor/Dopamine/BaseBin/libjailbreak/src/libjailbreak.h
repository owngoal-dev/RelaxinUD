#include "info.h"
#include "jbclient_xpc.h"
#include "kernel.h"
#include "primitives.h"
#include "translation.h"
#include "trustcache_compat.h"
#include "trustcache_fs.h"
#include "trustcache_runtime.h"
#include "util.h"

#include "roothider.h"

int jbclient_initialize_kernel_access_internal(bool usePTETransport);
int jbclient_initialize_kernel_access(void);
int jbclient_initialize_primitives_internal(bool usePTETransport);
int jbclient_initialize_primitives(void);
