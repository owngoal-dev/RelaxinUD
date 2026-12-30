#ifndef JBSERVER_BOOMERANG_H
#define JBSERVER_BOOMERANG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include <bsm/audit.h>
#include <xpc/xpc.h>

#include "jbserver.h"

int boomerang_get_physrw(audit_token_t *clientToken,
                         bool singlePTE,
                         uint64_t pageTableVirtualAddress,
                         uint64_t *singlePTEAsidPtr);
int boomerang_get_sysinfo(xpc_object_t *sysInfoOut);

extern struct jbserver_impl gBoomerangServer;
int jbserver_received_boomerang_xpc_message(struct jbserver_impl *server, xpc_object_t xmsg);

#endif
