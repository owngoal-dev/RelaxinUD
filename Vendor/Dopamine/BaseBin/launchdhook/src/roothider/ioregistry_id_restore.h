#ifndef RHID_IOREGISTRY_ID_RESTORE_H
#define RHID_IOREGISTRY_ID_RESTORE_H

#include <bsm/audit.h>
#include <stdint.h>

int rhid_ioregistry_restore_initialize(void);
int rhid_ioregistry_restore_connection(audit_token_t *callerToken, uint64_t connectionName, uint64_t providerName);

#endif
