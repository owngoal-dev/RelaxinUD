#ifndef ROOT_MAC_LABEL_H
#define ROOT_MAC_LABEL_H

#include <bsm/audit.h>
#include <stdint.h>

int root_mac_label_set(audit_token_t *clientToken, uint64_t slot, uint64_t newLabel, uint64_t *originalLabelOut);

#endif
