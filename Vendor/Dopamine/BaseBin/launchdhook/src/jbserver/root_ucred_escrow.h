#ifndef ROOT_UCRED_ESCROW_H
#define ROOT_UCRED_ESCROW_H

#include <bsm/audit.h>
#include <stdbool.h>
#include <stdint.h>

int root_ucred_escrow_begin(audit_token_t *clientToken,
                            uint64_t requestedUcred,
                            bool preserveOriginal,
                            uint64_t *originalUcredOut,
                            uint64_t *sourceRuidOut,
                            uint64_t *targetRuidOut,
                            bool *transitionRequiredOut);
int root_ucred_escrow_commit(audit_token_t *clientToken, uint64_t *originalUcredOut);
int root_ucred_escrow_cancel(audit_token_t *clientToken);
int root_ucred_escrow_finish(audit_token_t *clientToken);
int root_ucred_escrow_exchange_expected(audit_token_t *clientToken,
                                        uint64_t requestedUcred,
                                        bool preserveOriginal,
                                        uint64_t expectedCurrentUcred,
                                        uint64_t *originalUcredOut);
int root_ucred_escrow_abandon(audit_token_t *clientToken, uint64_t originalUcred);

#endif
