#ifndef TRUSTCACHE_DIAG_H
#define TRUSTCACHE_DIAG_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define TRUSTCACHE_DIAG_CAPACITY 4096

/*
 * Thread-local structured diagnostics for trust-cache bootstrap, restore, and
 * BaseBin CDHash randomization. Always compiled in (Release and Debug) so
 * failures surface exact sub-phases and raw kernel/header values in the engine
 * failure report without requiring a rebuild or console attachment.
 */
void trustcache_diag_reset(void);
void trustcache_diag_append(const char *key, const char *format, ...) __attribute__((format(printf, 2, 3)));
void trustcache_diag_record_failure(const char *step, int status, const char *format, ...)
    __attribute__((format(printf, 3, 4)));
void trustcache_diag_append_hex(const char *key, const void *bytes, size_t size);

void trustcache_diag_clear_signature_failure(void);
void trustcache_diag_set_signature_failure(const char *step, const char *format, ...)
    __attribute__((format(printf, 2, 3)));
const char *trustcache_diag_signature_failure(void);

/* Copies rendered `key=value` lines (no trailing newline) into buffer. */
size_t trustcache_diag_copy(char *buffer, size_t bufferSize);

#ifdef __cplusplus
}
#endif

#endif
