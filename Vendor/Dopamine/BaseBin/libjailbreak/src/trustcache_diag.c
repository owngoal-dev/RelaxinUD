#include "trustcache_diag.h"

#include <errno.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>

#include "log.h"
#include "status.h"

#define TRUSTCACHE_DIAG_TRUNCATION_MARKER "tc_diag_truncated=true"
#define TRUSTCACHE_DIAG_RESERVE (sizeof("\n" TRUSTCACHE_DIAG_TRUNCATION_MARKER))
#define TRUSTCACHE_DIAG_MAX_RAW_LEN (TRUSTCACHE_DIAG_CAPACITY - TRUSTCACHE_DIAG_RESERVE)
#define TRUSTCACHE_DIAG_VALUE_CAPACITY 512
#define TRUSTCACHE_DIAG_HEX_MAX_BYTES 48

typedef struct {
    char buffer[TRUSTCACHE_DIAG_CAPACITY];
    size_t length;
    bool truncated;
    char signatureFailure[TRUSTCACHE_DIAG_VALUE_CAPACITY];
} trustcache_diag_state;

static _Thread_local trustcache_diag_state gTrustcacheDiag;

static void trustcache_diag_sanitize(char *text) {
    for (char *cursor = text; *cursor != '\0'; cursor++) {
        if (*cursor == '\n' || *cursor == '\r') {
            *cursor = ' ';
        }
    }
}

static void trustcache_diag_append_line_literal(const char *key, const char *value) {
    if (!key || !key[0] || !value) {
        return;
    }

    size_t keyLength = strlen(key);
    size_t valueLength = strlen(value);
    size_t prefixLength = gTrustcacheDiag.length > 0 ? 1 : 0;
    size_t needed = prefixLength + keyLength + 1 + valueLength;

    if (gTrustcacheDiag.length >= TRUSTCACHE_DIAG_MAX_RAW_LEN
        || needed > TRUSTCACHE_DIAG_MAX_RAW_LEN - gTrustcacheDiag.length) {
        gTrustcacheDiag.truncated = true;
        return;
    }

    char *destination = gTrustcacheDiag.buffer + gTrustcacheDiag.length;
    if (prefixLength) {
        *destination++ = '\n';
    }
    memcpy(destination, key, keyLength);
    destination += keyLength;
    *destination++ = '=';
    memcpy(destination, value, valueLength);
    destination += valueLength;
    *destination = '\0';
    gTrustcacheDiag.length += needed;
}

void trustcache_diag_reset(void) {
    int savedErrno = errno;
    gTrustcacheDiag.buffer[0] = '\0';
    gTrustcacheDiag.length = 0;
    gTrustcacheDiag.truncated = false;
    gTrustcacheDiag.signatureFailure[0] = '\0';
    errno = savedErrno;
}

void trustcache_diag_append(const char *key, const char *format, ...) {
    int savedErrno = errno;
    if (!key || !key[0] || !format) {
        errno = savedErrno;
        return;
    }

    char value[TRUSTCACHE_DIAG_VALUE_CAPACITY];
    va_list arguments;
    va_start(arguments, format);
    vsnprintf(value, sizeof(value), format, arguments);
    va_end(arguments);

    trustcache_diag_sanitize(value);
    trustcache_diag_append_line_literal(key, value);
    errno = savedErrno;
}

void trustcache_diag_record_failure(const char *step, int status, const char *format, ...) {
    int savedErrno = errno;
    const char *safeStep = (step && step[0]) ? step : "unknown";
    const char *statusText = jbstatus_string(status);

    char detail[TRUSTCACHE_DIAG_VALUE_CAPACITY];
    detail[0] = '\0';
    if (format && format[0]) {
        va_list arguments;
        va_start(arguments, format);
        vsnprintf(detail, sizeof(detail), format, arguments);
        va_end(arguments);
        trustcache_diag_sanitize(detail);
    }

    trustcache_diag_append_line_literal("tc_fail_step", safeStep);
    trustcache_diag_append_line_literal("tc_fail_status", statusText);
    if (detail[0] != '\0') {
        trustcache_diag_append_line_literal("tc_fail_detail", detail);
        fprintf(stderr, "[trustcache] step=%s status=%s %s\n", safeStep, statusText, detail);
        JBLogError("trustcache step=%s status=%s %s", safeStep, statusText, detail);
    } else {
        fprintf(stderr, "[trustcache] step=%s status=%s\n", safeStep, statusText);
        JBLogError("trustcache step=%s status=%s", safeStep, statusText);
    }
    errno = savedErrno;
}

void trustcache_diag_append_hex(const char *key, const void *bytes, size_t size) {
    int savedErrno = errno;
    if (!key || !key[0] || !bytes || size == 0) {
        errno = savedErrno;
        return;
    }

    size_t count = size > TRUSTCACHE_DIAG_HEX_MAX_BYTES ? TRUSTCACHE_DIAG_HEX_MAX_BYTES : size;
    const uint8_t *raw = bytes;
    char hex[TRUSTCACHE_DIAG_HEX_MAX_BYTES * 3 + 32];
    size_t offset = 0;

    for (size_t index = 0; index < count; index++) {
        if (index > 0 && (index % 8) == 0 && offset + 1 < sizeof(hex)) {
            hex[offset++] = ' ';
        }
        int written = snprintf(hex + offset, sizeof(hex) - offset, "%02x", raw[index]);
        if (written < 0 || (size_t)written >= sizeof(hex) - offset) {
            break;
        }
        offset += (size_t)written;
    }
    if (size > count && offset < sizeof(hex)) {
        snprintf(hex + offset, sizeof(hex) - offset, " ...(%zuB)", size);
    }
    trustcache_diag_append_line_literal(key, hex);
    errno = savedErrno;
}

void trustcache_diag_clear_signature_failure(void) {
    int savedErrno = errno;
    gTrustcacheDiag.signatureFailure[0] = '\0';
    errno = savedErrno;
}

void trustcache_diag_set_signature_failure(const char *step, const char *format, ...) {
    int savedErrno = errno;
    const char *safeStep = (step && step[0]) ? step : "unknown";
    char detail[TRUSTCACHE_DIAG_VALUE_CAPACITY];
    detail[0] = '\0';
    if (format && format[0]) {
        va_list arguments;
        va_start(arguments, format);
        vsnprintf(detail, sizeof(detail), format, arguments);
        va_end(arguments);
        trustcache_diag_sanitize(detail);
    }

    if (detail[0] != '\0') {
        snprintf(gTrustcacheDiag.signatureFailure,
                 sizeof(gTrustcacheDiag.signatureFailure),
                 "%s (%s)",
                 safeStep,
                 detail);
    } else {
        snprintf(gTrustcacheDiag.signatureFailure, sizeof(gTrustcacheDiag.signatureFailure), "%s", safeStep);
    }
    errno = savedErrno;
}

const char *trustcache_diag_signature_failure(void) {
    return gTrustcacheDiag.signatureFailure;
}

size_t trustcache_diag_copy(char *buffer, size_t bufferSize) {
    int savedErrno = errno;
    if (!buffer || bufferSize == 0) {
        errno = savedErrno;
        return 0;
    }
    buffer[0] = '\0';
    if (gTrustcacheDiag.length == 0 && !gTrustcacheDiag.truncated) {
        errno = savedErrno;
        return 0;
    }

    size_t written = 0;
    if (gTrustcacheDiag.truncated) {
        int count = gTrustcacheDiag.length > 0
            ? snprintf(buffer, bufferSize, "%s\n%s", gTrustcacheDiag.buffer, TRUSTCACHE_DIAG_TRUNCATION_MARKER)
            : snprintf(buffer, bufferSize, "%s", TRUSTCACHE_DIAG_TRUNCATION_MARKER);
        written = count > 0 ? ((size_t)count >= bufferSize ? bufferSize - 1 : (size_t)count) : 0;
    } else {
        size_t copyLength = gTrustcacheDiag.length;
        if (copyLength >= bufferSize) {
            copyLength = bufferSize - 1;
        }
        memcpy(buffer, gTrustcacheDiag.buffer, copyLength);
        buffer[copyLength] = '\0';
        written = copyLength;
    }
    errno = savedErrno;
    return written;
}
