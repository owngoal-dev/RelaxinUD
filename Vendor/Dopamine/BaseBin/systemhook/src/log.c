#include "log.h"

#include <stdarg.h>
#include <syslog.h>

void JBLogDebugFunction(const char *format, ...) __attribute__((format(printf, 1, 2)));
void JBLogErrorFunction(const char *format, ...) __attribute__((format(printf, 1, 2)));

static void systemhook_vlog(int priority, const char *format, va_list arguments) {
    openlog("systemhook", LOG_PID, LOG_AUTH);
    vsyslog(priority, format, arguments);
    closelog();
}

void systemhook_log_debug(const char *format, ...) {
#if DEBUG
    va_list arguments;
    va_start(arguments, format);
    systemhook_vlog(LOG_DEBUG, format, arguments);
    va_end(arguments);
#else
    (void)format;
#endif
}

void systemhook_log_error(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    systemhook_vlog(LOG_ERR, format, arguments);
    va_end(arguments);
}

void JBLogDebugFunction(const char *format, ...) {
#if DEBUG
    va_list arguments;
    va_start(arguments, format);
    systemhook_vlog(LOG_DEBUG, format, arguments);
    va_end(arguments);
#else
    (void)format;
#endif
}

void JBLogErrorFunction(const char *format, ...) {
    va_list arguments;
    va_start(arguments, format);
    systemhook_vlog(LOG_ERR, format, arguments);
    va_end(arguments);
}
