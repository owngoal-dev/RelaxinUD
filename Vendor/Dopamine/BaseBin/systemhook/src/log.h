#ifndef SYSTEMHOOK_LOG_H
#define SYSTEMHOOK_LOG_H

#ifndef DEBUG
#define DEBUG 0
#endif

void systemhook_log_debug(const char *format, ...) __attribute__((format(printf, 1, 2)));
void systemhook_log_error(const char *format, ...) __attribute__((format(printf, 1, 2)));

#define SYSTEMHOOK_LOG_ERROR(...) systemhook_log_error(__VA_ARGS__)
#if DEBUG
#define SYSTEMHOOK_LOG_DEBUG(...) systemhook_log_debug(__VA_ARGS__)
#else
#define SYSTEMHOOK_LOG_DEBUG(...) \
    do { \
        if (0) { \
            systemhook_log_debug(__VA_ARGS__); \
        } \
    } while (0)
#endif

#endif
