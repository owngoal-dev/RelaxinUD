#ifndef CRASHREPORTER_H
#define CRASHREPORTER_H

typedef enum {
    kCrashReporterStateNotActive = 0,
    kCrashReporterStateActive = 1,
    kCrashReporterStatePaused = 2
} crash_reporter_state;

void crashreporter_start(void);
void crashreporter_pause(void);
void crashreporter_resume(void);

FILE *crashreporter_open_outfile(const char *source, char **nameOut);
void crashreporter_save_outfile(FILE *f);

#if DEBUG
typedef enum {
    CRASHREPORTER_TEST_SIGNAL_ABORT = 1,
    CRASHREPORTER_TEST_MACH_BAD_ACCESS,
    CRASHREPORTER_TEST_MACH_BREAKPOINT,
    CRASHREPORTER_TEST_MACH_BAD_INSTRUCTION,
    CRASHREPORTER_TEST_IDENTITY_MACH_BAD_ACCESS,
    CRASHREPORTER_TEST_OBJC_EXCEPTION,
} CRASHREPORTER_TEST_ACTION;

int crashreporter_test_trigger(CRASHREPORTER_TEST_ACTION action);
#endif

#endif // CRASHREPORTER_H
