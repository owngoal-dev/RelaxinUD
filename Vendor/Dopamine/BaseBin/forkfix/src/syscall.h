#include <sys/types.h>

pid_t ffsys_fork(void);

int ffsys_open(const char *path, int flags, mode_t mode);
ssize_t ffsys_read(int fileDescriptor, void *buffer, size_t byteCount);
ssize_t ffsys_write(int fileDescriptor, const void *buffer, size_t byteCount);
int ffsys_close(int fileDescriptor);
pid_t ffsys_getpid(void);
int ffsys_gettimeofday(void *timeValue, void *timeZone);
