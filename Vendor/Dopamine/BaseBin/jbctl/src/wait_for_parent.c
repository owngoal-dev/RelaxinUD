#include "wait_for_parent.h"

#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int jbctl_wait_for_parent(int *argc, char *argv[]) {
    if (!argc || !argv || *argc < 0)
        return EINVAL;
    if (*argc < 4 || strcmp(argv[*argc - 2], "--waitfor") != 0)
        return 0;

    errno = 0;
    char *end = NULL;
    long parsedDescriptor = strtol(argv[*argc - 1], &end, 10);
    if (errno != 0 || !end || *end != '\0' || parsedDescriptor < 0 || parsedDescriptor > INT_MAX)
        return EINVAL;

    *argc -= 2;
    int descriptor = (int)parsedDescriptor;

    uint8_t ready = 1;
    ssize_t count;
    do {
        count = write(descriptor, &ready, sizeof(ready));
    } while (count < 0 && errno == EINTR);
    if (count != (ssize_t)sizeof(ready)) {
        int status = count < 0 ? (errno ?: EIO) : EIO;
        close(descriptor);
        return status;
    }

    uint8_t release = 0;
    do {
        count = read(descriptor, &release, sizeof(release));
    } while (count < 0 && errno == EINTR);
    int status = count == (ssize_t)sizeof(release) ? 0 : (count == 0 ? ECANCELED : (errno ?: EIO));
    close(descriptor);
    return status;
}
