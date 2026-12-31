#ifndef TRUSTCACHE_FS_H
#define TRUSTCACHE_FS_H

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

int trustcache_add_file(const char *filePath);
int trustcache_add_directory(const char *directoryPath, bool recursive);

#ifdef __cplusplus
}
#endif

#endif
