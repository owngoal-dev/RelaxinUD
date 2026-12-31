#include "trustcache_compat.h"

#include "trustcache_fs.h"
#include "trustcache_runtime.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int trustcache_entry_compare(const void *leftValue, const void *rightValue) {
    const trustcache_entry_v1 *left = leftValue;
    const trustcache_entry_v1 *right = rightValue;
    return memcmp(left->hash, right->hash, sizeof(left->hash));
}

int trustcache_list_insert(uint64_t tcKaddr) {
    return tcKaddr ? ENOTSUP : EINVAL;
}

int jb_trustcache_append_entries(const trustcache_entry_v1 *entries, uint32_t entryCount) {
    return trustcache_append_entries(entries, entryCount);
}

int jb_trustcache_append_entry(trustcache_entry_v1 entry) {
    return trustcache_append_entries(&entry, 1);
}

int jb_trustcache_append_cdhashes(const cdhash_t *hashes, uint32_t hashCount) {
    return trustcache_append_cdhashes(hashes, hashCount);
}

int jb_trustcache_add_entries(trustcache_entry_v1 *entries, uint32_t entryCount) {
    return trustcache_append_entries(entries, entryCount);
}

int jb_trustcache_add_entry(trustcache_entry_v1 entry) {
    return trustcache_append_entries(&entry, 1);
}

int jb_trustcache_add_cdhashes(cdhash_t *hashes, uint32_t hashCount) {
    return trustcache_append_cdhashes(hashes, hashCount);
}

int jb_trustcache_add_file(const char *filePath) {
    return trustcache_add_file(filePath);
}

int jb_trustcache_add_directory(const char *directoryPath, bool recursive) {
    return trustcache_add_directory(directoryPath, recursive);
}

void jb_trustcache_debug_print(FILE *file) {
    if (!file)
        return;
    xpc_object_t info = NULL;
    int status = trustcache_copy_info(&info);
    if (!info) {
        fprintf(file, "Trust cache info unavailable: %d\n", status);
        return;
    }
    char *description = xpc_copy_description(info);
    if (description) {
        fprintf(file, "%s\n", description);
        free(description);
    }
    if (status != 0)
        fprintf(file, "Trust cache topology is partial: %d\n", status);
    xpc_release(info);
}

int trustcache_file_upload(trustcache_file_v1 *tc) {
    return tc ? ENOTSUP : EINVAL;
}

int trustcache_file_upload_with_uuid(trustcache_file_v1 *tc, uuid_t uuid) {
    return tc && uuid ? ENOTSUP : EINVAL;
}

int trustcache_file_build_from_cdhashes(cdhash_t *hashes, uint32_t hashCount, trustcache_file_v1 **fileOut) {
    if (!hashes || !hashCount || !fileOut)
        return EINVAL;
    *fileOut = NULL;
    if ((size_t)hashCount > (SIZE_MAX - sizeof(trustcache_file_v1)) / sizeof(trustcache_entry_v1))
        return EOVERFLOW;
    size_t size = sizeof(trustcache_file_v1) + (size_t)hashCount * sizeof(trustcache_entry_v1);
    trustcache_file_v1 *file = calloc(1, size);
    if (!file)
        return ENOMEM;
    file->version = 1;
    uuid_generate(file->uuid);
    file->length = hashCount;
    for (uint32_t index = 0; index < hashCount; index++) {
        memcpy(file->entries[index].hash, hashes[index], sizeof(cdhash_t));
        file->entries[index].hash_type = 2;
    }
    qsort(file->entries, hashCount, sizeof(*file->entries), trustcache_entry_compare);
    *fileOut = file;
    return 0;
}

int trustcache_file_build_from_path(const char *path, trustcache_file_v1 **fileOut) {
    if (!path || !fileOut)
        return EINVAL;
    *fileOut = NULL;
    int descriptor = open(path, O_RDONLY | O_CLOEXEC);
    if (descriptor < 0)
        return errno;
    struct stat attributes = {0};
    if (fstat(descriptor, &attributes) != 0) {
        int status = errno;
        close(descriptor);
        return status;
    }
    if (!S_ISREG(attributes.st_mode) || attributes.st_size < (off_t)sizeof(trustcache_file_v1)
        || (uint64_t)attributes.st_size > SIZE_MAX) {
        close(descriptor);
        return EINVAL;
    }
    size_t size = (size_t)attributes.st_size;
    trustcache_file_v1 *file = malloc(size);
    if (!file) {
        close(descriptor);
        return ENOMEM;
    }
    size_t completed = 0;
    while (completed < size) {
        ssize_t amount = read(descriptor, (uint8_t *)file + completed, size - completed);
        if (amount <= 0) {
            int status = amount < 0 ? errno : EIO;
            close(descriptor);
            free(file);
            return status;
        }
        completed += (size_t)amount;
    }
    close(descriptor);
    if ((size_t)file->length > (SIZE_MAX - sizeof(*file)) / sizeof(*file->entries)
        || sizeof(*file) + (size_t)file->length * sizeof(*file->entries) != size) {
        free(file);
        return EINVAL;
    }
    *fileOut = file;
    return 0;
}

bool is_cdhash_trustcached(cdhash_t hash) {
    bool found = false;
    return trustcache_query_cdhash(hash, &found) == 0 && found;
}
