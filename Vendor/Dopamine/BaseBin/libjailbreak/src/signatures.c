#include "signatures.h"
#include "log.h"
#include "trustcache_runtime.h"

#include <choma/BufferedStream.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>
#include <choma/Fat.h>
#include <choma/FileStream.h>
#include <choma/Host.h>
#include <choma/MachO.h>
#include <choma/MachOByteOrder.h>
#include <choma/MemoryStream.h>
#include <choma/Util.h>
#include <errno.h>
#include <mach-o/dyld.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include "roothider.h"
#include "roothider/signature_policy.h"

struct code_signature_view {
    MemoryStream *stream;
    uint64_t offset;
    size_t size;
};

struct code_signature_blob_range {
    uint32_t offset;
    uint32_t size;
    uint32_t magic;
};

static int code_signature_view_read(const struct code_signature_view *view,
                                    uint64_t offset,
                                    size_t size,
                                    void *bytesOut) {
    if (!view || !view->stream || !bytesOut || offset > view->size || size > view->size - offset)
        return ENOEXEC;
    return memory_stream_read(view->stream, view->offset + offset, size, bytesOut) == 0 ? 0 : EIO;
}

static int code_signature_validate_and_find_blob(const struct code_signature_view *view,
                                                 const uint32_t *slotType,
                                                 struct code_signature_blob_range *blobRangeOut) {
    if (!view || view->size < sizeof(CS_SuperBlob) || view->size > CODE_SIGNATURE_MAX_BLOB_SIZE)
        return ENOEXEC;

    CS_SuperBlob header = {0};
    if (code_signature_view_read(view, 0, sizeof(header), &header) != 0)
        return EIO;

    uint32_t magic = BIG_TO_HOST(header.magic);
    uint32_t length = BIG_TO_HOST(header.length);
    uint32_t count = BIG_TO_HOST(header.count);
    if (magic != CSMAGIC_EMBEDDED_SIGNATURE && magic != CSMAGIC_DETACHED_SIGNATURE)
        return ENOEXEC;
    if (length < sizeof(CS_SuperBlob) || length > view->size)
        return ENOEXEC;
    if (count > (length - sizeof(CS_SuperBlob)) / sizeof(CS_BlobIndex))
        return ENOEXEC;

    size_t indexTableEnd = sizeof(CS_SuperBlob) + ((size_t)count * sizeof(CS_BlobIndex));
    bool found = false;
    struct code_signature_blob_range foundRange = {0};
    for (uint32_t index = 0; index < count; index++) {
        CS_BlobIndex blobIndex = {0};
        size_t indexOffset = sizeof(CS_SuperBlob) + ((size_t)index * sizeof(CS_BlobIndex));
        if (code_signature_view_read(view, indexOffset, sizeof(blobIndex), &blobIndex) != 0)
            return EIO;

        uint32_t type = BIG_TO_HOST(blobIndex.type);
        uint32_t blobOffset = BIG_TO_HOST(blobIndex.offset);
        if (blobOffset < indexTableEnd || blobOffset > length - sizeof(CS_GenericBlob))
            return ENOEXEC;

        CS_GenericBlob blobHeader = {0};
        if (code_signature_view_read(view, blobOffset, sizeof(blobHeader), &blobHeader) != 0)
            return EIO;
        uint32_t blobLength = BIG_TO_HOST(blobHeader.length);
        if (blobLength < sizeof(CS_GenericBlob) || blobLength > length - blobOffset)
            return ENOEXEC;

        if (!found && slotType && type == *slotType) {
            foundRange = (struct code_signature_blob_range){
                .offset = blobOffset,
                .size = blobLength,
                .magic = BIG_TO_HOST(blobHeader.magic),
            };
            found = true;
        }
    }

    if (slotType && !found)
        return ENOENT;
    if (blobRangeOut)
        *blobRangeOut = foundRange;
    return 0;
}

bool code_signature_superblob_is_valid(const void *superblobBytes, size_t availableSize) {
    if (!superblobBytes)
        return false;
    MemoryStream *stream = buffered_stream_init_from_buffer_nocopy((void *)superblobBytes, availableSize, 0);
    if (!stream)
        return false;
    struct code_signature_view view = {
        .stream = stream,
        .size = availableSize,
    };
    bool valid = code_signature_validate_and_find_blob(&view, NULL, NULL) == 0;
    memory_stream_free(stream);
    return valid;
}

int macho_copy_xml_entitlements(MachO *macho,
                                code_signature_range_t *signatureRangeOut,
                                void **payloadOut,
                                size_t *payloadSizeOut) {
    if (!macho || !payloadOut || !payloadSizeOut)
        return EINVAL;
    if (signatureRangeOut)
        *signatureRangeOut = (code_signature_range_t){0};
    *payloadOut = NULL;
    *payloadSizeOut = 0;

    uint32_t signatureOffset = 0;
    uint32_t signatureSize = 0;
    uint64_t sliceSize = macho->archDescriptor.size;
    if (macho_find_code_signature_bounds(macho, &signatureOffset, &signatureSize) != 0
        || signatureSize < sizeof(CS_SuperBlob) || signatureSize > CODE_SIGNATURE_MAX_BLOB_SIZE
        || signatureOffset > sliceSize || signatureSize > sliceSize - signatureOffset) {
        return ENOEXEC;
    }

    struct code_signature_view view = {
        .stream = macho_get_stream(macho),
        .offset = signatureOffset,
        .size = signatureSize,
    };
    struct code_signature_blob_range blobRange = {0};
    uint32_t slotType = CSSLOT_ENTITLEMENTS;
    int status = code_signature_validate_and_find_blob(&view, &slotType, &blobRange);
    if (status != 0)
        return status;
    if (blobRange.magic != CSMAGIC_EMBEDDED_ENTITLEMENTS)
        return ENOEXEC;

    size_t payloadSize = blobRange.size - sizeof(CS_GenericBlob);
    if (payloadSize == 0)
        return ENOEXEC;
    void *payload = malloc(payloadSize);
    if (!payload)
        return ENOMEM;
    status = code_signature_view_read(&view, (uint64_t)blobRange.offset + sizeof(CS_GenericBlob), payloadSize, payload);
    if (status != 0) {
        free(payload);
        return status;
    }

    if (signatureRangeOut) {
        *signatureRangeOut = (code_signature_range_t){
            .offset = signatureOffset,
            .size = signatureSize,
        };
    }
    *payloadOut = payload;
    *payloadSizeOut = payloadSize;
    return 0;
}

bool macho_is_mappable(MachO *macho) {
    // Determine whether the Mach-O could be mapped.

    struct mach_header *header = macho_get_mach_header(macho);

    cpu_type_t cputype = header->cputype;
    cpu_subtype_t cpusubtype = header->cpusubtype;

    if (cputype != CPU_TYPE_ARM64)
        return false;

#ifdef __arm64e__

    bool isLibrary = (header->filetype == MH_EXECUTE);

    if (cpusubtype == (CPU_SUBTYPE_ARM64E | CPU_SUBTYPE_ARM64E_ABI_V2)) {
        // New arm64e ABI always mappable on arm64e
        return true;
    } else if (cpusubtype == CPU_SUBTYPE_ARM64E && isLibrary) {
        // Old arm64e ABI only mappable for libraries on arm64e iOS 14.6+
        return true;
    }

#endif

    // Anything arm64 is always mappable on all dvices
    if ((cpusubtype == CPU_SUBTYPE_ARM64_V8) || (cpusubtype == CPU_SUBTYPE_ARM64_ALL))
        return true;

    return false;
}

bool csd_superblob_is_adhoc_signed(CS_DecodedSuperBlob *superblob) {
    CS_DecodedBlob *wrapperBlob = csd_superblob_find_blob(superblob, CSSLOT_SIGNATURESLOT, NULL);
    if (wrapperBlob) {
        if (csd_blob_get_size(wrapperBlob) > 8) {
            return false;
        }
    }
    return true;
}

bool code_signature_calculate_adhoc_cdhash(CS_SuperBlob *superblob, size_t superblobSize, cdhash_t cdhashOut) {
    if (!cdhashOut || !code_signature_superblob_is_valid(superblob, superblobSize))
        return false;

    bool isAdhocSigned = false;
    CS_DecodedSuperBlob *decodedSuperblob = csd_superblob_decode(superblob);
    if (decodedSuperblob) {
        isAdhocSigned = csd_superblob_is_adhoc_signed(decodedSuperblob)
            && csd_superblob_calculate_best_cdhash(decodedSuperblob, cdhashOut, NULL) == 0;
        csd_superblob_free(decodedSuperblob);
    }

    return isAdhocSigned;
}

bool macho_calculate_adhoc_cdhash(MachO *macho, cdhash_t cdhashOut) {
    if (!macho || !cdhashOut)
        return false;

    uint32_t signatureSize = 0;
    if (macho_find_code_signature_bounds(macho, NULL, &signatureSize) != 0 || signatureSize == 0
        || signatureSize > CODE_SIGNATURE_MAX_BLOB_SIZE)
        return false;

    bool isAdhocSigned = false;
    CS_SuperBlob *superblob = macho_read_code_signature(macho);
    if (superblob) {
        isAdhocSigned = code_signature_calculate_adhoc_cdhash(superblob, signatureSize, cdhashOut);
        free(superblob);
    }

    return isAdhocSigned;
}

int fat_collect_untrusted_cdhashes(Fat *fat, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut) {
    if (!fat || !fat->stream || !fat->stream->context || !cdhashesOut || !cdhashCountOut)
        return EINVAL;
    *cdhashesOut = NULL;
    *cdhashCountOut = 0;

    /*************************************** RootHide specific *************************************/
    FileStreamContext *context = (FileStreamContext *)fat->stream->context;
    int fd = context->fd;

    static char __thread filepath[PATH_MAX] = {0};
    if (fcntl(fd, F_GETPATH, filepath) != 0) {
        JBLogError("Failed to get file path for fd %d", fd);
        return errno ? errno : EBADF;
    }
    if (string_has_prefix(filepath, "/private/preboot/Cryptexes/")) {
        return 0;
    }
    if (isRemovableBundlePath(filepath) && !hasTrollstoreLiteMarker(filepath)) {
        // ignore adhoc signed apps(removable system apps or other stuffs) which is not installed via tslite
        return 0;
    }
    /*************************************** RootHide specific *************************************/

    __block cdhash_t *cdhashes = NULL;
    __block uint32_t cdhashCount = 0;
    __block int collectionStatus = 0;
    fat_enumerate_slices(fat, ^(MachO *macho, bool *stop) {
        if (macho_is_mappable(macho)) {
            cdhash_t cdhash;
            if (macho_calculate_adhoc_cdhash(macho, cdhash)) {
                if (ensure_randomized_cdhash_for_slice(filepath, macho->archDescriptor.offset, cdhash) != 0) {
                    collectionStatus = errno ? errno : ENOEXEC;
                    JBLogError("Failed to prepare RootHide signature for %s", filepath);
                    *stop = true;
                    return;
                }
                bool found = false;
                int queryStatus = trustcache_query_cdhash(cdhash, &found);
                if (queryStatus != 0) {
                    JBLogError("Trust cache query failed path=%s status=%d action=append-conservatively",
                               filepath,
                               queryStatus);
                }
                if (found)
                    return;

                cdhash_t *newCdhashes = realloc(cdhashes, (cdhashCount + 1) * sizeof(cdhash_t));
                if (!newCdhashes) {
                    collectionStatus = ENOMEM;
                    *stop = true;
                    return;
                }
                cdhashes = newCdhashes;
                memcpy(cdhashes[cdhashCount], cdhash, sizeof(cdhash));
                cdhashCount++;
            }
        }
    });

    if (collectionStatus != 0) {
        free(cdhashes);
        cdhashes = NULL;
        cdhashCount = 0;
    }
    *cdhashesOut = cdhashes;
    *cdhashCountOut = cdhashCount;
    return collectionStatus;
}

int file_collect_untrusted_cdhashes(int fd, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut) {
    if (fd < 0 || !cdhashesOut || !cdhashCountOut)
        return EINVAL;
    *cdhashesOut = NULL;
    *cdhashCountOut = 0;

    MemoryStream *s = file_stream_init_from_file_descriptor(fd, 0, FILE_STREAM_SIZE_AUTO, 0);
    if (!s)
        return errno ? errno : EIO;

    Fat *fat = fat_init_from_memory_stream(s);
    if (!fat) {
        memory_stream_free(s);
        return ENOEXEC;
    }

    int status = fat_collect_untrusted_cdhashes(fat, cdhashesOut, cdhashCountOut);
    fat_free(fat);
    return status;
}

int file_collect_untrusted_cdhashes_by_path(const char *path, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut) {
    if (!path || !cdhashesOut || !cdhashCountOut)
        return EINVAL;
    *cdhashesOut = NULL;
    *cdhashCountOut = 0;

    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return errno ? errno : EIO;
    int status = file_collect_untrusted_cdhashes(fd, cdhashesOut, cdhashCountOut);
    close(fd);
    return status;
}
