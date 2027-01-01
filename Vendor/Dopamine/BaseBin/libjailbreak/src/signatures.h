#ifndef SIGNATURES_H
#define SIGNATURES_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <choma/CodeDirectory.h>
#include <choma/Fat.h>

#define CODE_SIGNATURE_MAX_BLOB_SIZE (40U * 1024U * 1024U)

typedef enum {
    SIGNATURE_SOURCE_FILE,
    SIGNATURE_SOURCE_PROC,
} signature_source_t;

struct siginfo {
    signature_source_t source;
    fsignatures_t signature;
};

typedef uint8_t cdhash_t[CS_CDHASH_LEN];

typedef struct {
    uint32_t offset;
    uint32_t size;
} code_signature_range_t;

typedef struct {
    uint32_t count;
    const uint32_t *types;
    const uint32_t *subtypes;
} preferredArchInfo;

MachO *fat_find_slice_for_arch_preferences(Fat *fat, const preferredArchInfo *preferredArch);

bool code_signature_superblob_is_valid(const void *superblobBytes, size_t availableSize);
int macho_copy_xml_entitlements(MachO *macho,
                                code_signature_range_t *signatureRangeOut,
                                void **payloadOut,
                                size_t *payloadSizeOut);
bool csd_superblob_is_adhoc_signed(CS_DecodedSuperBlob *superblob);
bool macho_calculate_adhoc_cdhash(MachO *macho, cdhash_t cdhashOut);
bool code_signature_calculate_adhoc_cdhash(CS_SuperBlob *superblob, size_t superblobSize, cdhash_t cdhashOut);
int fat_collect_untrusted_cdhashes(Fat *fat, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut);
int file_collect_untrusted_cdhashes(int fd, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut);
int file_collect_untrusted_cdhashes_by_path(const char *path, cdhash_t **cdhashesOut, uint32_t *cdhashCountOut);
#endif
