#ifndef SYSTEMHOOK_GENERATION_H
#define SYSTEMHOOK_GENERATION_H

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define RLX_SYSTEMHOOK_FILENAME_MAX 96

static inline bool rlx_systemhook_format_filename(char *buffer,
                                                  size_t bufferSize,
                                                  uint64_t jailbreakBrand,
                                                  uint64_t generation) {
    int length = generation == 0
        ? snprintf(buffer, bufferSize, "systemhook-%016" PRIX64 ".dylib", jailbreakBrand)
        : snprintf(buffer, bufferSize, "systemhook-%016" PRIX64 "-%" PRIu64 ".dylib", jailbreakBrand, generation);
    return length > 0 && (size_t)length < bufferSize;
}

static inline bool rlx_systemhook_parse_generation(const char *filename,
                                                   uint64_t jailbreakBrand,
                                                   uint64_t *generationOut) {
    char initialFilename[RLX_SYSTEMHOOK_FILENAME_MAX];
    if (!filename || !generationOut
        || !rlx_systemhook_format_filename(initialFilename, sizeof(initialFilename), jailbreakBrand, 0)) {
        return false;
    }
    if (strcmp(filename, initialFilename) == 0) {
        *generationOut = 0;
        return true;
    }

    size_t extensionLength = strlen(".dylib");
    size_t initialLength = strlen(initialFilename);
    size_t prefixLength = initialLength - extensionLength;
    if (strncmp(filename, initialFilename, prefixLength) != 0 || filename[prefixLength] != '-')
        return false;

    const char *generationString = filename + prefixLength + 1;
    if (*generationString < '1' || *generationString > '9')
        return false;

    errno = 0;
    char *end = NULL;
    unsigned long long generation = strtoull(generationString, &end, 10);
    if (errno == ERANGE || !end || strcmp(end, ".dylib") != 0 || generation == 0)
        return false;

    *generationOut = (uint64_t)generation;
    return true;
}

static inline uint64_t rlx_systemhook_consider_filename(uint64_t latestGeneration,
                                                        const char *filename,
                                                        uint64_t jailbreakBrand) {
    uint64_t generation = 0;
    if (!rlx_systemhook_parse_generation(filename, jailbreakBrand, &generation))
        return latestGeneration;
    return generation > latestGeneration ? generation : latestGeneration;
}

#endif
