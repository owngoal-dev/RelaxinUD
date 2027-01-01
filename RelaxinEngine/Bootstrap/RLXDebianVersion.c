//
//  RLXDebianVersion.c
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#include "RLXDebianVersion.h"

#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *bytes;
    size_t length;
} RLXVersionPart;

typedef struct {
    unsigned int epoch;
    RLXVersionPart upstream;
    RLXVersionPart revision;
} RLXParsedDebianVersion;

static int rlx_compare_result(int value) {
    return (value > 0) - (value < 0);
}

static int rlx_is_blank(unsigned char character) {
    return character == ' ' || character == '\t';
}

static int rlx_is_digit(unsigned char character) {
    return character >= '0' && character <= '9';
}

static int rlx_is_alpha(unsigned char character) {
    return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z');
}

static unsigned char rlx_character_at(RLXVersionPart part, size_t index) {
    return index < part.length ? (unsigned char)part.bytes[index] : '\0';
}

static size_t rlx_find_character(RLXVersionPart part, unsigned char character) {
    for (size_t index = 0; index < part.length; index++) {
        if ((unsigned char)part.bytes[index] == character) {
            return index;
        }
    }
    return part.length;
}

static size_t rlx_find_last_character(RLXVersionPart part, unsigned char character) {
    for (size_t index = part.length; index > 0; index--) {
        if ((unsigned char)part.bytes[index - 1] == character) {
            return index - 1;
        }
    }
    return part.length;
}

static int rlx_is_upstream_character(unsigned char character) {
    return rlx_is_digit(character) || rlx_is_alpha(character) || strchr(".-+~:", character) != NULL;
}

static int rlx_is_revision_character(unsigned char character) {
    return rlx_is_digit(character) || rlx_is_alpha(character) || strchr(".+~", character) != NULL;
}

static int rlx_parse_debian_version(const char *string, RLXParsedDebianVersion *version) {
    if (!string || !version) {
        return 0;
    }

    while (*string && rlx_is_blank((unsigned char)*string)) {
        string++;
    }
    if (!*string) {
        return 0;
    }

    const char *end = string;
    while (*end && !rlx_is_blank((unsigned char)*end)) {
        end++;
    }
    const char *trailing = end;
    while (*trailing && rlx_is_blank((unsigned char)*trailing)) {
        trailing++;
    }
    if (*trailing) {
        return 0;
    }

    RLXVersionPart remainder = {.bytes = string, .length = (size_t)(end - string)};
    size_t colonIndex = rlx_find_character(remainder, ':');
    if (colonIndex != remainder.length) {
        char *epochEnd = NULL;
        errno = 0;
        long epoch = strtol(string, &epochEnd, 10);
        if (epochEnd == string || epochEnd != string + colonIndex || epoch < 0 || epoch > INT_MAX || errno == ERANGE
            || colonIndex + 1 == remainder.length) {
            return 0;
        }
        version->epoch = (unsigned int)epoch;
        remainder.bytes += colonIndex + 1;
        remainder.length -= colonIndex + 1;
    } else {
        version->epoch = 0;
    }

    size_t hyphenIndex = rlx_find_last_character(remainder, '-');
    if (hyphenIndex != remainder.length) {
        if (hyphenIndex + 1 == remainder.length) {
            return 0;
        }
        version->upstream = (RLXVersionPart){.bytes = remainder.bytes, .length = hyphenIndex};
        version->revision = (RLXVersionPart){
            .bytes = remainder.bytes + hyphenIndex + 1,
            .length = remainder.length - hyphenIndex - 1,
        };
    } else {
        version->upstream = remainder;
        version->revision = (RLXVersionPart){.bytes = remainder.bytes + remainder.length, .length = 0};
    }

    if (version->upstream.length == 0 || !rlx_is_digit(rlx_character_at(version->upstream, 0))) {
        return 0;
    }
    for (size_t index = 1; index < version->upstream.length; index++) {
        if (!rlx_is_upstream_character(rlx_character_at(version->upstream, index))) {
            return 0;
        }
    }
    for (size_t index = 0; index < version->revision.length; index++) {
        if (!rlx_is_revision_character(rlx_character_at(version->revision, index))) {
            return 0;
        }
    }
    return 1;
}

static int rlx_character_order(unsigned char character) {
    if (rlx_is_digit(character)) {
        return 0;
    }
    if (rlx_is_alpha(character)) {
        return character;
    }
    if (character == '~') {
        return -1;
    }
    return character == '\0' ? 0 : character + 256;
}

static int rlx_compare_version_parts(RLXVersionPart left, RLXVersionPart right) {
    size_t leftIndex = 0;
    size_t rightIndex = 0;

    while (leftIndex < left.length || rightIndex < right.length) {
        int firstDigitDifference = 0;
        unsigned char leftCharacter = rlx_character_at(left, leftIndex);
        unsigned char rightCharacter = rlx_character_at(right, rightIndex);

        while ((leftCharacter != '\0' && !rlx_is_digit(leftCharacter))
               || (rightCharacter != '\0' && !rlx_is_digit(rightCharacter))) {
            int difference = rlx_character_order(leftCharacter) - rlx_character_order(rightCharacter);
            if (difference != 0) {
                return rlx_compare_result(difference);
            }
            leftCharacter = rlx_character_at(left, ++leftIndex);
            rightCharacter = rlx_character_at(right, ++rightIndex);
        }

        while (leftCharacter == '0') {
            leftCharacter = rlx_character_at(left, ++leftIndex);
        }
        while (rightCharacter == '0') {
            rightCharacter = rlx_character_at(right, ++rightIndex);
        }
        while (rlx_is_digit(leftCharacter) && rlx_is_digit(rightCharacter)) {
            if (firstDigitDifference == 0) {
                firstDigitDifference = leftCharacter - rightCharacter;
            }
            leftCharacter = rlx_character_at(left, ++leftIndex);
            rightCharacter = rlx_character_at(right, ++rightIndex);
        }
        if (rlx_is_digit(leftCharacter)) {
            return 1;
        }
        if (rlx_is_digit(rightCharacter)) {
            return -1;
        }
        if (firstDigitDifference != 0) {
            return rlx_compare_result(firstDigitDifference);
        }
    }
    return 0;
}

int rlx_compare_debian_versions(const char *left, const char *right, int *comparison) {
    RLXParsedDebianVersion leftVersion;
    RLXParsedDebianVersion rightVersion;
    if (!comparison || !rlx_parse_debian_version(left, &leftVersion)
        || !rlx_parse_debian_version(right, &rightVersion)) {
        return 0;
    }

    if (leftVersion.epoch != rightVersion.epoch) {
        *comparison = leftVersion.epoch > rightVersion.epoch ? 1 : -1;
        return 1;
    }

    *comparison = rlx_compare_version_parts(leftVersion.upstream, rightVersion.upstream);
    if (*comparison == 0) {
        *comparison = rlx_compare_version_parts(leftVersion.revision, rightVersion.revision);
    }
    return 1;
}
