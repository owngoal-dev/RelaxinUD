#pragma clang diagnostic push
#pragma ide diagnostic ignored "bugprone-reserved-identifier"

#import <Foundation/Foundation.h>

#include <libgen.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/event.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "../libjailbreak.h"
#include "common.h"
#include "unsandbox.h"

static unsigned int crc32tab[256];

void init_crc32(void) {
    /*
     * the CRC-32 generator polynomial is:
     *   x^32 + x^26 + x^23 + x^22 + x^16 + x^12 + x^10
     *        + x^8  + x^7  + x^5  + x^4  + x^2  + x + 1
     */
    unsigned int crc32_polynomial = 0x04c11db7;
    unsigned int i, j;

    /*
     * pre-calculate the CRC-32 remainder for each possible octet encoding
     */
    for (i = 0; i < 256; i++) {
        unsigned int crc_rem = i << 24;

        for (j = 0; j < 8; j++) {
            if (crc_rem & 0x80000000) {
                crc_rem = (crc_rem << 1) ^ crc32_polynomial;
            } else {
                crc_rem = (crc_rem << 1);
            }
        }
        crc32tab[i] = crc_rem;
    }
}

unsigned int hash_string(const char *cp, int len) {
    unsigned hash = 0;

    if (len) {
        while (len--) {
            hash = crc32tab[((hash >> 24) ^ (unsigned char)*cp++)] ^ hash << 8;
        }
    } else {
        while (*cp != '\0') {
            hash = crc32tab[((hash >> 24) ^ (unsigned char)*cp++)] ^ hash << 8;
        }
    }
    /*
     * the crc generator can legitimately generate
     * a 0... however, 0 for us means that we
     * haven't computed a hash, so use 1 instead
     */
    if (hash == 0) {
        hash = 1;
    }
    return hash;
}

int unsandbox(const char *dir, const char *file) {
    if (@available(iOS 16.4, tvOS 16.4, visionOS 1.0, *)) {
        return unsandbox2(dir, file);
    } else {
        return unsandbox1(dir, file);
    }
}

#pragma clang diagnostic pop
