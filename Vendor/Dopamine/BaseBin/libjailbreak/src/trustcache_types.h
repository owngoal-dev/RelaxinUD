#ifndef TRUSTCACHE_TYPES_H
#define TRUSTCACHE_TYPES_H

#include <stdint.h>

#ifndef CS_CDHASH_LEN
#define CS_CDHASH_LEN 20
#endif

typedef uint8_t cdhash_t[CS_CDHASH_LEN];

typedef struct trustcache_entry_v1 {
    cdhash_t hash;
    uint8_t hash_type;
    uint8_t flags;
} __attribute__((packed)) trustcache_entry_v1;

#endif
