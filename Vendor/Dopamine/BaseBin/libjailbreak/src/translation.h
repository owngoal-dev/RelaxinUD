#ifndef TRANSLATION_H
#define TRANSLATION_H

#include "pte.h"

#include <stdbool.h>
#include <stdint.h>

uint64_t phystokv(uint64_t pa);
uint64_t vtophys_lvl(uint64_t tte_ttep, uint64_t va, uint64_t *leaf_level, uint64_t *leaf_tte_ttep);
uint64_t vtophys(uint64_t tte_ttep, uint64_t va);
uint64_t kvtophys(uint64_t va);
/* The bits of an address that index a level 1 table, with 16K pages. */
uint64_t kernel_l1_index_mask(void);
bool translation_uses_sptm_context(void);
bool translation_init_levels(void);
bool libjailbreak_translation_init(void);

#endif
