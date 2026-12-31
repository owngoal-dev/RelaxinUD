#ifndef MACHO_LOAD_COMMAND_H
#define MACHO_LOAD_COMMAND_H

#include <mach-o/loader.h>

#ifndef LC_FILESET_ENTRY

#define MH_FILESET	0xc
#define LC_FILESET_ENTRY 0x80000035

struct fileset_entry_command {
    uint32_t cmd;          /* LC_FILESET_ENTRY */
    uint32_t cmdsize;      /* includes entry_id string */
    uint64_t vmaddr;       /* memory address of the entry */
    uint64_t fileoff;      /* file offset of the entry */
    union lc_str entry_id; /* contained entry id */
    uint32_t reserved;     /* reserved */
};

#endif

#include "CSBlob.h"
#include "FileStream.h"
#include "MachO.h"
#include "MachOByteOrder.h"

// Convert load command to load command name
char *load_command_to_string(int loadCommand);
void update_segment_command_64(MachO *macho,
                               const char *segmentName,
                               uint64_t vmaddr,
                               uint64_t vmsize,
                               uint64_t fileoff,
                               uint64_t filesize);
void update_lc_code_signature(MachO *macho, uint64_t size);
#endif // MACHO_LOAD_COMMAND_H