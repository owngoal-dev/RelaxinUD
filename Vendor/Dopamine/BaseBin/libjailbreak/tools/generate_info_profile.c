#include "../src/info_profile_fields.h"

#include <stdio.h>

int main(void) {
    puts(JBINFO_PROFILE_REQUIREMENTS_HEADER);
#define JBINFO_PRINT_PROFILE_FIELD(name) puts("uint64 " #name);
    JBINFO_MIGRATION_PROFILE_FIELDS(JBINFO_PRINT_PROFILE_FIELD)
#undef JBINFO_PRINT_PROFILE_FIELD
    return 0;
}
