#include "../src/info_profile.h"

#include <stdio.h>

/* Prints the fields that a BaseBin needs from the launchd before it. */
int main(void) {
    puts(JBINFO_PROFILE_HEADER);
#define KFIELD(type, group, name, origin, need, alignment) \
    if (JBINFO_IS_HANDED_OVER_##origin) \
        puts("uint64 " #group "." #name);
#include "../src/info_fields.h"
    return 0;
}
