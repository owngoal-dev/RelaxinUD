#ifndef INFO_PROFILE_H
#define INFO_PROFILE_H

/*
 * The first line of the list of fields that a BaseBin needs from the launchd before it. The
 * list is part of the BaseBin archive, one "uint64 name" per line. Change the version when
 * the meaning of a field changes; a new field needs no new version.
 */
#define JBINFO_PROFILE_HEADER "relaxin-system-info-profile-v3"

/* FOUND and LIVE fields are handed over. Use as JBINFO_IS_HANDED_OVER_##origin. */
#define JBINFO_IS_HANDED_OVER_FOUND 1
#define JBINFO_IS_HANDED_OVER_LIVE 1
#define JBINFO_IS_HANDED_OVER_FIXED 0
#define JBINFO_IS_HANDED_OVER_SETTING 0

#endif
