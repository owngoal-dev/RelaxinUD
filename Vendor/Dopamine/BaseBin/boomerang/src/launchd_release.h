#ifndef LAUNCHD_RELEASE_H
#define LAUNCHD_RELEASE_H

// Lets a launchd that is still suspended run. Meant to be called every LAUNCHD_RELEASE_INTERVAL_MS until launchd
// asks for the primitives: a launchd that stays suspended hangs the device without a message.
void launchd_release_if_suspended(void);

#define LAUNCHD_RELEASE_INTERVAL_MS 100

// So many calls wait for a patch that fails. Then launchd runs without it: no jailbreak, but no hang either.
#define LAUNCHD_RELEASE_PATCH_CALLS 20

#endif
