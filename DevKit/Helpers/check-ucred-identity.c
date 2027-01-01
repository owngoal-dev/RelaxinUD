/* Tests libjailbreak's ucred identity matching (ignoring gmuid/flags on iOS 27). See check-kernel-info.py. */
#include "util.c"

struct system_info gSystemInfo;

static int gFailures;

void JBLogErrorFunction(const char *format, ...) {
    (void)format;
}

static void check(bool passed, const char *what) {
    if (passed)
        return;
    fprintf(stderr, "error: ucred identity: %s\n", what);
    gFailures++;
}

int main(void) {
    struct proc_ucred_identity expected = {
        .euid = 0,
        .ruid = 0,
        .svuid = 0,
        .egid = 0,
        .rgid = 0,
        .svgid = 0,
        .gmuid = 501,
        .flags = 0x1,
        .ngroups = 2,
        .groups = {0, 20},
    };
    struct proc_ucred_identity observed = expected;

    check(setid_identity_matches(&observed, &expected), "exact match fails");

    observed.gmuid = 0xffffffffU;
    observed.flags = 0x80000004U;
    check(setid_identity_matches(&observed, &expected), "differing gmuid/flags should still match");

    observed = expected;
    observed.euid = 501;
    check(!setid_identity_matches(&observed, &expected), "euid mismatch accepted");

    observed = expected;
    observed.ruid = 501;
    check(!setid_identity_matches(&observed, &expected), "ruid mismatch accepted");

    observed = expected;
    observed.svuid = 501;
    check(!setid_identity_matches(&observed, &expected), "svuid mismatch accepted");

    observed = expected;
    observed.egid = 501;
    check(!setid_identity_matches(&observed, &expected), "egid mismatch accepted");

    observed = expected;
    observed.rgid = 501;
    check(!setid_identity_matches(&observed, &expected), "rgid mismatch accepted");

    observed = expected;
    observed.svgid = 501;
    check(!setid_identity_matches(&observed, &expected), "svgid mismatch accepted");

    observed = expected;
    observed.ngroups = 1;
    check(!setid_identity_matches(&observed, &expected), "ngroups mismatch accepted");

    observed = expected;
    observed.groups[1] = 80;
    check(!setid_identity_matches(&observed, &expected), "groups content mismatch accepted");

    check(!setid_identity_matches(NULL, &expected), "NULL observed accepted");
    check(!setid_identity_matches(&observed, NULL), "NULL expected accepted");

    return gFailures ? 1 : 0;
}
