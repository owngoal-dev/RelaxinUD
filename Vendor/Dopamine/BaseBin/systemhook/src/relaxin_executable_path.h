#ifndef RELAXIN_EXECUTABLE_PATH_H
#define RELAXIN_EXECUTABLE_PATH_H

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <CoreFoundation/CoreFoundation.h>
#include <libjailbreak/jbroot.h>

static inline bool is_relaxin_executable_path(const char *path) {
    static const struct {
        const char *suffix;
        const char *executable;
        const char *bundleIdentifier;
    } variants[] = {
        {"/Relaxin.app/Relaxin", "Relaxin", NULL},
        {"/RelaxinLite.app/RelaxinLite", "RelaxinLite", "com.aapl.relaxin.lite"},
        {"/App.app/Relaxin", "Relaxin", NULL}, // SideStore
        {"/RelaxinTV.app/RelaxinTV", "RelaxinTV", NULL},
    };

    if (!path)
        return false;

    size_t variantIndex = 0;
    size_t inputLength = strlen(path);
    for (; variantIndex < sizeof(variants) / sizeof(variants[0]); variantIndex++) {
        const char *suffix = variants[variantIndex].suffix;
        size_t suffixLength = strlen(suffix);
        if (inputLength >= suffixLength && strcmp(path + inputLength - suffixLength, suffix) == 0)
            break;
    }
    if (variantIndex == sizeof(variants) / sizeof(variants[0]))
        return false;

    char resolvedPath[PATH_MAX];
    if (!realpath(path, resolvedPath))
        return false;

    static const char containerPrefix[] = "/private/var/containers/Bundle/Application/";
    size_t prefixLength = sizeof(containerPrefix) - 1;
    if (strncmp(resolvedPath, containerPrefix, prefixLength) != 0)
        return false;

    const char *suffix = variants[variantIndex].suffix;
    size_t suffixLength = strlen(suffix);
    size_t pathLength = strlen(resolvedPath);
    if (pathLength != prefixLength + 36 + suffixLength || strcmp(resolvedPath + pathLength - suffixLength, suffix) != 0)
        return false;

    const char *expectedIdentifier = variants[variantIndex].bundleIdentifier;
    char recordedIdentifier[256];
    if (!expectedIdentifier) {
        const char *root = get_jbroot();
        char identifierPath[PATH_MAX];
        if (!root)
            return false;
        int length = snprintf(identifierPath, sizeof(identifierPath), "%s/basebin/.AppIdentifier", root);
        if (length < 0 || length >= (int)sizeof(identifierPath))
            return false;
        FILE *identifierFile = fopen(identifierPath, "r");
        if (!identifierFile)
            return false;
        char *line = fgets(recordedIdentifier, sizeof(recordedIdentifier), identifierFile);
        fclose(identifierFile);
        if (!line)
            return false;
        recordedIdentifier[strcspn(recordedIdentifier, "\r\n")] = '\0';
        expectedIdentifier = recordedIdentifier;
    }

    const char *executableName = strrchr(resolvedPath, '/');
    CFURLRef bundleURL = CFURLCreateFromFileSystemRepresentation(kCFAllocatorDefault,
                                                                 (const UInt8 *)resolvedPath,
                                                                 (CFIndex)(executableName - resolvedPath),
                                                                 true);
    if (!bundleURL)
        return false;
    CFDictionaryRef info = CFBundleCopyInfoDictionaryForURL(bundleURL);
    CFRelease(bundleURL);
    if (!info)
        return false;

    CFTypeRef identifier = CFDictionaryGetValue(info, CFSTR("CFBundleIdentifier"));
    CFTypeRef executable = CFDictionaryGetValue(info, kCFBundleExecutableKey);
    char actualIdentifier[256];
    char actualExecutable[64];
    bool matches = expectedIdentifier[0] != '\0' && identifier && executable
        && CFGetTypeID(identifier) == CFStringGetTypeID() && CFGetTypeID(executable) == CFStringGetTypeID()
        && CFStringGetLength(identifier) == (CFIndex)strlen(expectedIdentifier)
        && CFStringGetLength(executable) == (CFIndex)strlen(variants[variantIndex].executable)
        && CFStringGetCString(identifier, actualIdentifier, sizeof(actualIdentifier), kCFStringEncodingUTF8)
        && CFStringGetCString(executable, actualExecutable, sizeof(actualExecutable), kCFStringEncodingUTF8)
        && strcmp(actualIdentifier, expectedIdentifier) == 0
        && strcmp(actualExecutable, variants[variantIndex].executable) == 0;
    CFRelease(info);
    return matches;
}

#endif
