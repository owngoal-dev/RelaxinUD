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

#ifndef RELAXIN_APP_NAME
#error "RELAXIN_APP_NAME must be the name of the app, as a string"
#endif

// True for <RELAXIN_APP_NAME>.app in an app container of its own, with the
// bundle identifier that BaseBin was built for.
static inline bool is_relaxin_executable_path(const char *path) {
    static const char suffix[] = "/" RELAXIN_APP_NAME ".app/" RELAXIN_APP_NAME;
    static const char executableFile[] = RELAXIN_APP_NAME;
    size_t suffixLength = sizeof(suffix) - 1;

    if (!path)
        return false;

    size_t inputLength = strlen(path);
    if (inputLength < suffixLength || strcmp(path + inputLength - suffixLength, suffix) != 0)
        return false;

    char resolvedPath[PATH_MAX];
    if (!realpath(path, resolvedPath))
        return false;

    static const char containerPrefix[] = "/private/var/containers/Bundle/Application/";
    size_t prefixLength = sizeof(containerPrefix) - 1;
    if (strncmp(resolvedPath, containerPrefix, prefixLength) != 0)
        return false;

    size_t pathLength = strlen(resolvedPath);
    if (pathLength != prefixLength + 36 + suffixLength || strcmp(resolvedPath + pathLength - suffixLength, suffix) != 0)
        return false;

    const char *root = get_jbroot();
    if (!root)
        return false;
    char identifierPath[PATH_MAX];
    int length = snprintf(identifierPath, sizeof(identifierPath), "%s/basebin/.AppIdentifier", root);
    if (length < 0 || length >= (int)sizeof(identifierPath))
        return false;
    FILE *identifierFile = fopen(identifierPath, "r");
    if (!identifierFile)
        return false;
    char expectedIdentifier[256];
    char *line = fgets(expectedIdentifier, sizeof(expectedIdentifier), identifierFile);
    fclose(identifierFile);
    if (!line)
        return false;
    expectedIdentifier[strcspn(expectedIdentifier, "\r\n")] = '\0';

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
        && CFStringGetLength(executable) == (CFIndex)strlen(executableFile)
        && CFStringGetCString(identifier, actualIdentifier, sizeof(actualIdentifier), kCFStringEncodingUTF8)
        && CFStringGetCString(executable, actualExecutable, sizeof(actualExecutable), kCFStringEncodingUTF8)
        && strcmp(actualIdentifier, expectedIdentifier) == 0 && strcmp(actualExecutable, executableFile) == 0;
    CFRelease(info);
    return matches;
}

#endif
