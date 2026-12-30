
#include <stdbool.h>

#include <libjailbreak/codesign.h>
#include <libjailbreak/jbclient_xpc.h>
#include <libjailbreak/libjailbreak.h>
#include <libjailbreak/roothider.h>

#ifndef DEBUG
#define DEBUG 0
#endif

#if DEBUG
#define RHLogDebug(...) NSLog(__VA_ARGS__)
#else
#define RHLogDebug(...) do { } while (0)
#endif

#define RHLogError(...) NSLog(__VA_ARGS__)

bool is_jailbreak_bundle_path(const char *path);
