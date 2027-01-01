//
//  RLXDebianVersion.h
//  RelaxinEngine
//
//  Copyright © 2026 Relaxin contributors. All rights reserved.
//

#ifndef RLXDebianVersion_h
#define RLXDebianVersion_h

/// Parses and compares two Debian version strings using dpkg semantics.
/// Returns zero when either version is invalid. Otherwise returns nonzero and
/// writes -1, 0, or 1 to comparison.
int rlx_compare_debian_versions(const char *left, const char *right, int *comparison);

#endif /* RLXDebianVersion_h */
