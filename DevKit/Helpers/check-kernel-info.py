#!/usr/bin/env python3
"""Fail when something disagrees with libjailbreak's list of kernel facts, info_fields.h.

usage: check-kernel-info.py [source-root]

Compares the list with what XPF looks for, then builds the code around it for this Mac and
runs check-kernel-info.c, once for each architecture that the code tells apart.
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[2]).resolve()
SOURCES = ROOT / "Vendor/Dopamine/BaseBin/libjailbreak/src"
XPF = ROOT / "Vendor/Dopamine/BaseBin/XPF/src"
SESSION = ROOT / "RelaxinEngine/KernelAccess/Analysis/RLXXPFSession.m"


def list_problems():
    fields = re.findall(r"^\s*KFIELD\([^,]+, ([\w.]+), (\w+), (\w+),", (SOURCES / "info_fields.h").read_text(), re.M)
    names = [f"{group}.{name}" for group, name, _ in fields]
    found = {f"{group}.{name}" for group, name, origin in fields if origin == "FOUND"}
    xpf = "\n".join(path.read_text() for path in sorted(XPF.glob("*.c")))
    registered = set(re.findall(r'xpf_item_register\(\s*"([^"]+)"', xpf))
    resolved = set(re.findall(r'xpf_item_resolve\(\s*"([^"]+)"', xpf))
    sets = "".join(re.findall(r"XPFSet \w+ = \{.*?\};", xpf, re.S))
    in_sets = set(re.findall(r'"(kernel[\w.]+)"', sets))
    by_session = set(re.findall(r"xpc_dictionary_set_uint64\(\w+,\s*jbinfo_name\(([\w.]+)\)", SESSION.read_text()))

    if not (found and registered and resolved and in_sets and by_session):
        yield "nothing to compare: the sources no longer look the way this check reads them"
    for name in sorted({name for name in names if names.count(name) > 1}):
        yield f"{name} is in info_fields.h twice"
    for name in sorted(found - registered - by_session):
        yield f"{name} is FOUND in info_fields.h, but nothing looks for it"
    for name in sorted(in_sets - found):
        yield f"{name} is required by an XPF set, but is not FOUND in info_fields.h"
    for name in sorted(resolved - registered):
        yield f"{name} is used by an XPF finder, but has none itself"
    for name in sorted(registered - found - resolved):
        yield f"{name} has an XPF finder, but nothing uses it"


def compile_c(program, *arguments):
    subprocess.run(["clang", "-arch", "arm64", "-Wall", "-Wextra", "-Werror", *arguments, "-o", program], check=True)


def test_passes():
    with tempfile.TemporaryDirectory() as directory:
        generator, test = Path(directory) / "generate", Path(directory) / "test"
        requirements = Path(directory) / "requirements"
        compile_c(generator, SOURCES.parent / "tools/generate_info_profile.c")
        requirements.write_bytes(subprocess.run([generator], check=True, capture_output=True).stdout)

        code = [ROOT / "DevKit/Helpers/check-kernel-info.c", SOURCES / "info.c", SOURCES / "info_profile.c"]
        flags = [f"-I{SOURCES}", "-fsanitize=address,undefined"]
        flags += ["-Duname=test_uname", "-Dsysctlbyname=test_sysctlbyname"]
        for architecture in ([], ["-D__arm64e__=1"]):
            compile_c(test, *flags, *architecture, *code)
            if subprocess.run([test, requirements]).returncode != 0:
                return False

        include_dir = Path(directory) / "include"
        include_dir.mkdir()
        (include_dir / "choma").symlink_to(ROOT / "Vendor/Dopamine/BaseBin/ChOma/src")
        (include_dir / "xpc_private.h").symlink_to(ROOT / "Vendor/Dopamine/BaseBin/_external/include/xpc_private.h")
        access_test = Path(directory) / "access-test"
        access_code = [
            ROOT / "DevKit/Helpers/check-kernel-access.c",
            SOURCES / "info.c",
            SOURCES / "info_profile.c",
            SOURCES / "kernel_access.c",
            SOURCES / "primitives.c",
            SOURCES / "translation.c",
        ]
        access_flags = [*flags, f"-I{include_dir}"]
        for architecture in ([], ["-D__arm64e__=1"]):
            compile_c(access_test, *access_flags, *architecture, *access_code)
            if subprocess.run([access_test]).returncode != 0:
                return False

        physrw_test = Path(directory) / "physrw-test"
        physrw_code = [
            ROOT / "DevKit/Helpers/check-physrw.c",
            SOURCES / "info.c",
            SOURCES / "info_profile.c",
            SOURCES / "physrw.c",
        ]
        for architecture in ([], ["-D__arm64e__=1"]):
            for disable_a15 in ("1", "0"):
                physrw_flags = [
                    *access_flags,
                    f"-DRELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW={disable_a15}",
                ]
                compile_c(physrw_test, *physrw_flags, *architecture, *physrw_code)
                if subprocess.run([physrw_test]).returncode != 0:
                    return False

        headers = ROOT / "Vendor/Dopamine/BaseBin/_external/include"
        for header in ("libarchive/archive.h", "libarchive/archive_entry.h", "dyld_cache_format.h"):
            (include_dir / Path(header).name).symlink_to(headers / header)
        page_table_test = Path(directory) / "page-table-test"
        page_table_code = ROOT / "DevKit/Helpers/check-page-tables.c"
        for architecture in ([], ["-D__arm64e__=1"]):
            compile_c(page_table_test, *access_flags, *architecture, "-Wl,-dead_strip", page_table_code)
            if subprocess.run([page_table_test]).returncode != 0:
                return False

        unarchive_test = Path(directory) / "unarchive-test"
        unarchive_code = ROOT / "DevKit/Helpers/check-unarchive.c"
        compile_c(unarchive_test, *access_flags, "-Wl,-dead_strip", unarchive_code, "-larchive")
        unarchive_dir = Path(directory) / "unarchive"
        unarchive_dir.mkdir()
        if subprocess.run([unarchive_test, unarchive_dir]).returncode != 0:
            return False

        ucred_test = Path(directory) / "ucred-identity-test"
        ucred_code = ROOT / "DevKit/Helpers/check-ucred-identity.c"
        compile_c(ucred_test, *access_flags, "-Wl,-dead_strip", ucred_code)
        if subprocess.run([ucred_test]).returncode != 0:
            return False

        (include_dir / "libjailbreak").symlink_to(SOURCES)
        forkfix_test = Path(directory) / "forkfix-test"
        launchdhook_src = ROOT / "Vendor/Dopamine/BaseBin/launchdhook/src"
        forkfix_code = [
            ROOT / "DevKit/Helpers/check-forkfix.c",
            launchdhook_src / "jbserver/fork_fix_reprotect.c",
        ]
        forkfix_flags = [
            "-fsanitize=address,undefined",
            f"-I{include_dir}",
            f"-I{launchdhook_src}",
            f"-I{launchdhook_src / 'jbserver'}",
        ]
        for architecture in ([], ["-D__arm64e__=1"]):
            compile_c(forkfix_test, *forkfix_flags, *architecture, *forkfix_code)
            if subprocess.run([forkfix_test]).returncode != 0:
                return False

        release_test = Path(directory) / "launchd-release-test"
        release_flags = [
            "-fsanitize=address,undefined",
            f"-I{include_dir}",
            f"-I{ROOT / 'Vendor/Dopamine/BaseBin/boomerang/src'}",
        ]
        compile_c(release_test, *release_flags, ROOT / "DevKit/Helpers/check-launchd-release.c")
        if subprocess.run([release_test]).returncode != 0:
            return False

        hookd_test = Path(directory) / "hookd-pause-test"
        hookd_flags = [
            "-fsanitize=address,undefined",
            f"-I{include_dir}",
            f"-I{ROOT / 'Vendor/Dopamine/BaseBin/hookd/src'}",
            f"-I{headers}",
            "-Wno-sign-compare",
            "-Wno-unused-parameter",
            "-Wl,-dead_strip",
        ]
        compile_c(hookd_test, *hookd_flags, ROOT / "DevKit/Helpers/check-hookd-pause.c", "-lbsm")
        if subprocess.run([hookd_test]).returncode != 0:
            return False
    return True


problems = list(list_problems())
for problem in problems:
    print(f"error: {problem}", file=sys.stderr)
if problems or not test_passes():
    sys.exit(1)
print("Kernel info check passed")
