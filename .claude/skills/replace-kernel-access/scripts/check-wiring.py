#!/usr/bin/env python3
"""Check that every kernel access source of RelaxinBase is wired completely.

usage: check-wiring.py <repository> [--removed NAME]

Reads the working tree and changes nothing. --removed also fails if NAME is still
used anywhere, for a source that was taken out. Exits 1 if something is missing.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

LIBJAILBREAK = "Vendor/Dopamine/BaseBin/libjailbreak"
HEADER = f"{LIBJAILBREAK}/src/kernel_access.h"
MAKEFILE = f"{LIBJAILBREAK}/Makefile"
CALLER = "RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m"
BUILD_SCRIPT = "DevKit/Helpers/build-basebin-resources.sh"
LICENSES = "Relaxin/Resources/Licenses.txt"

OPEN = r"\bkernel_access_open_\w+"
COMMENT = re.compile(r"/\*.*?\*/|//[^\n]*", re.S)


def code(path):
    return COMMENT.sub("", path.read_text())


def check_functions(root):
    declared = set(re.findall(rf"int\s+({OPEN})\s*\([^)]*\)\s*;", code(root / HEADER)))
    called = set(re.findall(rf"({OPEN})\s*\(", code(root / CALLER)))
    defined = set()
    for path in sorted((root / LIBJAILBREAK / "src").glob("*.c")):
        defined |= set(re.findall(rf"int\s+({OPEN})\s*\([^)]*\)\s*\{{", code(path)))

    if not called:
        yield f"{CALLER} opens no source"
    for name in sorted(declared | defined | called):
        if name not in defined:
            yield f"{name} has no definition in {LIBJAILBREAK}/src"
        if name not in declared:
            yield f"{name} is not declared in {HEADER}"
        if name not in called:
            yield f"{name} is not called in {CALLER}"


def check_libraries(root):
    # The Makefile reaches Vendor from Vendor/Dopamine/BaseBin/libjailbreak.
    libraries = sorted(set(re.findall(r"(?<![\w./])\.\./\.\./\.\./([\w.-]+)", (root / MAKEFILE).read_text())))
    script = (root / BUILD_SCRIPT).read_text()
    fingerprint = re.search(r"git -C \"\$ROOT_DIR\" ls-files.*?\n\s*\)", script, re.S)
    if not fingerprint:
        yield f"{BUILD_SCRIPT}: the fingerprint list was not found, update this check"
        return
    for name in libraries:
        path = f"Vendor/{name}"
        if not (root / path).is_dir():
            yield f"{MAKEFILE} uses {path}, which does not exist"
            continue
        if not re.search(rf"(?<!\S){re.escape(path)}(?!\S)", fingerprint.group()):
            yield f"{BUILD_SCRIPT}: {path} is not in the fingerprint, so changes build from the old cache"
        if f'"$WORK_DIRECTORY/{path}/"' not in script:
            yield f"{BUILD_SCRIPT}: {path} is not copied to the build directory"
        if not any((root / path).glob("LICENSE*")):
            yield f"{path} has no LICENSE"
        if not re.search(rf"^## {re.escape(name)}$", (root / LICENSES).read_text(), re.M):
            yield f"{LICENSES}: {name} is missing, run make licenses"


def check_removed(root, name):
    result = subprocess.run(
        ["git", "-C", str(root), "grep", "--untracked", "-nIiF", "-e", name],
        capture_output=True,
        text=True,
    )
    if result.returncode > 1:
        sys.exit(f"error: {result.stderr.strip()}")
    for line in result.stdout.splitlines():
        yield f"still names {name}: {line[:160]}"


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("repository", type=Path)
    parser.add_argument("--removed", metavar="NAME")
    arguments = parser.parse_args()

    root = arguments.repository.resolve()
    missing = [path for path in (HEADER, MAKEFILE, CALLER, BUILD_SCRIPT, LICENSES) if not (root / path).is_file()]
    if missing:
        sys.exit("error: not RelaxinBase, or its layout changed: " + ", ".join(missing))

    problems = [*check_functions(root), *check_libraries(root)]
    if arguments.removed:
        problems += check_removed(root, arguments.removed)
    for problem in problems:
        print(f"error: {problem}", file=sys.stderr)
    if problems:
        sys.exit(1)
    print("Kernel access wiring is complete")


if __name__ == "__main__":
    main()
