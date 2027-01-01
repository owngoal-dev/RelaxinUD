#!/usr/bin/env python3
"""Check the archive that a new jailbreak root starts from, on the Mac.

usage: check-bootstrap.py <root.tar>

Covers what the engine and BaseBin need by path, the owners and permissions,
the code signatures, the platform, and whether every library resolves. It
cannot tell whether a device accepts the files: that needs a run in the guest.
"""

import os
import re
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor

MACHO_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
PLATFORM_IOS = "2"
FORBIDDEN_PATHS = {
    "bin/sh",
    "bin/bash",
    "bin/dash",
    "bin/zsh",
    "usr/bin/sh",
    "usr/bin/bash",
    "usr/bin/dash",
    "usr/bin/zsh",
    "usr/bin/dpkg",
    "usr/bin/apt",
    "usr/bin/apt-get",
    "usr/bin/sudo",
    "usr/bin/ssh",
    "usr/sbin/sshd",
}

# What the engine and BaseBin use by path, with its mode and owner.
REQUIRED = {
    "Library/LaunchDaemons": (0o755, 0),
    "Library/dpkg/info": (0o755, 0),
    "Library/dpkg/status": (0o644, 0),
    "tmp": (0o1777, 0),
    "usr/lib/libroothide.dylib": (0o755, 0),
    "usr/lib/libvrootapi.dylib": (0o755, 0),
    "usr/lib/roothideinit.dylib": (0o755, 0),
    "var/mobile": (0o755, 501),
    "var/mobile/Library/Preferences": (0o755, 501),
}

errors = []


def check(ok, message):
    if not ok:
        errors.append(message)


def output(*command):
    return subprocess.run(command, capture_output=True).stdout.decode(errors="replace")


def check_members(tar_path):
    with tarfile.open(tar_path) as archive:
        members = {member.name: member for member in archive}
    for path, (mode, owner) in REQUIRED.items():
        member = members.get(path)
        if member is None:
            errors.append(f"missing: {path}")
            continue
        found = (member.mode, member.uid, member.gid)
        check(found == (mode, owner, owner), f"{path} is {found[0]:o} {found[1]}:{found[2]}, not {mode:o} {owner}:{owner}")
    for path, member in members.items():
        check(not member.mode & 0o6000, f"setuid or setgid: {path}")
        check(path not in FORBIDDEN_PATHS, f"forbidden file in minimal bootstrap root: {path}")


def check_database(root):
    with open(os.path.join(root, "Library/dpkg/status")) as file:
        packages = re.findall(r"^Package: (\S+)$", file.read(), re.M)
    check(packages == ["roothide"], f"the dpkg database lists {packages}, not only roothide")


def find_machos(root):
    for folder, _, names in os.walk(root):
        for name in names:
            path = os.path.join(folder, name)
            if os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, "rb") as file:
                if file.read(4) in MACHO_MAGIC:
                    yield path


def inspect(path):
    signature = subprocess.run(["codesign", "--verify", "--strict", path], capture_output=True)
    libraries, rpaths, platforms = set(), [], set()
    command = None
    for line in output("otool", "-l", path).splitlines():
        words = line.split()
        if len(words) < 2:
            continue
        if words[0] == "cmd":
            command = words[1]
            if command.startswith("LC_VERSION_MIN_"):
                platforms.add(PLATFORM_IOS if command == "LC_VERSION_MIN_IPHONEOS" else command)
        elif words[0] == "platform" and command == "LC_BUILD_VERSION":
            platforms.add(words[1])
        elif words[0] == "name" and command in ("LC_LOAD_DYLIB", "LC_REEXPORT_DYLIB"):
            libraries.add(words[1])
        elif words[0] == "path" and command == "LC_RPATH":
            rpaths.append(words[1])
    return {
        "path": path,
        "signature": signature.returncode == 0,
        "reason": signature.stderr.decode(errors="replace").strip().replace("\n", " "),
        "libraries": libraries,
        "rpaths": rpaths,
        "platforms": platforms,
    }


def resolves(root, folder, library, rpaths):
    if library.startswith("@rpath/"):
        candidates = [rpath + library[len("@rpath") :] for rpath in rpaths]
    else:
        candidates = [library]
    for candidate in candidates:
        candidate = re.sub(r"^@(loader_path|executable_path)", lambda _: folder, candidate)
        # The installer makes .jbroot a link to the jailbreak root.
        if "/.jbroot/" in candidate:
            candidate = os.path.join(root, candidate.split("/.jbroot/", 1)[1])
        if candidate.startswith(root + "/"):
            if os.path.lexists(candidate):
                return True
        elif candidate.startswith(("/usr/lib/", "/System/")):
            return True
    return False


def check_machos(root):
    with ThreadPoolExecutor(os.cpu_count()) as pool:
        files = list(pool.map(inspect, find_machos(root)))
    check(files, "no Mach-O file in the archive")

    for file in files:
        name = os.path.relpath(file["path"], root)
        check(file["signature"], f"bad signature: {name}: {file['reason'].replace(root + '/', '')}")
        check(file["platforms"] == {PLATFORM_IOS}, f"not built for iOS: {name}: {sorted(file['platforms'])}")
        for library in sorted(file["libraries"]):
            check(resolves(root, os.path.dirname(file["path"]), library, file["rpaths"]), f"unresolved library: {name}: {library}")
    return len(files)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip())
    archive = sys.argv[1]
    check_members(archive)
    with tempfile.TemporaryDirectory(prefix="relaxinud-bootstrap.") as work:
        root = os.path.realpath(work)
        subprocess.run(["tar", "-xf", archive, "-C", root], check=True)
        check_database(root)
        count = check_machos(root)

    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print(f"The root archive is sound: {count} signed iOS binaries, every library resolves.")


main()
