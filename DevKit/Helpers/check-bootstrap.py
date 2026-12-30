#!/usr/bin/env python3
"""Check a bootstrap archive on the Mac, before anything runs it.

usage: check-bootstrap.py <bootstrap.tar.zst | bootstrap.tar>

Covers the code signatures, the platform, the setuid programs, sudo and its
rules, and whether every library resolves. It cannot tell whether a device
accepts the files: that needs a run in the guest.
"""

import os
import plistlib
import re
import subprocess
import sys
import tarfile
import tempfile
from concurrent.futures import ThreadPoolExecutor

MACHO_MAGIC = (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
PLATFORM_IOS = "2"

# Every setuid program, all root:root. One more or one less is an error.
SETUID = {f"usr/bin/{name}" for name in ("chpass", "login", "newgrp", "passwd", "quota", "su", "sudo")}

# What the engine and BaseBin call by path.
REQUIRED = [
    "bin/sh",
    "prep_bootstrap.sh",
    "usr/bin/apt-get",
    "usr/bin/dpkg",
    "usr/bin/dpkg-deb",
    "usr/bin/killall",
    "usr/bin/launchctl",
    "usr/bin/uialert",
    "usr/bin/uicache",
    "usr/lib/libroothide.dylib",
    "usr/lib/roothideinit.dylib",
    "var/lib/dpkg/status",
    *sorted(SETUID),
]

# Without these, a setuid program stays in a sandbox or loses its libraries.
SUDO_ENTITLEMENTS = [
    "platform-application",
    "com.apple.private.security.no-container",
    "com.apple.private.security.no-sandbox",
    "com.apple.private.skip-library-validation",
]
SUDO_RULE = r"%mobile\s+ALL\s*=\s*\(ALL(:ALL)?\)\s+ALL"

errors = []


def check(ok, message):
    if not ok:
        errors.append(message)


def output(*command):
    return subprocess.run(command, capture_output=True).stdout.decode(errors="replace")


def member_path(name):
    return name[2:] if name.startswith("./") else name


def read_members(tar_path):
    with tarfile.open(tar_path) as archive:
        return {member_path(member.name): member for member in archive}


def check_members(members):
    setuid = {path for path, member in members.items() if member.isfile() and member.mode & 0o6000}
    for path in sorted(setuid - SETUID):
        errors.append(f"unexpected setuid or setgid file: {path}")
    for path in sorted(SETUID & members.keys()):
        member = members[path]
        check(
            member.mode & 0o7777 == 0o4755 and member.uid == 0 and member.gid == 0,
            f"{path} is {member.mode & 0o7777:o} {member.uid}:{member.gid}, not 4755 0:0",
        )


def check_required(root):
    for path in REQUIRED:
        check(os.path.lexists(os.path.join(root, path)), f"missing: {path}")


def check_text_files(root):
    rules = ""
    folder = os.path.join(root, "etc/sudoers.d")
    names = [os.path.join(root, "etc/sudoers")]
    if os.path.isdir(folder):
        names += [os.path.join(folder, name) for name in sorted(os.listdir(folder))]
    for name in names:
        if os.path.isfile(name):
            with open(name, errors="replace") as file:
                rules += file.read() + "\n"
    check(re.search(rf"^\s*{SUDO_RULE}\s*$", rules, re.M), "sudoers has no rule that lets mobile use sudo")

    status = os.path.join(root, "var/lib/dpkg/status")
    if os.path.isfile(status):
        with open(status, errors="replace") as file:
            packages = re.findall(r"^Package: (\S+)$", file.read(), re.M)
        check(packages, "the dpkg database is empty")
        check("sileo" not in packages, "Sileo is installed, only Irisin is allowed")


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

    sudo_rpaths = [rpath for file in files if file["path"].endswith("/usr/bin/sudo") for rpath in file["rpaths"]]
    for file in files:
        name = os.path.relpath(file["path"], root)
        check(file["signature"], f"bad signature: {name}: {file['reason'].replace(root + '/', '')}")
        check(file["platforms"] == {PLATFORM_IOS}, f"not built for iOS: {name}: {sorted(file['platforms'])}")
        # sudo loads its plugins, so they use its search paths.
        plugin = name.startswith("usr/libexec/sudo/")
        rpaths = file["rpaths"] + ([path.replace("@loader_path", os.path.join(root, "usr/bin")) for path in sudo_rpaths] if plugin else [])
        for library in sorted(file["libraries"]):
            check(resolves(root, os.path.dirname(file["path"]), library, rpaths), f"unresolved library: {name}: {library}")
    return len(files)


def check_sudo(root):
    for name in ("usr/bin/sudo", "usr/bin/su"):
        path = os.path.join(root, name)
        if not os.path.isfile(path):
            continue
        data = subprocess.run(["codesign", "-d", "--entitlements", "-", "--xml", path], capture_output=True).stdout
        entitlements = plistlib.loads(data) if data.strip() else {}
        for key in SUDO_ENTITLEMENTS:
            check(entitlements.get(key) is True, f"{name} lacks the entitlement {key}")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.strip())
    archive = sys.argv[1]
    with tempfile.TemporaryDirectory(prefix="relaxinbase-bootstrap.") as work:
        tar_path = archive
        if archive.endswith(".zst"):
            tar_path = os.path.join(work, "bootstrap.tar")
            subprocess.run(["zstd", "-dqo", tar_path, archive], check=True)
        root = os.path.realpath(os.path.join(work, "root"))
        os.mkdir(root)
        members = read_members(tar_path)
        subprocess.run(["tar", "-xf", tar_path, "-C", root], check=True)
        check_required(root)
        check_members(members)
        check_text_files(root)
        count = check_machos(root)
        check_sudo(root)

    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print(f"Bootstrap is sound: {count} signed iOS binaries, {len(SETUID)} setuid programs, every library resolves.")


main()
