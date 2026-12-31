#!/usr/bin/env python3
"""Make the archive that a new jailbreak root starts from.

usage: build-root-archive.py <roothide.deb> <root.tar>

It holds the folders, the package roothide that BaseBin links to, a dpkg
database that lists it, and the files in DevKit/Bootstrap/Root. All other
packages are installed later, in Irisin.
"""

import io
import os
import subprocess
import sys
import tarfile

FILES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../Bootstrap/Root")
MOBILE = 501

# Path, mode, owner. What roothide brings along is not repeated here.
FOLDERS = [
    ("Applications", 0o755, 0),
    ("Library", 0o755, 0),
    ("Library/LaunchDaemons", 0o755, 0),
    ("Library/dpkg", 0o755, 0),
    ("Library/dpkg/alternatives", 0o755, 0),
    ("Library/dpkg/info", 0o755, 0),
    ("Library/dpkg/parts", 0o755, 0),
    ("Library/dpkg/updates", 0o755, 0),
    ("etc/apt", 0o755, 0),
    ("etc/apt/preferences.d", 0o755, 0),
    ("etc/apt/sources.list.d", 0o755, 0),
    ("tmp", 0o1777, 0),
    ("var/cache", 0o755, 0),
    ("var/lib", 0o755, 0),
    ("var/log", 0o755, 0),
    ("var/root", 0o755, 0),
    ("var/mobile/Documents", 0o755, MOBILE),
    # Irisin runs as mobile and keeps its data here.
    ("var/mobile/Documents/wiki.qaq.irisin", 0o755, MOBILE),
    ("var/mobile/Library", 0o755, MOBILE),
    ("var/mobile/Library/Preferences", 0o755, MOBILE),
]

# Programs and libraries find the root through a link beside them.
FOLDERS_WITH_ROOT_LINK = ["", "bin", "sbin", "usr/bin", "usr/lib", "usr/libexec", "usr/sbin", "var/lib"]

LINKS = {
    "dev": "/dev",
    "rootfs": "/",
    "var/lib/dpkg": ".jbroot/Library/dpkg",
}


def run(*command):
    return subprocess.run(command, check=True, stdout=subprocess.PIPE).stdout


def entry(path, kind, mode, owner=0, content=b"", target=""):
    member = tarfile.TarInfo(path)
    member.type, member.mode, member.linkname = kind, mode, target
    member.uid = member.gid = owner
    member.size = len(content)
    return member, content


def package_entries(package):
    """The files of a package, with links to the system the way updatelink leaves them."""
    with tarfile.open(fileobj=io.BytesIO(run("dpkg-deb", "--fsys-tarfile", package))) as archive:
        for member in archive:
            path = os.path.normpath(member.name)
            if path == ".":
                continue
            content = archive.extractfile(member).read() if member.isfile() else b""
            target = member.linkname
            if target.startswith("/rootfs/"):
                target = target[len("/rootfs") :]
            yield entry(path, member.type, member.mode, member.uid, content, target)


def database_entries(package, paths):
    """What dpkg would have written about an installed package."""
    control = run("dpkg-deb", "--field", package).decode().strip()
    name = run("dpkg-deb", "--field", package, "Package").decode().strip()
    status = f"{control}\nStatus: install ok installed\n\n"
    files = "".join(f"{path}\n" for path in ["/.", *(f"/{path}" for path in paths)])
    checksums = run("dpkg-deb", "--info", package, "md5sums")
    for path, content in {
        "status": status.encode(),
        "available": b"",
        f"info/{name}.list": files.encode(),
        f"info/{name}.md5sums": checksums,
    }.items():
        yield entry(f"Library/dpkg/{path}", tarfile.REGTYPE, 0o644, content=content)


def own_files():
    for folder, _, names in os.walk(FILES):
        for name in names:
            path = os.path.join(folder, name)
            with open(path, "rb") as file:
                mode = 0o755 if os.access(path, os.X_OK) else 0o644
                yield entry(os.path.relpath(path, FILES), tarfile.REGTYPE, mode, content=file.read())


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__.strip())
    package, output = sys.argv[1:]

    from_package = list(package_entries(package))
    entries = [entry(path, tarfile.DIRTYPE, mode, owner) for path, mode, owner in FOLDERS]
    entries += from_package
    entries += database_entries(package, sorted(member.name for member, _ in from_package))
    entries += own_files()
    entries += [entry(path, tarfile.SYMTYPE, 0o777, target=target) for path, target in LINKS.items()]
    for folder in FOLDERS_WITH_ROOT_LINK:
        target = "../" * len(folder.split("/")) + ".jbroot" if folder else "."
        entries.append(entry(os.path.join(folder, ".jbroot"), tarfile.SYMTYPE, 0o777, target=target))

    # A folder comes before what is in it.
    entries.sort(key=lambda item: item[0].name.split("/"))
    known = set()
    temporary = f"{output}.new"
    with tarfile.open(temporary, "w", format=tarfile.GNU_FORMAT) as archive:
        for member, content in entries:
            parent = os.path.dirname(member.name)
            if member.name in known or (parent and parent not in known):
                sys.exit(f"error: {member.name} is there twice or has no folder")
            known.add(member.name)
            archive.addfile(member, io.BytesIO(content))
    os.replace(temporary, output)


main()
