#!/usr/bin/env python3
"""Check the Irisin managed plists and, when given, the bundled irisin.deb.

usage: check-irisin-managed.py [irisin.deb]
"""

import io
import os
import plistlib
import re
import subprocess
import sys
import tarfile

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
DEFAULT_LIST = os.path.join(ROOT_DIR, "Relaxin/Resources/irisin-default-list-managed.plist")
BOOTSTRAP_LIST = os.path.join(ROOT_DIR, "Relaxin/Resources/irisin-bootstrap-list-managed.plist")

ALLOWED_BOOTSTRAP_KEYS = {"identity", "version", "minimumSystemVersion", "maximumSystemVersion"}
PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
REQUIRED_IRISIN_FILES = {
    "Applications/irisin.app/default-list-managed.plist",
    "Applications/irisin.app/bootstrap-list-managed.plist",
}


def load_plist(path, errors):
    try:
        with open(path, "rb") as file:
            return plistlib.load(file)
    except (OSError, plistlib.InvalidFileException) as error:
        errors.append(f"{path}: failed to read plist: {error}")
        return None


def check_default_list(errors):
    data = load_plist(DEFAULT_LIST, errors)
    if data is None:
        return
    if not isinstance(data, list) or not data:
        errors.append(f"{DEFAULT_LIST}: expected a non-empty array")
        return
    for index, entry in enumerate(data):
        if not isinstance(entry, dict) or not isinstance(entry.get("source"), str) or not entry["source"].strip():
            errors.append(f"{DEFAULT_LIST}[{index}]: expected a dict with a non-empty 'source' string")


def check_bootstrap_list(errors):
    data = load_plist(BOOTSTRAP_LIST, errors)
    if data is None:
        return
    if not isinstance(data, dict) or set(data.keys()) != {"allowsNotNow", "packages"}:
        errors.append(f"{BOOTSTRAP_LIST}: expected a dict with only the 'allowsNotNow' and 'packages' keys")
        return
    # nothing in the root works without these packages, so the page cannot be put off
    if data["allowsNotNow"] is not False:
        errors.append(f"{BOOTSTRAP_LIST}: 'allowsNotNow' must be false")
    packages = data["packages"]
    if not isinstance(packages, list) or not packages:
        errors.append(f"{BOOTSTRAP_LIST}: expected a non-empty 'packages' array")
        return
    seen = set()
    for index, entry in enumerate(packages):
        if not isinstance(entry, dict):
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: expected a dict")
            continue
        unknown = set(entry.keys()) - ALLOWED_BOOTSTRAP_KEYS
        if unknown:
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: unsupported keys {sorted(unknown)}")
        identity = entry.get("identity")
        if not isinstance(identity, str) or not PACKAGE_NAME_RE.match(identity):
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: invalid package identity {identity!r}")
            continue
        if identity in seen:
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: duplicate package identity {identity!r}")
        seen.add(identity)
        if identity in ("apt", "owngoal-essential-apps", "owngoal-bootstrap-vphone") or identity.startswith("openssh"):
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: disallowed package {identity!r} in minimal bootstrap list")
        if "version" in entry and (not isinstance(entry["version"], str) or not entry["version"].strip()):
            errors.append(f"{BOOTSTRAP_LIST}[{index}]: 'version' must be a non-empty string")
        for bound in ("minimumSystemVersion", "maximumSystemVersion"):
            if bound in entry and (isinstance(entry[bound], bool) or not isinstance(entry[bound], int)):
                errors.append(f"{BOOTSTRAP_LIST}[{index}]: {bound!r} must be an integer")


def check_irisin_deb(deb_path, errors):
    if not os.path.isfile(deb_path):
        errors.append(f"missing Irisin package: {deb_path}")
        return
    try:
        fsys = subprocess.run(
            ["dpkg-deb", "--fsys-tarfile", deb_path],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ).stdout
        with tarfile.open(fileobj=io.BytesIO(fsys)) as archive:
            regular_files = {os.path.normpath(member.name) for member in archive if member.isfile()}
    except (subprocess.CalledProcessError, tarfile.TarError, OSError) as error:
        errors.append(f"{deb_path}: failed to inspect deb archive: {error}")
        return
    missing = sorted(REQUIRED_IRISIN_FILES - regular_files)
    if missing:
        errors.append(
            f"{deb_path}: missing managed plist(s) {missing} (requires Irisin 5.3.0 or later)"
        )


def main():
    if len(sys.argv) > 2:
        sys.exit(__doc__.strip())
    errors = []
    check_default_list(errors)
    check_bootstrap_list(errors)
    if len(sys.argv) == 2:
        check_irisin_deb(sys.argv[1], errors)
    for error in errors:
        print(f"error: {error}", file=sys.stderr)
    if errors:
        sys.exit(1)
    if len(sys.argv) == 2:
        print("Irisin managed plists and irisin.deb check passed.")
    else:
        print("Irisin managed plists check passed.")


main()
