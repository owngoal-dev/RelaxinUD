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
from urllib.parse import urlparse

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
DEFAULT_LIST = os.path.join(ROOT_DIR, "Relaxin/Resources/irisin-default-list-managed.plist")
BOOTSTRAP_LIST = os.path.join(ROOT_DIR, "Relaxin/Resources/irisin-bootstrap-list-managed.plist")

ALLOWED_BOOTSTRAP_KEYS = {"identity", "version", "minimumSystemVersion", "maximumSystemVersion"}
PACKAGE_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]+$")
MINIMUM_IRISIN_VERSION = (5, 3, 2)
REQUIRED_IRISIN_FILES = {
    "Applications/irisin.app/default-list-managed.plist",
    "Applications/irisin.app/bootstrap-list-managed.plist",
}


def parse_version_key(raw_version):
    version = raw_version.strip()
    epoch = 0
    if ":" in version:
        epoch_text, version = version.split(":", 1)
        if not epoch_text.isdigit():
            return None
        epoch = int(epoch_text)
    if "-" in version:
        version = version.split("-", 1)[0]
    match = re.match(r"^(\d+(?:\.\d+)*)(~[^+]*)?(?:\+.*)?$", version)
    if not match:
        return None
    parts = [int(part) for part in match.group(1).split(".")]
    while len(parts) < len(MINIMUM_IRISIN_VERSION):
        parts.append(0)
    is_prerelease = match.group(2) is not None
    return (epoch, tuple(parts), 0 if is_prerelease else 1)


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
    seen = set()
    for index, entry in enumerate(data):
        if not isinstance(entry, dict) or set(entry.keys()) != {"source"}:
            errors.append(f"{DEFAULT_LIST}[{index}]: expected a dict with only the 'source' key")
            continue
        source = entry["source"]
        if not isinstance(source, str) or not source.strip():
            errors.append(f"{DEFAULT_LIST}[{index}]: expected a non-empty 'source' string")
            continue
        if source in seen:
            errors.append(f"{DEFAULT_LIST}[{index}]: duplicate source {source!r}")
        seen.add(source)
        url = source[4:].strip() if source.startswith("deb ") else source
        parsed = urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            errors.append(f"{DEFAULT_LIST}[{index}]: source is not an HTTPS URL: {source!r}")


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
        if identity in ("apt", "sileo", "zebra", "owngoal-essential-apps", "owngoal-bootstrap-vphone") or identity.startswith("openssh"):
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
        raw_version = subprocess.run(
            ["dpkg-deb", "--field", deb_path, "Version"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        ).stdout.strip()
    except (subprocess.CalledProcessError, OSError) as error:
        errors.append(f"{deb_path}: failed to read Version field: {error}")
        return
    parsed_version = parse_version_key(raw_version)
    min_text = ".".join(str(part) for part in MINIMUM_IRISIN_VERSION)
    min_key = (0, MINIMUM_IRISIN_VERSION, 1)
    if parsed_version is None:
        errors.append(f"{deb_path}: unparseable Irisin version {raw_version!r}")
    elif parsed_version < min_key:
        errors.append(
            f"{deb_path}: Irisin version {raw_version!r} is older than {min_text} "
            f"(requires Irisin {min_text} or later for allowsNotNow and account setup)"
        )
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
            f"{deb_path}: missing managed plist(s) {missing} (requires Irisin {min_text} or later)"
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
