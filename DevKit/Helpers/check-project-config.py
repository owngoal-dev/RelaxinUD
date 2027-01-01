#!/usr/bin/env python3
"""Fail when the project configuration drifts from what the build and BaseBin expect.

usage: check-project-config.py [source-root]

Checks the shared xcconfig values, the app's Info.plist and entitlements, and the
managed Irisin repository list. Runtime and device checks stay in check-bootstrap.py.
"""

import os
import plistlib
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).parents[2]).resolve()

BASE_CONFIG = ROOT / "Configuration/Base.xcconfig"
TARGET_CONFIGS = [
    ROOT / "Configuration/Targets/Relaxin.xcconfig",
    ROOT / "Configuration/Targets/RelaxinEngine.xcconfig",
    ROOT / "Configuration/Targets/RelaxinPostJailbreak.xcconfig",
]
INFO_PLIST = ROOT / "Relaxin/Resources/Info.plist"
ENTITLEMENTS = ROOT / "Relaxin/Resources/Relaxin.entitlements"
DEFAULT_LIST = ROOT / "Relaxin/Resources/irisin-default-list-managed.plist"
GITIGNORE = ROOT / ".gitignore"

REQUIRED_ENTITLEMENTS = {
    "platform-application",
    "proc_info-allow",
    "com.apple.private.security.no-sandbox",
    "com.apple.private.security.storage.AppBundles",
    "com.apple.private.security.storage.AppDataContainers",
    "com.apple.private.xpc.launchd.userspace-reboot",
    "com.apple.private.xpc.launchd.userspace-reboot-now",
}

errors = []


def error(message):
    errors.append(message)


def parse_xcconfig(path):
    values = {}
    for number, line in enumerate(path.read_text().splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("#"):
            continue
        if "=" not in stripped:
            error(f"{path.relative_to(ROOT)}:{number}: expected key = value")
            continue
        key, value = stripped.split("=", 1)
        values[key.strip()] = value.strip()
    return values


def require_value(values, path, key, expected):
    actual = values.get(key)
    if actual != expected:
        error(f"{path.relative_to(ROOT)}: {key} is {actual!r}, expected {expected!r}")


def check_configuration():
    base = parse_xcconfig(BASE_CONFIG)
    require_value(base, BASE_CONFIG, "SUPPORTED_PLATFORMS", "iphoneos")
    require_value(base, BASE_CONFIG, "ARCHS", "arm64e")
    require_value(base, BASE_CONFIG, "TARGETED_DEVICE_FAMILY", "1,2")
    require_value(base, BASE_CONFIG, "CODE_SIGN_STYLE", "Automatic")
    require_value(base, BASE_CONFIG, "RELAXIN_APP_NAME", "Relaxin")

    app_name = base.get("RELAXIN_APP_NAME", "")
    bundle_id = base.get("PRODUCT_BUNDLE_IDENTIFIER", "")
    if not re.fullmatch(r"[A-Za-z0-9]+", app_name):
        error(f"{BASE_CONFIG.relative_to(ROOT)}: invalid RELAXIN_APP_NAME {app_name!r}")
    if not re.fullmatch(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", bundle_id):
        error(f"{BASE_CONFIG.relative_to(ROOT)}: invalid PRODUCT_BUNDLE_IDENTIFIER {bundle_id!r}")
    if "#include? \"_Local.xcconfig\"" not in BASE_CONFIG.read_text():
        error(f"{BASE_CONFIG.relative_to(ROOT)}: missing optional _Local.xcconfig include")

    targets = {}
    for path in TARGET_CONFIGS:
        if not path.is_file():
            error(f"missing target configuration: {path.relative_to(ROOT)}")
            continue
        targets[path] = parse_xcconfig(path)

    app = targets.get(TARGET_CONFIGS[0], {})
    require_value(app, TARGET_CONFIGS[0], "PRODUCT_NAME", "$(RELAXIN_APP_NAME)")
    require_value(app, TARGET_CONFIGS[0], "INFOPLIST_FILE", "Relaxin/Resources/Info.plist")
    require_value(app, TARGET_CONFIGS[0], "SWIFT_VERSION", "5.0")

    for path in TARGET_CONFIGS[1:]:
        target_id = targets.get(path, {}).get("PRODUCT_BUNDLE_IDENTIFIER", "")
        if not target_id.startswith(bundle_id + "."):
            error(
                f"{path.relative_to(ROOT)}: PRODUCT_BUNDLE_IDENTIFIER {target_id!r} "
                f"must extend {bundle_id!r}"
            )

    ignored = set(GITIGNORE.read_text().splitlines())
    if "Configuration/_Local.xcconfig" not in ignored:
        error(f"{GITIGNORE.relative_to(ROOT)}: Configuration/_Local.xcconfig is not ignored")


def load_plist(path):
    try:
        with path.open("rb") as file:
            return plistlib.load(file)
    except (OSError, plistlib.InvalidFileException) as exc:
        error(f"{path.relative_to(ROOT)}: failed to read plist: {exc}")
        return None


def check_plists():
    info = load_plist(INFO_PLIST)
    if info is not None:
        if info.get("NSAppTransportSecurity", {}).get("NSAllowsArbitraryLoads") is not True:
            error(f"{INFO_PLIST.relative_to(ROOT)}: NSAllowsArbitraryLoads must be true")
        if info.get("UIFileSharingEnabled") is not True:
            error(f"{INFO_PLIST.relative_to(ROOT)}: UIFileSharingEnabled must be true")

    entitlements = load_plist(ENTITLEMENTS)
    if entitlements is not None:
        missing = sorted(REQUIRED_ENTITLEMENTS - set(entitlements))
        if missing:
            error(f"{ENTITLEMENTS.relative_to(ROOT)}: missing entitlements {missing}")
        if "com.apple.private.tcc.allow" not in entitlements:
            error(f"{ENTITLEMENTS.relative_to(ROOT)}: missing com.apple.private.tcc.allow")

    sources = load_plist(DEFAULT_LIST)
    if sources is not None:
        if not isinstance(sources, list) or not sources:
            error(f"{DEFAULT_LIST.relative_to(ROOT)}: expected a non-empty array")
            return
        seen = set()
        for index, entry in enumerate(sources):
            if not isinstance(entry, dict) or set(entry) != {"source"}:
                error(f"{DEFAULT_LIST.relative_to(ROOT)}[{index}]: expected only the 'source' key")
                continue
            source = entry["source"]
            if not isinstance(source, str) or not source.strip():
                error(f"{DEFAULT_LIST.relative_to(ROOT)}[{index}]: source must be a non-empty string")
                continue
            if source in seen:
                error(f"{DEFAULT_LIST.relative_to(ROOT)}[{index}]: duplicate source {source!r}")
            seen.add(source)
            url = source[4:].strip() if source.startswith("deb ") else source
            parsed = urlparse(url)
            if parsed.scheme != "https" or not parsed.netloc:
                error(f"{DEFAULT_LIST.relative_to(ROOT)}[{index}]: source is not an HTTPS URL: {source!r}")


def main():
    check_configuration()
    check_plists()
    for message in errors:
        print(f"error: {message}", file=sys.stderr)
    if errors:
        sys.exit(1)
    print("Project configuration check passed")


main()
