#!/usr/bin/env python3
"""End-to-end BaseBin and post-jailbreak verification on a local phyrw iphone-cli VM.

usage: test-iphone-cli.py [--vm NAME] [--ipa PATH] [--iphone-cli PATH]
                          [--restore-snapshot NAME] [--skip-jailbreak]
                          [--skip-userspace-reboot]

Verifies:
  1. Fresh jailbreak + first userspace reboot (when not already jailbroken)
  2. Core jailbreak and system daemons alive (launchd, hookd, jailbreakd, SpringBoard, fileproviderd)
  3. No-kcall trustcache status (healthy, appendable) and live CDHash append + execution
  4. jbctl proc_set_debugged on a live process
  5. systemhook autorelease pool around TweakLoader.dylib under OBJC_DEBUG_MISSING_POOLS=halt
  6. systemhook persona-99 root escalation + libjailbreak ucred identity matching (iOS 27)
  7. Relaxin post-jailbreak UI screen
  8. Second userspace reboot (boomerang launchd_release + launchdhook + hookd client_pause)
  9. Zero new daemon/jailbreak crashes across the entire run
"""

import argparse
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BUNDLE_ID = "com.aapl.relaxin"

PROBE_SOURCE = r"""
#include <errno.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#ifndef POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE
#define POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE 1
#endif

extern int posix_spawnattr_set_persona_np(const posix_spawnattr_t *__restrict, uid_t, uint32_t);
extern int posix_spawnattr_set_persona_uid_np(const posix_spawnattr_t *__restrict, uid_t);
extern int posix_spawnattr_set_persona_gid_np(const posix_spawnattr_t *__restrict, gid_t);

/* Unique nonce baked in at build time so every run exercises a fresh CDHash in trustcache. */
static const char kProbeNonce[] = PROBE_NONCE;

static int wait_child(pid_t pid, const char *label) {
    int status = 0;
    if (waitpid(pid, &status, 0) != pid) {
        fprintf(stderr, "%s: waitpid failed errno=%d\n", label, errno);
        return 1;
    }
    if (WIFSIGNALED(status)) {
        fprintf(stderr, "%s: child killed by signal %d\n", label, WTERMSIG(status));
        return 128 + WTERMSIG(status);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "%s: child exited status=%d\n", label, WEXITSTATUS(status));
        return WEXITSTATUS(status) ?: 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 2 || strcmp(argv[1], "--ping") == 0) {
        printf("PING_OK nonce=%s pid=%d uid=%u euid=%u gid=%u egid=%u\n",
               kProbeNonce,
               (int)getpid(),
               (unsigned)getuid(),
               (unsigned)geteuid(),
               (unsigned)getgid(),
               (unsigned)getegid());
        fflush(stdout);
        return 0;
    }

    if (strcmp(argv[1], "--child") == 0) {
        printf("CHILD_OK uid=%u euid=%u gid=%u egid=%u\n",
               (unsigned)getuid(),
               (unsigned)geteuid(),
               (unsigned)getgid(),
               (unsigned)getegid());
        fflush(stdout);
        return (getuid() == 0 && geteuid() == 0 && getgid() == 0 && getegid() == 0) ? 0 : 2;
    }

    if (strcmp(argv[1], "--sleep") == 0) {
        sleep(10);
        return 0;
    }

    if (strcmp(argv[1], "--autorelease") == 0) {
        char *childArgv[] = {argv[0], "--ping", NULL};
        char *childEnvp[] = {
            "OBJC_DEBUG_MISSING_POOLS=halt",
            "RELAXIN_TEST_AUTORELEASE=1",
            NULL,
        };
        pid_t child = 0;
        int rc = posix_spawn(&child, argv[0], NULL, NULL, childArgv, childEnvp);
        if (rc != 0) {
            fprintf(stderr, "autorelease: posix_spawn failed rc=%d (%s)\n", rc, strerror(rc));
            return 1;
        }
        return wait_child(child, "autorelease");
    }

    if (strcmp(argv[1], "--persona") == 0) {
        if (setgid(501) != 0 || setuid(501) != 0) {
            fprintf(stderr, "persona: failed to drop to mobile uid/gid errno=%d\n", errno);
            return 1;
        }
        if (getuid() != 501 || geteuid() != 501) {
            fprintf(stderr, "persona: expected uid 501, got %u/%u\n", (unsigned)getuid(), (unsigned)geteuid());
            return 1;
        }

        posix_spawnattr_t attr;
        if (posix_spawnattr_init(&attr) != 0) {
            fprintf(stderr, "persona: posix_spawnattr_init failed\n");
            return 1;
        }
        int rc = posix_spawnattr_set_persona_np(&attr, 99, POSIX_SPAWN_PERSONA_FLAGS_OVERRIDE);
        if (rc == 0)
            rc = posix_spawnattr_set_persona_uid_np(&attr, 0);
        if (rc == 0)
            rc = posix_spawnattr_set_persona_gid_np(&attr, 0);
        if (rc != 0) {
            fprintf(stderr, "persona: posix_spawnattr_set_persona_* failed rc=%d (%s)\n", rc, strerror(rc));
            posix_spawnattr_destroy(&attr);
            return 1;
        }

        char *childArgv[] = {argv[0], "--child", NULL};
        pid_t child = 0;
        rc = posix_spawn(&child, argv[0], NULL, &attr, childArgv, environ);
        posix_spawnattr_destroy(&attr);
        if (rc != 0) {
            fprintf(stderr, "persona: posix_spawn failed rc=%d (%s)\n", rc, strerror(rc));
            return 1;
        }
        return wait_child(child, "persona");
    }

    fprintf(stderr, "unknown mode: %s\n", argv[1]);
    return 2;
}
"""

PROBE_ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>platform-application</key>
\t<true/>
\t<key>com.apple.private.persona-mgmt</key>
\t<true/>
\t<key>com.apple.private.security.no-sandbox</key>
\t<true/>
</dict>
</plist>
"""

TWEAK_LOADER_SOURCE = r"""
#include <objc/message.h>
#include <objc/runtime.h>
#include <stdio.h>
#include <stdlib.h>

extern id objc_autorelease(id obj);

static const char kTweakNonce[] = PROBE_NONCE;

__attribute__((constructor)) static void relaxin_autorelease_test_ctor(void) {
    if (!getenv("RELAXIN_TEST_AUTORELEASE"))
        return;
    Class cls = objc_getClass("NSObject");
    id obj = ((id (*)(id, SEL))objc_msgSend)((id)cls, sel_registerName("new"));
    (void)objc_autorelease(obj);
    printf("TWEAK_AUTORELEASE_CONSTRUCTOR_OK=1 nonce=%s\n", kTweakNonce);
    fflush(stdout);
}
"""


class TestFailure(RuntimeError):
    pass


def find_iphone_cli(explicit):
    if explicit:
        path = Path(explicit).expanduser().resolve()
        if path.is_file():
            return str(path)
        raise TestFailure(f"iphone-cli not found at {explicit}")
    env = os.environ.get("IPHONE_CLI")
    if env and Path(env).is_file():
        return env
    on_path = shutil.which("iphone-cli")
    if on_path:
        return on_path
    sibling = ROOT.parent / "iphone-cli/Build/Products/iphone-cli"
    if sibling.is_file():
        return str(sibling)
    raise TestFailure("iphone-cli not found; pass --iphone-cli or set IPHONE_CLI")


class Guest:
    def __init__(self, cli, vm):
        self.cli = cli
        self.vm = vm

    def run(self, *args, check=True, timeout=60):
        cmd = [self.cli, *args]
        result = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout)
        if check and result.returncode != 0:
            raise TestFailure(
                f"command failed ({result.returncode}): {' '.join(cmd)}\n"
                f"stdout: {result.stdout.strip()}\nstderr: {result.stderr.strip()}"
            )
        return result

    def call(self, method, params=None, timeout=30, check=True):
        args = ["guest", "call", method]
        if params is not None:
            args.append(json.dumps(params))
        args += ["--vm", self.vm, "--timeout", str(timeout)]
        res = self.run(*args, check=check, timeout=timeout + 15)
        if res.returncode != 0:
            return None
        return json.loads(res.stdout) if res.stdout.strip() else {}

    def health(self, timeout=5):
        res = self.run("guest", "health", "--vm", self.vm, "--timeout", str(timeout), check=False, timeout=timeout + 5)
        if res.returncode != 0 or not res.stdout.strip():
            return None
        try:
            return json.loads(res.stdout)
        except json.JSONDecodeError:
            return None

    def eval_js(self, source, timeout=30):
        resp = self.call("script.eval", {"source": source}, timeout=timeout)
        if not resp.get("ok"):
            raise TestFailure(f"script.eval failed: {resp}")
        raw = resp.get("result")
        if isinstance(raw, str):
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                return raw
        return raw

    def exec_proc(self, path, args=None, timeout=30):
        js = f"proc.run({json.dumps(path)}, {json.dumps(args or [])});"
        return self.eval_js(js, timeout=timeout)

    def push(self, local_path, remote_path, mode="0755"):
        self.run("guest", "push", str(local_path), remote_path, "--mode", mode, "--vm", self.vm)


def pass_checkpoint(name, detail=""):
    suffix = f" ({detail})" if detail else ""
    print(f"[PASS] {name}{suffix}", flush=True)


def wait_for_device_info(guest, timeout=90):
    deadline = time.time() + timeout
    last_err = None
    while time.time() < deadline:
        res = guest.run("guest", "call", "device.info", "--vm", guest.vm, "--timeout", "10", check=False, timeout=20)
        if res.returncode == 0 and res.stdout.strip():
            return json.loads(res.stdout)
        last_err = (res.stderr or res.stdout).strip()
        time.sleep(2)
    raise TestFailure(f"timed out waiting for device.info: {last_err}")


def wait_for_userspace_reboot(guest, old_pid, expected_boot_uuid, timeout=150):
    deadline = time.time() + timeout
    new_pid = None
    while time.time() < deadline:
        h = guest.health(timeout=5)
        if h and h.get("pid") and h["pid"] != old_pid:
            new_pid = h["pid"]
            break
        time.sleep(2)
    if new_pid is None:
        raise TestFailure(f"daemon PID did not change from {old_pid} within {timeout}s (launchd may have hung)")
    info = wait_for_device_info(guest, timeout=90)
    if expected_boot_uuid and info.get("boot_session_uuid") != expected_boot_uuid:
        raise TestFailure(
            f"boot_session_uuid changed ({expected_boot_uuid} -> {info.get('boot_session_uuid')}): "
            "device rebooted/panicked instead of userspace reboot"
        )
    return new_pid, info


def crash_names(guest):
    data = guest.call("logs.crashes", timeout=20)
    return {c["name"]: c for c in data.get("crashes", [])}


def verify_daemons(guest):
    data = guest.call("processes.list", timeout=20)
    procs = data.get("processes", data if isinstance(data, list) else [])
    by_name = {}
    for p in procs:
        by_name.setdefault(p.get("name", ""), []).append(p)
    required = ("launchd", "hookd", "jailbreakd", "SpringBoard", "fileproviderd")
    missing = [name for name in required if name not in by_name]
    if missing:
        raise TestFailure(f"missing expected running daemons: {missing}")
    if "boomerang" in by_name:
        raise TestFailure(f"boomerang is still running: {by_name['boomerang']}")
    summary = ", ".join(f"{n}={by_name[n][0].get('pid')}" for n in required)
    pass_checkpoint("daemons", summary)
    return by_name


def verify_trustcache_info(guest, jbroot):
    res = guest.exec_proc(f"{jbroot}/basebin/jbctl", ["trustcache", "info"])
    if res.get("status") != 0:
        raise TestFailure(f"jbctl trustcache info failed: {res}")
    stdout = res.get("stdout", "")
    for needle in ("Status: complete", "Health: healthy", "Appendable: yes"):
        if needle not in stdout:
            raise TestFailure(f"trustcache info missing {needle!r}:\n{stdout}")
    return stdout


def compile_ios_probes(work_dir, nonce):
    sdk = subprocess.check_output(["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True).strip()
    probe_c = work_dir / "probe.c"
    probe_bin = work_dir / "relaxin-probe"
    probe_c.write_text(PROBE_SOURCE)
    subprocess.run(
        [
            "xcrun", "--sdk", "iphoneos", "clang",
            "-arch", "arm64e",
            "-isysroot", sdk,
            "-miphoneos-version-min=16.0",
            "-Wall", "-Wextra", "-Werror",
            f'-DPROBE_NONCE="{nonce}"',
            str(probe_c), "-o", str(probe_bin),
        ],
        check=True,
    )
    probe_ent = work_dir / "probe.entitlements"
    probe_ent.write_text(PROBE_ENTITLEMENTS)
    subprocess.run(["ldid", f"-S{probe_ent}", str(probe_bin)], check=True)

    tweak_c = work_dir / "tweak_loader.c"
    tweak_dylib = work_dir / "TweakLoader.dylib"
    tweak_c.write_text(TWEAK_LOADER_SOURCE)
    subprocess.run(
        [
            "xcrun", "--sdk", "iphoneos", "clang",
            "-arch", "arm64e",
            "-isysroot", sdk,
            "-miphoneos-version-min=16.0",
            "-dynamiclib",
            "-Wall", "-Wextra", "-Werror",
            f'-DPROBE_NONCE="{nonce}"',
            "-lobjc",
            str(tweak_c), "-o", str(tweak_dylib),
        ],
        check=True,
    )
    subprocess.run(["ldid", "-S", str(tweak_dylib)], check=True)
    return probe_bin, tweak_dylib


def ensure_vm_running(guest, restore_snapshot=None):
    vm_list = guest.run("vm", "list").stdout.splitlines()
    state = None
    for line in vm_list:
        parts = line.split("\t")
        if parts and parts[0] == guest.vm:
            state = parts[1] if len(parts) > 1 else None
            break
    if state is None:
        raise TestFailure(f"VM {guest.vm!r} not found in iphone-cli vm list")

    if restore_snapshot:
        if state == "running":
            guest.run("vm", "stop", guest.vm, "--force", timeout=60)
            state = "stopped"
        guest.run("vm", "snapshot", "restore", guest.vm, restore_snapshot, timeout=120)
        pass_checkpoint("vm.snapshot_restore", restore_snapshot)

    if state != "running":
        guest.run(
            "vm", "launch", guest.vm,
            "--headless", "--detach", "--timeout", "180",
            "--enable-feature", "phyrw",
            timeout=200,
        )
        pass_checkpoint("vm.launch", f"{guest.vm} with phyrw")
    else:
        pass_checkpoint("vm.running", guest.vm)


def run_fresh_jailbreak(guest, ipa_path):
    health = guest.health(timeout=10)
    if health and health.get("setup_pending"):
        guest.call("setup.skip", {"force": True}, timeout=60)
        time.sleep(2)
    guest.call("screen.unlock", timeout=15, check=False)

    info_before = wait_for_device_info(guest, timeout=60)
    boot_uuid = info_before["boot_session_uuid"]
    old_pid = info_before["agent"]["pid"]

    guest.run("guest", "app", "install", str(ipa_path), "--vm", guest.vm, timeout=120)
    guest.run("guest", "app", "open", BUNDLE_ID, "--vm", guest.vm, timeout=30)

    deadline = time.time() + 30
    while time.time() < deadline:
        tree = guest.call("ui.tree", timeout=15)
        labels = [el.get("label", "") for el in tree.get("elements", [])]
        if "Jailbreak" in labels:
            break
        time.sleep(1)
    else:
        raise TestFailure("Relaxin UI did not show 'Jailbreak' button")

    tapped = guest.call("ui.tap_element", {"text": "Jailbreak", "match": "exact"}, timeout=15)
    if not tapped.get("tapped"):
        raise TestFailure(f"failed to tap Jailbreak button: {tapped}")

    new_pid, info_after = wait_for_userspace_reboot(guest, old_pid, boot_uuid, timeout=180)
    jb = info_after.get("jailbreak") or {}
    basebin = guest.call("device.basebin", timeout=15)
    if not jb.get("jbroot") or jb.get("source") != "systemhook" or not basebin.get("installed_present"):
        raise TestFailure(f"post-jailbreak state incomplete: jailbreak={jb} basebin={basebin}")

    pass_checkpoint(
        "jailbreak.fresh",
        f"pid {old_pid}->{new_pid}, jbroot={jb['jbroot']}, basebin={basebin.get('installed')}",
    )
    return info_after


def verify_postjb_ui(guest):
    guest.call("screen.unlock", timeout=15, check=False)
    guest.run("guest", "app", "open", BUNDLE_ID, "--vm", guest.vm, timeout=30)
    deadline = time.time() + 20
    labels = []
    while time.time() < deadline:
        tree = guest.call("ui.tree", timeout=15)
        labels = [el.get("label", "") for el in tree.get("elements", [])]
        if "Restart Userspace" in labels and "Restart SpringBoard" in labels:
            pass_checkpoint("relaxin.postjb_ui", "Restart SpringBoard + Restart Userspace visible")
            return
        time.sleep(1)
    raise TestFailure(f"Relaxin post-jailbreak UI missing expected actions; saw {labels}")


def run_live_basebin_probes(guest, jbroot):
    nonce = secrets.token_hex(8)
    remote_tmp = f"{jbroot}/tmp"
    remote_probe = f"{remote_tmp}/relaxin-probe-{nonce}"
    remote_tweak = f"{jbroot}/usr/lib/TweakLoader.dylib"
    backup_tweak = f"{jbroot}/usr/lib/.TweakLoader.dylib.bak-{nonce}"
    backed_up = False

    with tempfile.TemporaryDirectory(prefix="relaxin-iphone-cli-probe.") as td:
        probe_bin, tweak_dylib = compile_ios_probes(Path(td), nonce)

        guest.call("files.mkdir", {"path": remote_tmp}, check=False)
        guest.call("files.chmod", {"path": remote_tmp, "mode": "0755"}, check=False)
        guest.push(probe_bin, remote_probe, mode="0755")

        try:
            # Checkpoint: trustcache add + execute newly signed binary
            before_tc = verify_trustcache_info(guest, jbroot)
            add_res = guest.exec_proc(f"{jbroot}/basebin/jbctl", ["trustcache", "add", remote_probe])
            if add_res.get("status") != 0:
                raise TestFailure(f"jbctl trustcache add failed for probe: {add_res}")
            after_tc = verify_trustcache_info(guest, jbroot)
            if after_tc == before_tc:
                raise TestFailure("jbctl trustcache info did not change after adding fresh probe CDHash")

            ping = guest.exec_proc(remote_probe, ["--ping"])
            if ping.get("status") != 0 or f"PING_OK nonce={nonce}" not in ping.get("stdout", ""):
                raise TestFailure(f"trusted probe failed to run: {ping}")
            pass_checkpoint("trustcache.append_and_exec", f"nonce={nonce}")

            # Checkpoint: jbctl proc_set_debugged on an active process
            daemon_pid = guest.health(timeout=10)["pid"]
            dbg_res = guest.exec_proc(f"{jbroot}/basebin/jbctl", ["proc_set_debugged", str(daemon_pid)])
            if dbg_res.get("status") != 0:
                raise TestFailure(f"jbctl proc_set_debugged {daemon_pid} failed: {dbg_res}")
            pass_checkpoint("jbctl.proc_set_debugged", f"pid={daemon_pid}")

            # Checkpoint: systemhook persona-99 override + libjailbreak ucred fix
            persona = guest.exec_proc(remote_probe, ["--persona"])
            if persona.get("status") != 0 or "CHILD_OK uid=0 euid=0 gid=0 egid=0" not in persona.get("stdout", ""):
                raise TestFailure(f"persona root escalation failed: {persona}")
            pass_checkpoint("systemhook.persona_and_ucred", "uid=501 -> persona 99 -> uid=0/gid=0")

            # Checkpoint: systemhook autorelease pool around TweakLoader.dylib with OBJC_DEBUG_MISSING_POOLS=halt
            existing = guest.call("files.list", {"path": f"{jbroot}/usr/lib"}, timeout=15)
            existing_names = {e["name"] for e in existing.get("entries", [])}
            if "TweakLoader.dylib" in existing_names:
                guest.call("files.rename", {"from": remote_tweak, "to": backup_tweak})
                backed_up = True

            guest.push(tweak_dylib, remote_tweak, mode="0755")
            tc_tweak = guest.exec_proc(f"{jbroot}/basebin/jbctl", ["trustcache", "add", remote_tweak])
            if tc_tweak.get("status") != 0:
                raise TestFailure(f"jbctl trustcache add failed for TweakLoader.dylib: {tc_tweak}")

            ar = guest.exec_proc(remote_probe, ["--autorelease"])
            ar_out = ar.get("stdout", "")
            if (
                ar.get("status") != 0
                or ar.get("signal") is not None
                or f"TWEAK_AUTORELEASE_CONSTRUCTOR_OK=1 nonce={nonce}" not in ar_out
                or f"PING_OK nonce={nonce}" not in ar_out
            ):
                raise TestFailure(f"systemhook autorelease pool test failed under OBJC_DEBUG_MISSING_POOLS=halt: {ar}")
            pass_checkpoint("systemhook.autorelease_pool", "TweakLoader constructor survived OBJC_DEBUG_MISSING_POOLS=halt")
        finally:
            guest.call("files.remove", {"path": remote_probe}, check=False)
            guest.call("files.remove", {"path": remote_tweak}, check=False)
            if backed_up:
                guest.call("files.rename", {"from": backup_tweak, "to": remote_tweak}, check=False)


def run_second_userspace_reboot(guest, jbroot, boot_uuid):
    old_pid = guest.health(timeout=10)["pid"]
    # Trigger userspace reboot via jbctl (exercises launchdhook/boomerang + boomerang/launchd_release + hookd/client_pause).
    guest.call(
        "script.eval",
        {"source": f"proc.run('{jbroot}/basebin/jbctl', ['reboot_userspace']);"},
        timeout=15,
        check=False,
    )
    new_pid, info = wait_for_userspace_reboot(guest, old_pid, boot_uuid, timeout=150)
    jb = info.get("jailbreak") or {}
    if jb.get("jbroot") != jbroot or jb.get("source") != "systemhook":
        raise TestFailure(f"jailbreak lost after userspace reboot: {jb}")
    verify_daemons(guest)
    verify_trustcache_info(guest, jbroot)
    pass_checkpoint("userspace_reboot.second", f"pid {old_pid}->{new_pid}, same boot_session_uuid")


def verify_no_new_crashes(guest, before_crashes):
    after_crashes = crash_names(guest)
    new_names = sorted(set(after_crashes) - set(before_crashes))
    watched = ("launchd", "hookd", "boomerang", "jailbreakd", "Relaxin", "SpringBoard", "fileproviderd", "relaxin-probe")
    bad = [
        name for name in new_names
        if any(w.lower() in after_crashes[name].get("process", name).lower() for w in watched)
    ]
    if bad:
        raise TestFailure(f"new critical crashes detected: {bad}")
    pass_checkpoint("crashes", f"0 critical new crashes (total new={len(new_names)})")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vm", default="Durian", help="iphone-cli VM name (default: Durian)")
    parser.add_argument("--ipa", default=str(ROOT / "build/Relaxin.ipa"), help="Path to Relaxin.ipa")
    parser.add_argument("--iphone-cli", dest="iphone_cli", help="Path to iphone-cli binary")
    parser.add_argument("--restore-snapshot", help="Restore this VM snapshot before running")
    parser.add_argument("--skip-jailbreak", action="store_true", help="Skip fresh jailbreak if already jailbroken")
    parser.add_argument("--skip-userspace-reboot", action="store_true", help="Skip second userspace reboot check")
    args = parser.parse_args()

    cli = find_iphone_cli(args.iphone_cli)
    guest = Guest(cli, args.vm)

    ensure_vm_running(guest, restore_snapshot=args.restore_snapshot)
    info = wait_for_device_info(guest, timeout=90)
    boot_uuid = info["boot_session_uuid"]
    crashes_before = crash_names(guest)

    jb = info.get("jailbreak") or {}
    if not jb.get("jbroot") or jb.get("source") != "systemhook":
        if args.skip_jailbreak:
            raise TestFailure("VM is not jailbroken and --skip-jailbreak was passed")
        ipa = Path(args.ipa).resolve()
        if not ipa.is_file():
            raise TestFailure(f"IPA not found: {ipa} (run 'make app' first)")
        info = run_fresh_jailbreak(guest, ipa)
        jb = info["jailbreak"]
        boot_uuid = info["boot_session_uuid"]
    else:
        pass_checkpoint("jailbreak.already_active", f"jbroot={jb['jbroot']}")

    jbroot = jb["jbroot"]
    verify_daemons(guest)
    verify_trustcache_info(guest, jbroot)
    pass_checkpoint("trustcache.info", "complete, healthy, appendable")
    verify_postjb_ui(guest)
    run_live_basebin_probes(guest, jbroot)

    if not args.skip_userspace_reboot:
        run_second_userspace_reboot(guest, jbroot, boot_uuid)

    verify_no_new_crashes(guest, crashes_before)
    print("\nAll iphone-cli BaseBin checkpoints passed!", flush=True)


if __name__ == "__main__":
    try:
        main()
    except TestFailure as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        sys.exit(1)
