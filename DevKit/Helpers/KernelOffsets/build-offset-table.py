#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
从 kernelcache 语料库生成 Relaxin 内置偏移表。

对语料库中每个 kernelcache 运行 rlx-dump-kernel-offsets（它编译的是引擎自己的
StaticProfile.c / Patterns.c，因此结果与设备端逐位一致），把输出汇总成一张按
"<设备标识>|<系统 Build>" 索引的 XML plist，供 Task02 直接查表。

    ./build-offset-table.py                       # 默认语料库与输出路径
    ./build-offset-table.py --corpus ~/kernelcaches
    ./build-offset-table.py --min-version 16.5 --max-version 26.0.1
    ./build-offset-table.py --report              # 只打印覆盖率，不写文件

默认收录抓取工具已写入语料索引的 arm64/arm64e kernelcache。本工具不重复产品范围
策略，只按可选的 --min-version / --max-version 窗口收窄并核对实际提取架构。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import plistlib
import subprocess
import sys
from dataclasses import dataclass

# --------------------------------------------------------------------------- #
# 常量
# --------------------------------------------------------------------------- #

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))
DEFAULT_CORPUS = os.path.expanduser("~/Projects/kernelcaches")
DEFAULT_TOOL = os.path.join(ROOT, "build", "KernelOffsets", "rlx-dump-kernel-offsets")
DEFAULT_OUTPUT = os.path.join(ROOT, "Relaxin", "Resources", "KernelOffsets.plist")

# 与 RLXKernelOffsetTable.m 中的解析器共用的格式号。改动布局必须同时改两处。
TABLE_SCHEMA = 1

# 与 ROCKET_STATIC_PROFILE_VERSION 对应。
PROFILE_VERSION = 1

# 与 RLXKernelOffsetTable.m 的 RLXKernelOffsetProfileFlag 对应。
FLAG_ARM64E = 1 << 0
FLAG_SPTM = 1 << 1
FLAG_FILESET = 1 << 2
FLAG_PPL_TEXT = 1 << 3
FLAG_GFX_OFFSETS = 1 << 4

SYMBOL_KEYS = (
    "cpu_ttep",
    "gVirtBase",
    "gPhysBase",
    "gPhysSize",
    "ptov_table",
    "allproc",
    "vm_map_pmap",
    "arm_tt_l1_index_mask",
    "t1sz_boot",
    "kernel_el",
)

GFX_KEYS = (
    "userClientToOwnerOffset",
    "submitObjectAddressOffset",
    "ownerToStateOffset",
    "stateControlOffset",
    "ownerPatchedPointerOffset",
    "stateSubmitObjectOffset",
    "stateAddressBiasOffset",
    "stateLengthOffset",
    "ownerResourceTableOffset",
    "resourceTableEntriesOffset",
    "resourceObjectMemoryOffset",
    "resourceMemoryAddressOffset",
    "ioGpuUserClientTypeStaticAddress",
    "mobileFramebufferUserClientTypeStaticAddress",
    "agxSubmitHandlerVtableAddress",
)

REQUIRED_IOSURFACE_KEYS = (
    "kernelStruct.IOSurface.ranges",
    "kernelStruct.IOSurface.rangeCount",
)

REQUIRED_IOREGISTRY_KEYS = (
    "kernelSymbol.gIORegistryLastID",
)

REQUIRED_SPTM_PHYSMAP_KEYS = (
    "kernelSymbol.libsptm_frame_table",
)

PHYSICAL_ATTRIBUTE_KEYS = (
    "kernelSymbol.pp_attr_table",
    "kernelSymbol.pv_head_table",
)

def signed64(value: int) -> int:
    """
    plist 的整数是有符号的，而内核地址会超过 Int64 最大值。

    存二进制补码，读端用 -unsignedLongLongValue 取回原值：位模式不变，两边都不
    需要额外的约定。
    """
    if value >= 1 << 63:
        return value - (1 << 64)
    return value


def version_key(version: str) -> tuple:
    parts = []
    for component in version.split("."):
        try:
            parts.append(int(component))
        except ValueError:
            parts.append(0)
    while len(parts) < 4:
        parts.append(0)
    return tuple(parts)


# --------------------------------------------------------------------------- #
# 语料库
# --------------------------------------------------------------------------- #


@dataclass
class Kernelcache:
    version: str
    build: str
    arch: str
    path: str
    sha256: str
    sptm_path: str
    sptm_sha256: str
    txm_path: str
    txm_sha256: str
    devices: tuple

    @property
    def identity(self) -> tuple:
        return (self.sha256, self.sptm_sha256, self.txm_sha256)


def load_corpus(corpus: str, min_version: str, max_version: str) -> list:
    index_path = os.path.join(corpus, "index.json")
    if not os.path.isfile(index_path):
        sys.exit(f"[-] 语料库索引缺失: {index_path}")

    with open(index_path, "r", encoding="utf-8") as stream:
        index = json.load(stream)

    low = version_key(min_version)
    high = version_key(max_version)

    entries = []
    for entry in index.get("kernelcaches", []):
        version = entry.get("version", "")
        if not (low <= version_key(version) <= high):
            continue
        arch = entry.get("arch")
        if arch not in ("arm64", "arm64e"):
            continue
        devices = tuple(entry.get("devices", []))
        path = os.path.join(corpus, entry["path"])
        if not os.path.isfile(path):
            print(f"[!] 跳过缺失文件: {path}", file=sys.stderr)
            continue
        sptm = entry.get("sptm") if isinstance(entry.get("sptm"), dict) else {}
        txm = entry.get("txm") if isinstance(entry.get("txm"), dict) else {}
        sptm_path = os.path.join(corpus, sptm.get("path", "")) if sptm.get("path") else ""
        txm_path = os.path.join(corpus, txm.get("path", "")) if txm.get("path") else ""
        entries.append(
            Kernelcache(
                version=version,
                build=entry["build"],
                arch=arch,
                path=path,
                sha256=entry["sha256"],
                sptm_path=sptm_path if os.path.isfile(sptm_path) else "",
                sptm_sha256=sptm.get("sha256", ""),
                txm_path=txm_path if os.path.isfile(txm_path) else "",
                txm_sha256=txm.get("sha256", ""),
                devices=devices,
            )
        )
    return entries


# --------------------------------------------------------------------------- #
# 提取
# --------------------------------------------------------------------------- #


def dump_kernelcache(tool: str, entry: Kernelcache) -> dict:
    command = [tool, entry.path]
    if entry.sptm_path and entry.txm_path:
        command.extend((entry.sptm_path, entry.txm_path))
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if result.returncode != 0:
        message = result.stderr.decode("utf-8", "replace").strip()
        raise RuntimeError(message or f"退出码 {result.returncode}")
    return json.loads(result.stdout.decode("utf-8"))


def profile_from_dump(dump: dict, entry: Kernelcache) -> dict:
    if dump.get("profileVersion") != PROFILE_VERSION:
        raise RuntimeError(
            f"profileVersion={dump.get('profileVersion')} 与生成器的 {PROFILE_VERSION} 不符"
        )
    if not dump.get("osVersion"):
        raise RuntimeError("提取结果缺少 osVersion")
    if bool(dump["isArm64e"]) != (entry.arch == "arm64e"):
        raise RuntimeError(f"提取结果的架构与语料索引不符: index={entry.arch} isArm64e={dump['isArm64e']}")
    if dump["isArm64e"]:
        if dump["isSPTMDevice"] == dump["hasPPLTextSection"]:
            raise RuntimeError("arm64e profile 必须且只能声明 PPL 或 SPTM 之一")
    elif dump["isSPTMDevice"] or dump["hasPPLTextSection"]:
        raise RuntimeError("arm64 profile 不应声明 PPL 或 SPTM")
    if "IOSurface" not in dump.get("offsetSets", []):
        raise RuntimeError("offsetSets 缺少 IOSurface")
    missing_iosurface = [key for key in REQUIRED_IOSURFACE_KEYS if key not in dump.get("offsetDictionary", {})]
    if missing_iosurface:
        raise RuntimeError(f"offsetDictionary 缺少 IOSurface 偏移: {missing_iosurface}")
    if "ioregistry" not in dump.get("offsetSets", []):
        raise RuntimeError("offsetSets 缺少 ioregistry")
    missing_ioregistry = [
        key for key in REQUIRED_IOREGISTRY_KEYS if key not in dump.get("offsetDictionary", {})
    ]
    if missing_ioregistry:
        raise RuntimeError(f"offsetDictionary 缺少 IORegistry 偏移: {missing_ioregistry}")
    physical_slots = [
        dump.get("offsetDictionary", {}).get(key, {}).get("value", 0)
        for key in PHYSICAL_ATTRIBUTE_KEYS
    ]
    if not physical_slots[0] or physical_slots[1] - physical_slots[0] != 8:
        raise RuntimeError(
            "pp_attr_table/pv_head_table 符号不相邻或被解析为同一地址: "
            + ", ".join(f"{key}=0x{value:x}" for key, value in zip(PHYSICAL_ATTRIBUTE_KEYS, physical_slots))
        )
    static_base = dump.get("staticKernelBase", 0)
    last_id = dump["offsetDictionary"]["kernelSymbol.gIORegistryLastID"].get("value", 0)
    if (
        not static_base
        or last_id < static_base
        or last_id - static_base >= 1 << 30
        or last_id % 8
    ):
        raise RuntimeError(
            f"gIORegistryLastID=0x{last_id:x} 不在有效内核映像窗口或未按 8 字节对齐"
        )
    if dump["isSPTMDevice"]:
        if "sptm_physmap" not in dump.get("offsetSets", []):
            raise RuntimeError("SPTM profile 的 offsetSets 缺少 sptm_physmap")
        missing_sptm_physmap = [
            key for key in REQUIRED_SPTM_PHYSMAP_KEYS if key not in dump.get("offsetDictionary", {})
        ]
        if missing_sptm_physmap:
            raise RuntimeError(f"SPTM profile 缺少 Full physrw 偏移: {missing_sptm_physmap}")
        zero_sptm_physmap = [
            key for key in REQUIRED_SPTM_PHYSMAP_KEYS if dump["offsetDictionary"][key]["value"] == 0
        ]
        if zero_sptm_physmap:
            raise RuntimeError(f"SPTM profile 的 Full physrw 偏移为 0: {zero_sptm_physmap}")
        required_firmware_offsets = (
            "kernelConstant.staticSptmBase",
            "kernelConstant.staticTxmBase",
            "kernelSymbol.txm_trustcache_root",
        )
        missing_firmware_offsets = [
            key for key in required_firmware_offsets if key not in dump.get("offsetDictionary", {})
        ]
        if missing_firmware_offsets:
            raise RuntimeError(f"SPTM profile 缺少固件镜像偏移: {missing_firmware_offsets}")
        if not entry.sptm_sha256 or not entry.txm_sha256:
            raise RuntimeError("SPTM profile 缺少 SPTM/TXM 镜像摘要")
    elif "sptm_physmap" in dump.get("offsetSets", []) or any(
        key in dump.get("offsetDictionary", {}) for key in REQUIRED_SPTM_PHYSMAP_KEYS
    ):
        raise RuntimeError("PPL profile 意外携带 SPTM Full physrw 偏移")

    flags = 0
    if dump["isArm64e"]:
        flags |= FLAG_ARM64E
    if dump["isSPTMDevice"]:
        flags |= FLAG_SPTM
    if dump["isFileset"]:
        flags |= FLAG_FILESET
    if dump["hasPPLTextSection"]:
        flags |= FLAG_PPL_TEXT
    if dump["hasGFXOffsets"]:
        flags |= FLAG_GFX_OFFSETS

    offsets = {}
    for key, value in dump["offsetDictionary"].items():
        # 引擎交给 libjailbreak 的字典只有 uint64；出现别的类型说明 XPF 的集合
        # 变了，宁可让生成失败也不要悄悄丢一个偏移。
        if value["type"] != "uint64":
            raise RuntimeError(f"偏移 {key} 的类型是 {value['type']}，不是 uint64")
        offsets[key] = signed64(value["value"])

    profile = {
        "kernelcacheSHA256": entry.sha256,
        "xnuBuild": dump["xnuBuild"],
        "osVersion": dump["osVersion"],
        "flags": flags,
        "staticKernelBase": signed64(dump["staticKernelBase"]),
        "sptmArgs": signed64(dump["sptmArgs"]),
        "xnuVersionPacked": signed64(dump["xnuVersionPacked"]),
        "symbols": {key: signed64(dump["symbols"][key]) for key in SYMBOL_KEYS},
        "offsetSets": list(dump["offsetSets"]),
        "offsets": offsets,
    }
    if dump["isSPTMDevice"]:
        profile["sptmSHA256"] = entry.sptm_sha256
        profile["txmSHA256"] = entry.txm_sha256
    if dump["hasGFXOffsets"]:
        profile["gfx"] = {key: signed64(dump["gfxOffsets"][key]) for key in GFX_KEYS}
    return profile


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #


def main() -> int:
    parser = argparse.ArgumentParser(
        description="生成 Relaxin 内置 kernelcache 偏移表",
    )
    parser.add_argument("--corpus", default=DEFAULT_CORPUS, help="kernelcache 语料库目录")
    parser.add_argument("--tool", default=DEFAULT_TOOL, help="rlx-dump-kernel-offsets 路径")
    parser.add_argument("--output", default=DEFAULT_OUTPUT, help="输出 plist 路径")
    parser.add_argument("--min-version", default="0", help="最低 iOS 版本（含）")
    parser.add_argument("--max-version", default="99", help="最高 iOS 版本（含）")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 4)
    parser.add_argument("--report", action="store_true", help="只打印覆盖率，不写文件")
    arguments = parser.parse_args()

    if not os.access(arguments.tool, os.X_OK):
        sys.exit(
            f"[-] 找不到提取工具: {arguments.tool}\n"
            f"    先运行 make -C DevKit/Helpers/KernelOffsets"
        )

    entries = load_corpus(arguments.corpus, arguments.min_version, arguments.max_version)
    if not entries:
        sys.exit("[-] 语料库在给定版本区间内没有 arm64/arm64e kernelcache")

    # 同一个三镜像组会出现在多个 IPSW 里；按内容去重后每组只提取一次。
    unique = {}
    for entry in entries:
        unique.setdefault(entry.identity, entry)
    print(
        f"[+] 语料库 {len(entries)} 条记录 / {len(unique)} 个不同 kernelcache "
        f"（{arguments.min_version} ~ {arguments.max_version}）",
        file=sys.stderr,
    )

    dumps = {}
    failures = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=arguments.jobs) as pool:
        futures = {
            pool.submit(dump_kernelcache, arguments.tool, entry): entry
            for entry in unique.values()
        }
        completed = 0
        for future in concurrent.futures.as_completed(futures):
            entry = futures[future]
            completed += 1
            try:
                dumps[entry.identity] = profile_from_dump(future.result(), entry)
            except Exception as error:  # noqa: BLE001 — 逐条记录，不中断整批
                failures[entry.identity] = (entry, str(error))
            print(
                f"\r    {completed}/{len(unique)}  失败 {len(failures)}",
                end="",
                file=sys.stderr,
            )
    print("", file=sys.stderr)

    for entry, message in failures.values():
        print(
            f"[!] {entry.version}/{entry.build} {os.path.basename(entry.path)}: {message}",
            file=sys.stderr,
        )

    # 内容相同的 profile 合并成一条，索引指向同一下标。
    profiles = []
    profile_index = {}
    index = {}
    conflicts = []
    covered_versions = {}

    for entry in sorted(entries, key=lambda item: (version_key(item.version), item.build)):
        profile = dumps.get(entry.identity)
        if profile is None:
            continue
        fingerprint = json.dumps(profile, sort_keys=True)
        position = profile_index.get(fingerprint)
        if position is None:
            position = len(profiles)
            profile_index[fingerprint] = position
            profiles.append(profile)
        for device in entry.devices:
            key = f"{device}|{entry.build}"
            existing = index.get(key)
            if existing is not None and existing != position:
                conflicts.append(key)
                continue
            index[key] = position
            covered_versions.setdefault(entry.version, set()).add(device)

    conflicts = sorted(set(conflicts))
    for key in conflicts:
        print(f"[!] {key} 有两个不同的 profile，拒绝生成", file=sys.stderr)

    print(
        f"[+] {len(index)} 个 设备|Build 条目，{len(profiles)} 个去重后的 profile",
        file=sys.stderr,
    )
    for version in sorted(covered_versions, key=version_key):
        print(
            f"    {version:<8} {len(covered_versions[version])} 台设备",
            file=sys.stderr,
        )

    if arguments.report:
        return 1 if failures or conflicts else 0

    if failures or conflicts:
        print("[-] 提取失败或索引冲突，保留现有偏移表不变", file=sys.stderr)
        return 1

    table = {
        "schema": TABLE_SCHEMA,
        "profileVersion": PROFILE_VERSION,
        "generatedAt": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
        "source": (
            f"{os.path.basename(os.path.normpath(arguments.corpus))} "
            f"iOS {arguments.min_version}-{arguments.max_version}"
        ),
        "profiles": profiles,
        "index": index,
    }

    os.makedirs(os.path.dirname(arguments.output), exist_ok=True)
    with open(arguments.output, "wb") as stream:
        plistlib.dump(table, stream, fmt=plistlib.FMT_XML, sort_keys=True)
    size = os.path.getsize(arguments.output)
    print(f"[+] 已写入 {arguments.output} ({size / 1024:.1f} KiB)", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main())
