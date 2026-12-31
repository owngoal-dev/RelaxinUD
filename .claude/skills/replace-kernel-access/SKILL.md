---
name: replace-kernel-access
description: Replace or add the virtual machine source that gives RelaxinBase its kernel access, i.e. the adapter behind `struct kernel_access_source` that RLXKernelAccess.m opens (today libvmapplephyrw). Checks what the new virtual machine offers, writes the adapter, wires headers, Makefile and build script, then verifies reads, writes and the page-table handoff to launchd. Use when the user runs /replace-kernel-access, or asks to 换虚拟机 / 换内核访问来源 / 接入新的 VM / 替换 vmapplephyrw / adopt another hypervisor in RelaxinBase. Only for owngoal-dev/RelaxinBase; not for finding offsets (XPF) or for later stages.
---

# Replace kernel access

RelaxinBase gets kernel access from the virtual machine it runs in, through one small struct.
Today that is an `iphone-cli` virtual machine started with `--enable-feature phyrw`, through
`Vendor/libvmapplephyrw`. Swapping it means a new adapter for that struct. XPF,
`kernel_access_init`, `jbinfo_build` and every later stage stay as they are.

**Boundary.** The source is something the owner of the virtual machine gives the guest: a
hypervisor call, a device, a driver they load. RelaxinBase contains no exploit, and `make check`
fails if one comes back. If the new source is a kernel vulnerability, stop and say so.

`SKILL_DIR` is the directory of this file. Paths below are relative to the repository;
`LJB` is `Vendor/Dopamine/BaseBin/libjailbreak`.

## 1. Read the current state

Line numbers move, so find the places again:

```sh
git grep -nE 'kernel_access_(open|init|deinit)' -- RelaxinEngine Vendor/Dopamine DevKit
git grep -nIl vmapple -- . ':!Vendor/libvmapplephyrw'
python3 -I "$SKILL_DIR/scripts/check-wiring.py" <repo>      # must pass before you start
```

Read `LJB/src/kernel_access.h` (the contract, it wins over this file), `kernel_access.c`,
`kernel_access_vmapple.c` (the example) and `RLXKernelAccess.m` `-build`. Work in an own
worktree on `origin/main`.

## 2. Check the virtual machine before writing code

Get an answer to each from its documentation or source. Ask the user for what neither says.

| Needed | Why | If missing |
| --- | --- | --- |
| Physical read **and** write from the app process | `kernel_access_init` returns `EINVAL` without both callbacks | Only virtual kernel read/write: stop. `kernel_access.c` and `kreadbuf_protected` need a redesign first, which is the user's decision |
| It reaches memory of PPL, SPTM and TXM, and can write pages the kernel has read-only | SPTM/TXM are read from memory; later stages write protected structures | Stop, later stages cannot work |
| Runtime address of the **outer** kernelcache header | XPF's `staticBase` is that header | The address of the inner `com.apple.kernel` gives a wrong slide. Subtract nothing by hand; ask for the right value |
| The guest's **real** `TTBR1_EL1` | Every translation walks it | A shadow table of the hypervisor is not usable. ASID and CnP bits may stay, they are masked |
| The slide (optional) | Only cross-check of base and kernelcache | Set 0. The check is skipped, so compare the kernelcache by hand in step 5 |
| A page-table entry written physically takes effect in the guest's MMU | The handoff to launchd writes them | Stage 04 still passes and the handoff fails. Settle this now: shadow tables, stage 2 write tracking, TLB |
| arm64e guest, 16 KB pages, true `hw.target`, model and build | `translation_init_levels`, the kernelcache download | Stop, or supply a matching kernelcache in the app bundle |

Report the table with the answers. If a row says stop, stop there.

## 3. Write the adapter

Copy `SKILL_DIR/assets/kernel_access_template.c` to `LJB/src/kernel_access_<name>.c`. The Makefile
takes every `src/*.c`. Fill in the transport and keep the rest:

- `kernel_access_open_<name>` returns `ENOTSUP` where there is no such virtual machine, on real
  hardware too, and never crashes the app. A trapping instruction needs a guarded probe, as in
  `vmapplephyrw_probe`.
- `*source` is written only when it returns 0. Release what was opened on every other path.
- The callbacks take any alignment and length, and return 0 or a positive errno, also for an
  address without memory. A Mach or IOKit code becomes an errno (`EIO` if nothing fits better).
- An aligned access of 4 or 8 bytes is a single one, because the kernel can be using that memory.
  Do the same for 2, which the page-table code writes. No `memcpy` on mapped memory.
- `close` releases the connection, or is `NULL`. It is called once: by `RLXKernelAccess` before
  `kernel_access_init`, by `kernel_access.c` from then on. Do not call it yourself after success.
- The adapter does not touch `gSystemInfo` or `gPrimitives`.

## 4. Wire it

| Place | Change |
| --- | --- |
| `LJB/src/kernel_access.h` | Declare `kernel_access_open_<name>` with what `ENOTSUP` means for it |
| `RelaxinEngine/KernelAccess/Access/RLXKernelAccess.m` | The only call. Replace it, or try several in order: go on only after `ENOTSUP`, stop at any other error |
| `LJB/Makefile` | Library path, `-I`, sources, and the dependency list of `$(TARGET)` |
| `DevKit/Helpers/build-basebin-resources.sh` | Three places: the `VENDOR_…` variable, the `git ls-files` list of the fingerprint, the `rsync`. Without the fingerprint entry a changed library builds from the old cache |
| `Relaxin/Resources/Relaxin.entitlements` | Only if a driver or device asks for one |
| `Vendor/<library>/LICENSE`, then `make licenses` | The app shows the licence |
| `README.md` "How kernel access plugs in", `Researches/Documents/04-kernel-access-acquisition.md` | Describe the new source |

If the old source goes away, remove its adapter, declaration, library and build entries in the same
change. Then:

```sh
git add -A -- <the files of this change>
python3 -I "$SKILL_DIR/scripts/check-wiring.py" <repo> [--removed vmapplephyrw]
make check
```

`make check` runs `kernel_access_init` against mock memory. It does not run the new adapter.

## 5. Rule out a wrong kernelcache

The app takes the first readable file: preboot, system path, app bundle, `Documents/`, download.
Nothing compares its version with the running kernel.

- Delete old `kernelcache*`, `sptm*` and `txm*` from `Documents/` of the test machine.
- If the virtual machine boots a kernelcache from the host, make sure the one in preboot is the
  same. Preboot comes first, so a copy in the bundle or `Documents/` does not help.

## 6. Verify in the virtual machine

Ask which machine to use, and take a snapshot first. In this order:

1. Access turned off: the app reports `phase=kernel_access_source` with `ENOTSUP` and keeps running.
2. Access turned on: the log has `kbase=0x…` and `kernel access ready`. Compare `kbase` with what the
   virtual machine says.
3. Once on a kernel with SPTM and once on one without, if the machine can run both. With SPTM the
   log also has `runtime firmware ready`.
4. Writes. Steps 1 to 3 only read, so they prove nothing here: privilege escalation has to pass.
5. The handoff to launchd (`physrw_pte_handoff`, or `physrw_handoff` on A12 to A14 without SPTM).
   This is where a virtual machine that ignores physical page-table writes fails.
6. A whole jailbreak with the userspace restart, a second run, and the removal.

## When `build` fails

| Diagnostic | Likely cause in the adapter |
| --- | --- |
| `kernel_access_source`, `ENOTSUP` | Access is off, or base or TTBR1 is not reported |
| `kernel_access_init`, `EINVAL`, no field | Base, TTBR1 or a callback is empty |
| `kernel_access_init`, `ERANGE` at `kernelConstant.slide` | The base is below the static one: a physical address, or without slide |
| `kernel_access_init`, `EPROTO` at `kernelConstant.slide` | Base of the inner kernel, or another kernelcache than the running one |
| `kernel_access_init`, `ENOTSUP`, no field | The guest has no 16 KB pages |
| `kernel_access_init`, `unknown status 1042` | The walk met an invalid entry: wrong TTBR1, often a shadow table |
| `kernel_access_init`, `EFAULT` | The walk left RAM: wrong TTBR1, or the callback rejects valid memory |
| `kernel_access_init`, `EPROTO`, no field | Translation works, but there is no Mach-O header at the base |
| `runtime_firmware_extraction` | The callback cannot read memory of SPTM or TXM |
| `analyze_kernelcache`, `kernel_layout` | Usually the kernelcache, not the adapter: see step 5 |
| Stage 04 passes, the handoff fails | Page-table writes do not reach the guest's MMU |

## Finish

Report in the user's language: the answers of step 2, the changed files, which of the six checks ran
on which machine and system, and which did not run. An adapter that never ran in its virtual machine
is not finished; say so plainly.
