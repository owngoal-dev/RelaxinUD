# Terminus backend integration audit — iPhone14,7 / iOS 27.0.1

Date: 2027-01-02
Repository: `remontsuri/RelaxinUD`
Branch: `iphone14-7-kernel-access-audit`

## Result

The public Terminus source now contains an exact target row for:

- machine: `iPhone14,7`
- build: `24A446`
- kernel VA width: 39 bits
- ANE generation: H11
- geometry: redirect
- RemoteCall family: 438

The row is in `Revealer-team/Terminus/sources/kaslr/offsets.c`. Terminus' public README lists `iPhone14,7` among the `24A446` targets. This establishes that the source has a profile for this machine/build. It does **not**, by itself, establish a successful hardware run on this exact device.

Terminus exposes a process-wide kernel-virtual-memory API in `sources/krw/krw.h`:

- `krw_init(logger)`
- `krw_kreadbuf(kaddr, output, size)`
- `krw_kwritebuf(kaddr, input, size)`
- `krw_info()` (runtime slide, kernel base, readable range, capabilities)
- `krw_last_error()`
- `krw_deinit()`

Its initialization performs exact machine/build selection, exact kernelcache acquisition and KASLR recovery, ANE target derivation, and primitive activation. The API does not expose a TTBR1_EL1 value or physical-memory callbacks.

Primary sources:
- https://github.com/Revealer-team/Terminus
- https://github.com/Revealer-team/Terminus/blob/main/sources/kaslr/offsets.c
- https://github.com/Revealer-team/Terminus/blob/main/sources/krw/krw.h
- https://github.com/Revealer-team/Terminus/blob/main/readme.md

## Why a direct drop-in is not correct

Relaxin's current `kernel_access_source` contract is physical:

- `kernelBase`
- `kernelTTEP`
- `physreadbuf`
- `physwritebuf`

`kernel_access_init()` currently rejects a source without all four values, and installs the physical callbacks into `gPrimitives`. The current `kernel_access_open_vmapple()` supplies them through `vmapplephyrw_get_info()`; this is a VM-host interface, not a physical-iPhone provider.

Terminus supplies **kernel virtual** read/write callbacks. It does not supply the physical read/write pair or TTBR1 required by the existing source contract. Assigning a fabricated TTBR1, treating a kernel VA as a PA, or wrapping `krw_kreadbuf` as a physical callback would be incorrect.

Relevant Relaxin files:
- `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access.h`
- `Vendor/Dopamine/BaseBin/libjailbreak/src/kernel_access.c`
- `Vendor/Dopamine/BaseBin/libjailbreak/src/primitives.c`
- `Vendor/Dopamine/BaseBin/libjailbreak/src/translation.c`
- `Vendor/Dopamine/BaseBin/libjailbreak/src/info_profile.c`

## Feasible integration boundary

A real integration should add a separate virtual-memory source contract rather than pretending Terminus is a physical-RW provider:

1. Add optional `kreadbuf` and `kwritebuf` callbacks to `kernel_access_source`.
2. Let `kernel_access_init()` accept either:
   - the existing physical source plus a valid TTBR1, or
   - a virtual source with a verified runtime kernel base and direct virtual read/write callbacks.
3. For the virtual path, install the callbacks into `gPrimitives.kreadbuf` / `gPrimitives.kwritebuf` before `jbinfo_build()`, and verify the Mach-O magic at the reported runtime kernel base.
4. Keep `kernelTTEP` explicitly unavailable on the virtual path. Do not initialize a physical page-table walker from a guessed value.
5. Where physical-address translation is needed, use the existing SPTM PTOV discovery path only after it has been shown to initialize from the live kernel using the virtual callbacks. The current `libjailbreak_translation_init()` has a distinct SPTM path that reads the kernel PTOV table and kernel pmap root.
6. Make protected read/write wrappers explicitly distinguish direct virtual KRW from physical access. Do not silently treat virtual KRW as full physical access.
7. Add runtime checks for the exact `iPhone14,7 / 24A446` pair, ANE subtype/geometry, kernelcache identity, capability bits, and successful readback/restore probes. On any mismatch, fail closed and deinitialize Terminus.

This is an architectural integration plan, not an implemented provider. Terminus source and its HWX resources/build settings must be incorporated and built before these callbacks can be linked into Relaxin.

## Important capability limit

Terminus documents a data-oriented kernel read/write primitive. It does not claim an SPTM bypass, arbitrary writes to SPTM-protected/read-only kernel pages, kernel-code execution, or a complete jailbreak. Therefore, even a successful Terminus-backed kernel-access stage would not prove that Relaxin's later physical-RW, trust-cache, TXM/SPTM, or bootstrap stages can run on this iPhone.

The next acceptance gates are separate:

- Terminus KRW initializes on the actual `iPhone14,7 / 24A446`.
- Runtime kernel base and capabilities are verified.
- Read and reversible write/restore probes pass.
- Relaxin's kernel layout and SPTM/TXM analysis pass using the virtual backend.
- Every later write primitive required by Relaxin is independently demonstrated to work under SPTM.

## Licensing

Terminus is GPL-3.0. Before copying its implementation or resources into Relaxin, verify the destination project's licensing and preserve the required notices and source obligations. This audit does not copy Terminus exploit sources or model resources.

## Status

- Exact Terminus profile row found: **yes**
- Public README lists this machine/build: **yes**
- Hardware validation on this exact iPhone14,7 confirmed by the sources inspected here: **not established**
- Terminus API is a direct replacement for `kernel_access_open_vmapple()`: **no**
- A separate virtual-KRW adapter is technically plausible: **yes, subject to the gates above**
- Adapter implemented, built, or device-tested in this branch: **no**
- IPA produced: **no**
