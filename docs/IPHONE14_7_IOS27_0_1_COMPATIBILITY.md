# iPhone14,7 / iOS 27.0.1 compatibility audit

Target under investigation:

- Product identifier: `iPhone14,7` (iPhone 14, A15)
- OS version: `27.0.1`
- OS build: `24A446`

## Result

This checkout does **not** currently implement kernel access on a physical iPhone. A device identity match is not a kernel read/write primitive and must not be treated as proof of support.

The current acquisition path is:

1. `RLXKernelAccess -build` calls `kernel_access_open_vmapple()`.
2. The vendored implementation calls `vmapplephyrw_get_info()`.
3. It requires both `info.kc_base` and `info.ttbr1_el1`; otherwise it returns `ENOTSUP`.
4. The physical-memory callbacks are `vmapplephyrw_physread` and `vmapplephyrw_physwrite`.

That is a VM-host interface. It is not a physical-device backend. Consequently, changing target metadata, adding an iPhone14,7 profile, or changing the errno mapping cannot make kernel access work on this iPhone.

## Safe implementation boundary

Do not add a fallback that fabricates `kernelBase`, `kernelTTEP`, a slide, physical read/write callbacks, or reports access as active without a real provider.

A physical-device backend can only be integrated after its provider is independently available and its API/ABI, supported build range, read/write semantics, and failure cleanup are verified. The backend must fail closed when any prerequisite is missing.

## Required evidence before claiming support

- A real provider for this device and exact OS build.
- Verified initialization and teardown behavior.
- Read-only validation against known, non-sensitive kernel data.
- Explicit write-path validation in a controlled test environment.
- A build and runtime test on `iPhone14,7 / 24A446`.
- Diagnostics that distinguish unsupported hardware/provider from an unsupported OS build.

## Current status

| Component | Status |
|---|---|
| Device identity collection | Implemented generically |
| Exact target confirmation | Implemented through manifest matching |
| VM kernel-access backend | Implemented |
| Physical iPhone kernel-access backend | Not implemented |
| iPhone14,7 / 24A446 kernel access | Not supported by this checkout |
| IPA build/runtime validation on target | Not performed |

This audit intentionally makes no claim of an exploit, SPTM bypass, jailbreak, or kernel read/write capability.
