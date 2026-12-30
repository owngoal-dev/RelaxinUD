# RelaxinBase

The jailbreak environment of Relaxin, without any exploit.

**This repository contains no exploit and no other way into the kernel.** On an ordinary iPhone it changes nothing: the app stops at the stage that needs kernel access. It is made for a virtual machine whose owner gives the guest read and write access to physical memory and tells it where the kernel is. RelaxinBase sets up the RootHide environment on top of that access.

`make check` fails if exploit code comes back, in the sources or in what was built from them.

## What it contains

- **Relaxin**: the app, with the interface of the original.
- **RelaxinEngine**: gets the kernelcache that fits the device, then prepares the jailbreak root, starts BaseBin and restarts userspace.
- **RelaxinPostJailbreak**: the actions of an active environment, such as a userspace restart.
- **BaseBin**: tweak injection, the list of apps without injection, the cleaning of `/var`, and the services that packages rely on.
- **Irisin**: the package manager, always the newest release. It is the only app in a new jailbreak.
- **icli**: a command-line tool in BaseBin that installs packages, starts services and registers apps, so that none of it needs a shell.

## A new jailbreak

A new jailbreak root has the `roothide` runtime, BaseBin and Irisin, and nothing else: no shell, no `dpkg`, no `sudo`. Choose the other packages in Irisin and install them with Bootstrap Install.

To set a password, install `base`, `dash`, `sed`, `system-cmds` and `uikittools`, then use Reset Mobile Password in Relaxin.

## What was removed from Relaxin

- Every kernel exploit, the PAC bypass, and the tables and tools that served them
- Everything that hid the jailbreak from apps
- tvOS, visionOS and Relaxin Lite
- Sileo, Umbra and the Procursus bootstrap archive
- Installing Relaxin with TrollStore. BaseBin still knows apps from TrollStore Lite, which needs no exploit

## What is still missing

- A source of kernel access. `RLXKernelAccess.m` has the place for it and answers `ENOTSUP` until then, so a run ends at stage 4 of 12.
- The parts of privilege escalation and bootstrap identity for arm64e, which answer `ENOTSUP` too.
- The choice of XPF sets for a kernelcache. `RLXXPFSession` takes it as a parameter and does the rest.

## How kernel access plugs in

`Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` is the only list of what has to be known about the kernel: one line per value, with where it comes from and whether it can be missing. The struct, the checks and the hand-over to `launchd` are made from it.

1. Fill in a `struct kernel_access_source`: reading and writing of physical memory, the address of the kernel, its root page table.
2. Get the values from the kernelcache, by the names in the list, from `RLXXPFSession` or a table. On a kernel with SPTM add `kernelSymbol.sptm_args`.
3. Call `kernel_access_init`, then `jbinfo_build`. If a value is missing or wrong, they name it.

If the images of SPTM and TXM have to be read from memory first, `kernel_access_init` works with the values from the kernelcache alone.

## Building

Relaxin builds for devices only, not for the simulator. You need Xcode 26 or later with its Metal toolchain, and `gtar`, `ldid`, `dpkg-deb` and `trustcache` in `PATH`.

| Command | Result |
| --- | --- |
| `make app` | `build/Relaxin.ipa`, signed ad hoc. The only product |
| `make basebin` | Only BaseBin, which `make app` builds as well |
| `make check` | Looks for exploit code and other platforms, for values that do not match `info_fields.h`, and for mixed error codes. `PRODUCTS=<path>` includes built files |
| `make check-bootstrap` | Checks what a new jailbreak root starts from: permissions, signatures and libraries |

An ad hoc signature works only where the kernel accepts it. iOS on an iPhone does not.

BaseBin recognizes the app by its name and bundle identifier. Both are compiled in, from `RELAXIN_APP_NAME` and `PRODUCT_BUNDLE_IDENTIFIER` in `Configuration/Base.xcconfig`.

## Starting without a tap

Put `autorun.json` into the data container of the app, or into `Relaxin.app` before it is installed. The app then starts after the countdown. A touch, a volume button or leaving the app cancels it.

```json
{
  "countdownSeconds": 10,
  "password": "<password for the user mobile>"
}
```

The password is stored as plain text. It is set on the first run after the packages for it are installed.

## Credits

BaseBin is built from [Dopamine’s BaseBin](https://github.com/opa334/Dopamine/tree/main/BaseBin) components, with RootHide adaptations.

## License

[MIT License](LICENSE). The licenses of the components are in [Licenses.txt](Relaxin/Resources/Licenses.txt).
