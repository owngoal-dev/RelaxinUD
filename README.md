# RelaxinBase

The jailbreak environment of Relaxin for virtual machines, without any exploit.

**RelaxinBase is made for your own virtual machine, not for breaking into anyone's device.** It contains no exploit and no other way into the kernel. The owner of the virtual machine gives the guest read and write access to physical memory and tells it where the kernel is. RelaxinBase sets up the RootHide environment on top of that access. It supports the [virtual machines of `iphone-cli`](#supported-virtual-machines).

An iPhone gives no such access. There the app stops at the stage that needs it, and the kernel stays as it is.

`make check` fails if exploit code comes back, in the sources or in what was built from them.

## Supported virtual machines

RelaxinBase supports the virtual machines of `iphone-cli`, which make these models:

| Model | Device | Tested from the first stage to the userspace restart |
| --- | --- | --- |
| `j417` | iPad Pro 11-inch (2nd generation), A12Z | iPadOS 26.6.2 and 27.0.1 |
| `t8030` | iPhone 11, A13 | iOS 26.6.2 and 27.0.1 |
| `d16` | iPhone 13 mini, A15 | Not yet. The values for its kernels were checked |

Start the machine with access to its physical memory, then install `Relaxin.ipa` in it:

```sh
iphone-cli vm launch NAME --enable-feature phyrw
```

The machine keeps this setting for later starts, and `--enable-feature none` turns it off. Without it, the app stops at the stage that gets the kernel access.

Use the preset `regular`, which is the default: it runs apps that are signed ad hoc. Do not install the package environment of `iphone-cli` (`--bootstrap`, `bootstrap install`) in the same machine, because RelaxinBase removes it.

## What it contains

- **Relaxin**: the app, with the interface of the original.
- **RelaxinEngine**: gets the kernelcache that fits the device, then prepares the jailbreak root, starts BaseBin and restarts userspace.
- **RelaxinPostJailbreak**: the actions of an active environment, such as a userspace restart.
- **BaseBin**: tweak injection, the list of apps without injection, the cleaning of `/var`, and the services that packages rely on.
- **Irisin**: the package manager, always the newest release. It is the only app in a new jailbreak.
- **icli**: a command-line tool in BaseBin that installs packages, starts services and registers apps, so that none of it needs a shell.

## A new jailbreak

A new jailbreak root has the `roothide` runtime, BaseBin and Irisin, and nothing else: no shell, no `dpkg`, no `sudo`. Relaxin writes both the managed repository list (`default-list-managed.plist`) and a minimal shell bootstrap list (`bootstrap-list-managed.plist`, without OpenSSH, `apt` or extra apps) into Irisin (5.3.2 or later). Opening Irisin offers **Install Base System** (with `allowsNotNow` set to `false`, so there is no **Not Now** button) to install the minimal shell environment (`base`, `darwintools`, `dpkg`, shells, core command-line tools, `uikittools` and `launchctl`), create the account databases, and prompt to replace the default passwords.

## What was removed from Relaxin

- Every kernel exploit, the PAC bypass, and the tables and tools that served them
- Everything that hid the jailbreak from apps
- tvOS, visionOS and Relaxin Lite
- Sileo, Umbra and the Procursus bootstrap archive
- Installing Relaxin with TrollStore. BaseBin still knows apps from TrollStore Lite, which needs no exploit

## How kernel access plugs in

`Vendor/Dopamine/BaseBin/libjailbreak/src/info_fields.h` is the only list of what has to be known about the kernel: one line per value, with where it comes from and whether it can be missing. The struct, the checks and the hand-over to `launchd` are made from it.

`RLXKernelAccess.m` opens the access in this order. It writes nothing to the kernel, and closes the access again if a step fails.

1. `kernel_access_vmapple.c` fills in a `struct kernel_access_source` with `Vendor/libvmapplephyrw`, the client of `phyrw` in `iphone-cli`: reading and writing of physical memory, the address of the kernel, its root page table. For another virtual machine, replace this file, its declaration in `kernel_access.h` and the call in `RLXKernelAccess.m`. If the new one needs a library as well, add it to `libjailbreak/Makefile` and `build-basebin-resources.sh`.
2. `RLXXPFSession` finds in the kernelcache what it takes to translate addresses, and `kernel_access_init` opens the access with it. If the kernelcache is not the one that runs, this fails.
3. On a kernel with SPTM, the images of SPTM and TXM are read from memory.
4. `RLXXPFSession` finds the other values, and `jbinfo_build` checks them. If one is missing or wrong, it is named in the error.

With an offset table, all values come from the table, and the kernelcache and the images are not read.

## Building

Relaxin builds for arm64e devices only, not for arm64 and not for the simulator. BaseBin has both architectures, because its libraries are loaded into arm64 apps as well. You need a Mac with Apple silicon, Xcode 26 or later, and `gtar`, `ldid` and `dpkg-deb` in `PATH`. The build downloads `trustcache` itself.

| Command | Result |
| --- | --- |
| `make app` | `build/Relaxin.ipa`, signed ad hoc. The only product |
| `make basebin` | Only BaseBin, which `make app` builds as well |
| `make check` | Looks for exploit code and other platforms, for values that do not match `info_fields.h`, and for mixed error codes. `PRODUCTS=<path>` includes built files |
| `make check-bootstrap` | Checks what a new jailbreak root starts from: permissions, signatures and libraries |

`make app` and `make basebin` show a short log if `xcbeautify` is installed, without color in CI. The full log is in `build/Logs`, and `VERBOSE=1` shows it.

An ad hoc signature works only where the kernel accepts it. iOS on an iPhone does not.

BaseBin recognizes the app by its name and bundle identifier. Both are compiled in, from `RELAXIN_APP_NAME` and `PRODUCT_BUNDLE_IDENTIFIER` in `Configuration/Base.xcconfig`.

## Credits

BaseBin is built from [Dopamine’s BaseBin](https://github.com/opa334/Dopamine/tree/main/BaseBin) components, with RootHide adaptations.

## License

[MIT License](LICENSE). The licenses of the components are in [Licenses.txt](Relaxin/Resources/Licenses.txt).
