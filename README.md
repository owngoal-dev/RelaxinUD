# RelaxinBase

The jailbreak environment of Relaxin, without any exploit.

**This repository contains no exploit and no other way into the kernel.** On an ordinary iPhone it changes nothing: the app stops at the stage that needs kernel access. It is made for a virtual machine whose owner gives the guest read and write access to physical memory and tells it where the kernel is. RelaxinBase sets up the RootHide environment on top of that access.

`make check` fails if exploit code comes back, in the sources or in what was built from them.

## What it contains

- **Relaxin**: the app, with the interface of the original.
- **RelaxinEngine**: gets the kernelcache that fits the device, then prepares the bootstrap, starts BaseBin and restarts userspace.
- **RelaxinPostJailbreak**: the actions of an active environment, such as a userspace restart.
- **BaseBin**: tweak injection, the list of apps without injection, the cleaning of `/var`, and the services that packages rely on.
- The Procursus bootstrap, the package manager Irisin, and Umbra. `make resources` downloads them and checks their SHA-256.

## What was removed from Relaxin

- Every kernel exploit, the PAC bypass, and the tables and tools that served them
- Everything that hid the jailbreak from apps
- tvOS, visionOS and Relaxin Lite
- Sileo

## What is still missing

- A source of kernel access. `RLXKernelAccess.m` has the place for it and answers `ENOTSUP` until then, so a run ends at stage 4 of 12.
- The parts of privilege escalation and bootstrap identity for arm64e, which answer `ENOTSUP` too.
- The full analysis of the kernelcache in `RLXXPFSession.m`, which is not part of the build yet.

## Building

You need Xcode 26 or later with its Metal toolchain, and `gtar`, `ldid`, `dpkg-deb` and `trustcache` in `PATH`.

| Command | Result |
| --- | --- |
| `make app` | `build/Relaxin.ipa`, signed ad hoc |
| `make engine` | The frameworks, unsigned |
| `make basebin` | BaseBin and its packages in `build/BaseBinResources` |
| `make check` | Looks for exploit code and other platforms. `PRODUCTS=<path>` includes built files |
| `make check-bootstrap` | Checks the bootstrap: signatures, setuid programs, sudo and libraries |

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

The password is stored as plain text.

## Credits

BaseBin is built from [Dopamine’s BaseBin](https://github.com/opa334/Dopamine/tree/main/BaseBin) components, with RootHide adaptations.

## License

[MIT License](LICENSE). The licenses of the components are in [Licenses.txt](Relaxin/Resources/Licenses.txt).
