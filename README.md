# RelaxinUD

The jailbreak environment of Relaxin for your own Apple silicon iOS virtual machine, without any exploit. The VM host supplies physical memory access and the kernel location; an iPhone gives no such access, so the app stops at that stage and leaves the kernel unchanged.

An ad hoc signature works only where the kernel accepts it. iOS on an iPhone does not.

For regular Relaxin releases: [relaxin.owngoal.dev](https://relaxin.owngoal.dev)

Run `make help` for build and check targets. Builds require an Apple silicon Mac, Xcode 26 or later, `gtar`, `ldid` and `dpkg-deb`; Relaxin targets arm64e iOS only.

BaseBin is built from [Dopamine's BaseBin](https://github.com/opa334/Dopamine/tree/main/BaseBin) with RootHide adaptations. License: [MIT](LICENSE); component licenses are in [Relaxin/Resources/Licenses.txt](Relaxin/Resources/Licenses.txt).

---

**What to do from here**

- [vphone-cli](https://github.com/Lakr233/vphone-cli)
- [libvmapplekrw](https://github.com/owngoal-dev/libvmapplekrw)
- [libvmapplephyrw](https://github.com/owngoal-dev/libvmapplephyrw)
- [iphone-cli](https://github.com/owngoal-dev/iphone-cli) (private)
