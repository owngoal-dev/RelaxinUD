# ElleKit

`CydiaSubstrate.framework/CydiaSubstrate` is the hooking library that BaseBin loads when the bootstrap has none installed. It is the file that Relaxin `1172e9c` ships, without its debug symbols (`strip -S`).

- Architectures: `arm64`, `arm64e`
- SHA-256: see `SHA256SUMS`, which the build checks
- License: `LICENSE`

It has to export `EKHookMemoryRaw`: from iOS 26 on, launchdhook gives ElleKit its own memory writer through it.
