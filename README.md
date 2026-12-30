# RelaxinBase

The post-exploitation environment of Relaxin, without any exploit.

RelaxinBase contains no way to obtain kernel access. It expects physical memory read and write from its host, and sets up the RootHide environment on top of that.

This repository starts from Relaxin `1172e9c` and does not carry its history.

## Building

`make basebin` needs Xcode with the iOS SDK, and `gtar`, `ldid`, `dpkg-deb` and `trustcache` in `PATH`. The result is in `build/BaseBinResources`.

## Credits

BaseBin is built from [Dopamine’s BaseBin](https://github.com/opa334/Dopamine/tree/main/BaseBin) components, with RootHide adaptations.

## License

[MIT License](LICENSE)
