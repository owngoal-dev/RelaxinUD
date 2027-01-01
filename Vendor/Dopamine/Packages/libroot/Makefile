TARGET = libroot.dylib
DEB_ARCH ?= iphoneos-arm64
CC = clang
CFLAGS = -Wall -I../../BaseBin/.include -Isrc -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -fobjc-arc -O2
LDFLAGS = -dynamiclib -rpath /var/jb

all: $(TARGET) sign

sign: $(TARGET)
	@/usr/bin/codesign --force --sign - --timestamp=none $(TARGET)
	@/usr/bin/codesign --verify --strict $(TARGET)

$(TARGET): $(wildcard src/*.c ../../BaseBin/libjailbreak/src/jbclient_*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
	@rm -f libroot.deb

package: all
	@mkdir -p .package/DEBIAN
	@mkdir -p .package/var/jb/usr/lib
	@sed 's/^Architecture:.*/Architecture: $(DEB_ARCH)/' control > .package/DEBIAN/control
	@cp libroot.dylib .package/var/jb/usr/lib/libroot.dylib
	@dpkg-deb --root-owner-group -Zzstd -b .package ./libroot.deb
	@rm -rf .package
