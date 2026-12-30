TARGET = libkrw-relaxin.dylib
DEB_ARCH ?= iphoneos-arm64e
CC = clang
CFLAGS = -Wall -I../../BaseBin/.include -Isrc -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -fobjc-arc -O2
LDFLAGS = -dynamiclib -rpath @loader_path/.jbroot/usr/lib -L../../BaseBin/.build -ljailbreak

all: $(TARGET) sign

sign: $(TARGET)
	@/usr/bin/codesign --force --sign - --timestamp=none $(TARGET)
	@/usr/bin/codesign --verify --strict $(TARGET)

$(TARGET): $(wildcard src/*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^
	install_name_tool -change "@loader_path/libjailbreak.dylib" "@rpath/libjailbreak.dylib" $@

clean:
	@rm -f $(TARGET)
	@rm -f libkrw-relaxin.deb
	@rm -f libkrw-dopamine.dylib libkrw-dopamine.deb

package: all
	@rm -rf .package
	@mkdir -p .package/DEBIAN
	@mkdir -p .package/usr/lib/libkrw
	@sed 's/^Architecture:.*/Architecture: $(DEB_ARCH)/' control > .package/DEBIAN/control
	@cp libkrw-relaxin.dylib .package/usr/lib/libkrw/libkrw-relaxin.dylib
	@dpkg-deb --root-owner-group -Zzstd -b .package ./libkrw-relaxin.deb
	@rm -rf .package
