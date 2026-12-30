TARGET := opainject
DEBUG ?= 0
CC := clang
SDK := $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path)
ARCH_FLAGS ?= -arch arm64 -arch arm64e
SOURCES := $(wildcard src/*.m)

CFLAGS := \
	-isysroot $(SDK) \
	$(ARCH_FLAGS) \
	$(MIN_VERSION_FLAG) \
	-F../_external/frameworks \
	-Iprivate/include \
	-fobjc-arc \
	-Wall \
	-DTHEOS_LEAN_AND_MEAN \
	-DDEBUG=$(DEBUG) \
	-O2
LDFLAGS := \
	-framework Foundation \
	-framework CoreFoundation \
	-framework CoreSymbolication \
	-Wl,-rpath,/var/jb/Library/Frameworks \
	-Wl,-rpath,/var/jb/usr/lib \
	-Wl,-rpath,@loader_path/.jbroot/Library/Frameworks \
	-Wl,-rpath,@loader_path/.jbroot/usr/lib

all: $(TARGET)

sign: $(TARGET)
	@ldid -Cadhoc -Sentitlements.plist $<

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)

.PHONY: all sign clean
