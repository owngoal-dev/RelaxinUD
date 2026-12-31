TARGET = watchdoghook.dylib
DEBUG ?= 0
CC = clang

CFLAGS = -Wall -framework Foundation -framework CoreServices -framework Security -I../.include -I./src -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -fobjc-arc -O2 -DDEBUG=$(DEBUG)
LDFLAGS = -dynamiclib -rpath @loader_path/present -rpath @loader_path/fallback -L../_external/lib -lellekit $(IOKIT_LDFLAGS)

sign: $(TARGET)
	@ldid -S -Cadhoc $^

$(TARGET): $(wildcard src/*.m src/*.c) ../libjailbreak/src/jbclient_mach.c ../libjailbreak/src/jbclient_xpc.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
