TARGET = launchdhook.dylib
DEBUG ?= 0
CC = clang
RELAXIN_LEGACY_FRIDA_HOOKS ?= 0
RELAXIN_APP_NAME ?= Relaxin

CFLAGS = -Wall -framework Foundation -framework CoreServices -framework Security $(IOKIT_LDFLAGS) -I../.include -I../_external/modules/litehook/src -I../systemhook/src/roothider -Isrc -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -Wno-deprecated-declarations -fobjc-arc -O2 -DDEBUG=$(DEBUG) -DRELAXIN_LEGACY_FRIDA_HOOKS=$(RELAXIN_LEGACY_FRIDA_HOOKS) -DRELAXIN_APP_NAME='"$(RELAXIN_APP_NAME)"'
LDFLAGS = -dynamiclib -rpath @loader_path/present -rpath @loader_path/fallback -L../.build -L../_external/lib -ljailbreak -lellekit -lbsm

sign: $(TARGET)
	@ldid -S -Cadhoc $^

LAUNCHDHOOK_SOURCES = $(wildcard src/*.m src/*.c src/*.S src/roothider/*.m src/roothider/*.c src/jbserver/*.c ../systemhook/src/common.c ../systemhook/src/envbuf.c ../systemhook/src/hookd_external.c ../systemhook/src/hookd_external.S ../systemhook/src/memory_hooks.c ../_external/modules/litehook/src/*.c)

$(TARGET): $(LAUNCHDHOOK_SOURCES) ../systemhook/src/roothider/roothider_common.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
