TARGET = systemhook.dylib
DEBUG ?= 0
CC = clang
RELAXIN_LEGACY_FRIDA_HOOKS ?= 0
RELAXIN_APP_NAME ?= Relaxin

CFLAGS = -Wall -I../.include -I./src -I./src/roothider -I../_external/modules/litehook/src -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -install_name $(TARGET) -Wno-deprecated-declarations -Os -moutline -DDEBUG=$(DEBUG) -DSYSTEMHOOK_LOG_BACKEND_SYSLOG=1 -DRELAXIN_LEGACY_FRIDA_HOOKS=$(RELAXIN_LEGACY_FRIDA_HOOKS) -DRELAXIN_APP_NAME='"$(RELAXIN_APP_NAME)"'
LDFLAGS = -dynamiclib -framework CoreFoundation -lobjc

sign: $(TARGET)
	@ldid -S -Cadhoc $^

SYSTEMHOOK_SOURCES = $(wildcard src/*.c src/*.m src/*.S src/roothider/*.c ../libjailbreak/src/jbclient_*.c ../libjailbreak/src/inline_svc.c ../libjailbreak/src/inline_svc.S ../libjailbreak/src/hookd.c)

$(TARGET): $(SYSTEMHOOK_SOURCES) $(wildcard ../_external/modules/litehook/src/*.c) ../libjailbreak/src/roothider/jailbreakd.c
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
