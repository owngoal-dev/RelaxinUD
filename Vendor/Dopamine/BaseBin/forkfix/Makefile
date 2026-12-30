TARGET = forkfix.dylib
DEBUG ?= 0
CC = clang

CFLAGS = -Wall -I../.include -I./src -I../_external/modules/litehook/src -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) -arch arm64e -Wno-deprecated-declarations $(MIN_VERSION_FLAG) -O2 -DDEBUG=$(DEBUG)
LDFLAGS = -dynamiclib

sign: $(TARGET)
	@ldid -S -Cadhoc $^

$(TARGET): $(wildcard src/*.c src/*.S ../libjailbreak/src/jbclient_*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
