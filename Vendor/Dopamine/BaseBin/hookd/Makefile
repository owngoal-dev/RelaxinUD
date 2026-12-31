HOOKD_SKIP_CALLER_VERIFICATION ?= 0

TARGET = hookd

CC = clang

CFLAGS = -Wall -I../.include -I./src -DHOOKD_SKIP_CALLER_VERIFICATION=$(HOOKD_SKIP_CALLER_VERIFICATION) -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) -Wno-availability $(MIN_VERSION_FLAG) -O2
LDFLAGS = -lbsm

sign: $(TARGET)
	@ldid -Sentitlements.plist -Cadhoc $<

$(TARGET): $(wildcard src/*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
