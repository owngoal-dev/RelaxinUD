TARGET = jbctl
DEBUG ?= 0

CC = clang

CFLAGS = -Wall -framework Foundation -framework CoreServices -framework CoreTelephony -framework Security -I../.include -I./src -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) -Wno-availability $(MIN_VERSION_FLAG) -fobjc-arc -DDEBUG=$(DEBUG)
LDFLAGS = -L../.build -ljailbreak -lchoma

sign: $(TARGET)
	@ldid -Sentitlements.plist -Cadhoc $<

$(TARGET): $(wildcard src/*.m src/*.c)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)
