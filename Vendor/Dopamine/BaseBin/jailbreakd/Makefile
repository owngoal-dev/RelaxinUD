TARGET = jailbreakd
DEBUG ?= 0

CC = clang
SDK = $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path)

CFLAGS = -Werror -Wno-availability -framework Foundation -framework CoreServices $(IOKIT_LDFLAGS) -I../.include -I./src -isysroot $(SDK) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -fobjc-arc -Wno-nullability-completeness-on-arrays -O3 -DDEBUG=$(DEBUG)
LDFLAGS = -L../.build -ljailbreak -lchoma -lbsm
SOURCES = $(wildcard src/*.m src/*.c src/roothider/*.m src/roothider/*.c)

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^

clean:
	@rm -f $(TARGET)

.PHONY: all clean
