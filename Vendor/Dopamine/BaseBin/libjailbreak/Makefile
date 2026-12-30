TARGET = libjailbreak.dylib

CC = xcrun --sdk $(PLATFORM_SDK) clang
VMAPPLEPHYRW = ../../../libvmapplephyrw

CFLAGS = -Wall -framework Foundation -framework CoreServices -framework Security $(IOKIT_LDFLAGS) -framework IOSurface -framework IOMobileFramebuffer -framework CoreGraphics -framework ImageIO -lMobileGestalt -I../.include -I../_external/modules/litehook/src -I../_external/include/libarchive -I$(VMAPPLEPHYRW)/include -isysroot $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path) $(ARCH_FLAGS) $(MIN_VERSION_FLAG) -fobjc-arc -dynamiclib -install_name @loader_path/$(TARGET) -O2
DEBUG ?= 0
CFLAGS += -DDEBUG=$(DEBUG)
RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW ?= 1
CFLAGS += -DRELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW=$(RELAXIN_DISABLE_A15_PLUS_FULL_PHYSRW)
LDFLAGS = -larchive -lbsm -L../.build -F ../_external/frameworks -lchoma

CORE_SOURCES = $(wildcard src/*.c src/*.m src/*.S)
ROOTHIDER_SOURCES = $(wildcard src/roothider/*.c src/roothider/*.m)
VMAPPLEPHYRW_SOURCES = $(wildcard $(VMAPPLEPHYRW)/src/*.c $(VMAPPLEPHYRW)/src/*.S)

sign: $(TARGET)
	@ldid -S -Cadhoc $<

$(TARGET): Makefile $(CORE_SOURCES) $(wildcard ../_external/modules/litehook/src/*.c) $(ROOTHIDER_SOURCES) $(VMAPPLEPHYRW_SOURCES)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(filter-out Makefile,$^)

clean:
	@rm -f $(TARGET)
