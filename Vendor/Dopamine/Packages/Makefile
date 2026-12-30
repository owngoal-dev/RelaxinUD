ifndef MIN_IOS_VERSION
$(error MIN_IOS_VERSION must be supplied by the project build)
endif
export MIN_IOS_VERSION
PLATFORM_SDK ?= iphoneos
ARCHS ?= arm64 arm64e
ARCH_FLAGS ?= $(foreach arch,$(ARCHS),-arch $(arch))
MIN_VERSION_FLAG ?= -miphoneos-version-min=$(MIN_IOS_VERSION)
export PLATFORM_SDK ARCHS ARCH_FLAGS MIN_VERSION_FLAG
export PATH := $(dir $(shell xcrun --find clang)):$(PATH)

all:
	@$(MAKE) -C libkrw-provider package
	@$(MAKE) -C libroot package
	@$(MAKE) -C basebin-link package

clean:
	@$(MAKE) -C libkrw-provider clean
	@$(MAKE) -C libroot clean
	@$(MAKE) -C basebin-link clean

.PHONY: all clean
