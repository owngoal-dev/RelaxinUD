TARGET := idownloadd
.DEFAULT_GOAL := all
SWIFTC := xcrun --sdk $(PLATFORM_SDK) swiftc
CLANG := xcrun --sdk $(PLATFORM_SDK) clang
SDK := $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path)
ARCHS ?= arm64 arm64e
BUILD_DIR := .build-direct
SWIFTUTILS_ROOT := Dependencies/SwiftUtils
SWIFTUTILS_SOURCES := $(shell find $(SWIFTUTILS_ROOT)/Sources/SwiftUtils -name '*.swift' -print | sort)
IDOWNLOAD_SOURCES := $(shell find Dependencies/iDownload/Sources/iDownload -name '*.swift' -print | sort)
DAEMON_SOURCES := Sources/iDownloadCmds.swift Sources/iDownloadKRW.swift Sources/main.swift
ARCH_TARGETS := $(foreach arch,$(ARCHS),$(BUILD_DIR)/$(arch)/$(TARGET))

define ARCH_RULES
$(BUILD_DIR)/$(1)/libSwiftUtils.a: $(SWIFTUTILS_SOURCES)
	@mkdir -p $$(@D)
	$(SWIFTC) \
		-sdk "$(SDK)" \
		-target $(1)-apple-$(TARGET_TRIPLE_OS)$(MIN_IOS_VERSION) \
		-swift-version 5 \
		-module-cache-path $(BUILD_DIR)/module-cache \
		-Osize \
		-parse-as-library \
		-emit-library -static \
		-emit-module -emit-module-path $(BUILD_DIR)/$(1)/SwiftUtils.swiftmodule \
		-module-name SwiftUtils \
		-o $$@ \
		$$^

$(BUILD_DIR)/$(1)/libiDownload.a: $(IDOWNLOAD_SOURCES) $(BUILD_DIR)/$(1)/libSwiftUtils.a
	$(SWIFTC) \
		-sdk "$(SDK)" \
		-target $(1)-apple-$(TARGET_TRIPLE_OS)$(MIN_IOS_VERSION) \
		-swift-version 5 \
		-module-cache-path $(BUILD_DIR)/module-cache \
		-Osize \
		-I $(BUILD_DIR)/$(1) \
		-parse-as-library \
		-emit-library -static \
		-emit-module -emit-module-path $(BUILD_DIR)/$(1)/iDownload.swiftmodule \
		-module-name iDownload \
		-o $$@ \
		$(IDOWNLOAD_SOURCES)

$(BUILD_DIR)/$(1)/shim.o: Sources/shim.c Sources/idownloadd-Bridging-Header.h
	@mkdir -p $$(@D)
	$(CLANG) \
		-target $(1)-apple-$(TARGET_TRIPLE_OS)$(MIN_IOS_VERSION) \
		-isysroot "$(SDK)" \
		-I ../.include \
		-fmodules-cache-path=$(BUILD_DIR)/module-cache \
		-Wall -Wextra -Werror -Oz \
		-c Sources/shim.c \
		-o $$@

$(BUILD_DIR)/$(1)/$(TARGET): $(DAEMON_SOURCES) $(BUILD_DIR)/$(1)/shim.o $(BUILD_DIR)/$(1)/libiDownload.a $(BUILD_DIR)/$(1)/libSwiftUtils.a
	$(SWIFTC) \
		-sdk "$(SDK)" \
		-target $(1)-apple-$(TARGET_TRIPLE_OS)$(MIN_IOS_VERSION) \
		-swift-version 5 \
		-module-cache-path $(BUILD_DIR)/module-cache \
		-Osize \
		-I $(BUILD_DIR)/$(1) \
		-I ../.include \
		-L $(BUILD_DIR)/$(1) \
		-L ../.build \
		-L ../_external/lib \
		-liDownload \
		-lSwiftUtils \
		-lvrootapi \
		-ljailbreak \
		-import-objc-header Sources/idownloadd-Bridging-Header.h \
		$(BUILD_DIR)/$(1)/shim.o \
		-o $$@ \
		$(DAEMON_SOURCES)
endef

$(foreach arch,$(ARCHS),$(eval $(call ARCH_RULES,$(arch))))

all: $(TARGET)

$(TARGET): $(ARCH_TARGETS)
	lipo -create $^ -output $@

clean:
	@rm -rf $(BUILD_DIR)
	@rm -f $(TARGET)

.PHONY: all clean
