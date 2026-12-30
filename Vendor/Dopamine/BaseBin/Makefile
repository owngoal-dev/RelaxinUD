#all: mktemp choma

ifndef RELAXIN_BASEBIN_STAGED_BUILD
$(error BaseBin must be built from build/BaseBinWork via the Relaxin project build)
endif

# Keep every host-side subproject on the compiler paired with the selected iOS SDK.
export PATH := $(dir $(shell xcrun --find clang)):$(PATH)
ifndef MIN_IOS_VERSION
$(error MIN_IOS_VERSION must be supplied by the project build)
endif
export MIN_IOS_VERSION
PLATFORM_SDK ?= iphoneos
TARGET_TRIPLE_OS ?= ios
ARCHS ?= arm64 arm64e
ARCH_FLAGS ?= $(foreach arch,$(ARCHS),-arch $(arch))
MIN_VERSION_FLAG ?= -miphoneos-version-min=$(MIN_IOS_VERSION)
IOKIT_LDFLAGS ?= -framework IOKit
export PLATFORM_SDK TARGET_TRIPLE_OS ARCHS ARCH_FLAGS MIN_VERSION_FLAG IOKIT_LDFLAGS
DEBUG ?= 0
export DEBUG

CODESIGN := /usr/bin/codesign
CODESIGN_FLAGS := --force --sign - --timestamp=none
PROFILE_GENERATOR := ../build/Tools/GenerateSystemInfoProfile
PROFILE_REQUIREMENTS := .build/system-info-profile
TAR := gtar
TRUSTCACHE ?= trustcache

#mktemp:
#	rm -rf .build-dir
#	mkdir .build-dir

#choma:
#	$(MAKE) -C ChOma TARGET=ios DISABLE_SIGNING=1 DYLIB_LDFLAGS="-install_name @loader_path/libchoma.dylib" $@

all: basebin.tar

subprojects: ChOma XPF opainject libjailbreak system-info-profile systemhook forkfix launchdhook hookd boomerang jbctl idownloadd watchdoghook roothidehooks jailbreakd bootstrapper

ChOma: .build .include
	@$(MAKE) -C ChOma DEBUG=0 TARGET=ios DISABLE_SIGNING=1 DISABLE_TESTS=1 DYLIB_LDFLAGS="-install_name @loader_path/libchoma.dylib"
	@cp ChOma/output/ios/lib/libchoma.dylib .build
	@ldid -S -Cadhoc .build/libchoma.dylib
	@cp -r ChOma/output/ios/include/choma .include

XPF: .build .include ChOma
	@# Rebuild only when sources are newer than the staged dylib (or missing).
	@if [ -f .build/libxpf.dylib ] \
		&& [ -z "$$(find XPF/src -type f -newer .build/libxpf.dylib -print -quit 2>/dev/null)" ]; then \
		echo "[+] libxpf.dylib up to date — skipping"; \
	else \
		rm -rf ../build/XPF; \
		mkdir -p ../build/XPF; \
		rsync -a --exclude .git XPF/ ../build/XPF/; \
		$(MAKE) -C ../build/XPF output/ios/libxpf.dylib CHOMA_PATH=../../BaseBin/ChOma CHOMA_DYLIB_PATH="../../BaseBin/.build"; \
		cp ../build/XPF/output/ios/libxpf.dylib .build/libxpf.dylib; \
		mkdir -p .include/xpf; \
		cp ../build/XPF/src/xpf.h .include/xpf; \
	fi
	@ldid -S -Cadhoc .build/libxpf.dylib

opainject: .build .include
	$(MAKE) -C opainject
	@cp opainject/opainject .build
	@ldid -Sopainject/entitlements.plist -Cadhoc .build/opainject

libjailbreak: .build .include ChOma
	$(MAKE) -C libjailbreak
	@cp libjailbreak/libjailbreak.dylib .build
	@mkdir -p .include/libjailbreak
	@cp libjailbreak/src/*.h .include/libjailbreak
	@mkdir -p .include/libjailbreak/roothider
	@cp libjailbreak/src/roothider/*.h .include/libjailbreak/roothider

systemhook: .build .include libjailbreak
	$(MAKE) -C systemhook
	@cp systemhook/systemhook.dylib .build

forkfix: .build .include libjailbreak systemhook
	$(MAKE) -C forkfix
	@cp forkfix/forkfix.dylib .build

launchdhook: .build .include libjailbreak
	$(MAKE) -C launchdhook
	@cp launchdhook/launchdhook.dylib .build
	@ldid -S -Cadhoc .build/launchdhook.dylib

hookd: .build .include libjailbreak
	$(MAKE) -C hookd
	@cp hookd/hookd .build
	@ldid -Shookd/entitlements.plist -Cadhoc .build/hookd

boomerang: .build .include libjailbreak
	$(MAKE) -C boomerang
	@cp boomerang/boomerang .build

jbctl: .build .include libjailbreak
	$(MAKE) -C jbctl
	@cp jbctl/jbctl .build

idownloadd: .build .include libjailbreak
	$(MAKE) -C idownloadd ARCHS="$(ARCHS)"
	@cp idownloadd/idownloadd .build

watchdoghook: .build .include libjailbreak
	$(MAKE) -C watchdoghook
	@cp watchdoghook/watchdoghook.dylib .build

roothidehooks: .build .include libjailbreak
	$(MAKE) -C roothidehooks

bootstrapper: .build .include libjailbreak
	$(MAKE) -C bootstrapper
	@cp bootstrapper/bootstrapper .build

jailbreakd: .build .include libjailbreak
	$(MAKE) -C jailbreakd
	@cp jailbreakd/jailbreakd .build/jailbreakd
	@ldid -Sjailbreakd/entitlements.plist -Cadhoc .build/jailbreakd

$(PROFILE_GENERATOR): libjailbreak/tools/generate_info_profile.c libjailbreak/src/info_fields.h libjailbreak/src/info_profile.h
	@mkdir -p $(dir $@)
	@xcrun --sdk macosx clang \
		-target "$$(uname -m)-apple-macos$$(sw_vers -productVersion)" \
		-isysroot "$$(xcrun --sdk macosx --show-sdk-path)" \
		-std=c11 -Wall -Wextra -Werror -O2 $< -o $@

$(PROFILE_REQUIREMENTS): .build $(PROFILE_GENERATOR)
	@temporary="$@.tmp"; \
		$(PROFILE_GENERATOR) >"$$temporary"; \
		mv -f "$$temporary" "$@"

system-info-profile: $(PROFILE_REQUIREMENTS)

# Real directory targets (not phony): seed once and keep mtimes so clang's
# module cache and staged artifacts survive incremental `make -C BaseBin`.
.build:
	mkdir -p .build
	cp -r _external/basebin/* .build
	cp _external/basebin/.version _external/basebin/.AppIdentifier .build

.include:
	mkdir -p .include
	cp -rp _external/include/* .include
# If the SDK already ships XPC (it does so in iOS 17.4+), remove the local copy of it
ifneq (,$(wildcard $(shell xcrun --sdk $(PLATFORM_SDK) --show-sdk-path)/usr/include/xpc.modulemap))
	rm -rf .include/xpc
endif

codesign-basebin: subprojects
	@for binary in \
		.build/fallback/CydiaSubstrate.framework/CydiaSubstrate \
		.build/forkfix.dylib \
		.build/launchdhook.dylib \
		.build/libchoma.dylib \
		.build/libjailbreak.dylib \
		.build/libxpf.dylib \
		.build/roothidehooks.dylib \
		.build/systemhook.dylib \
		.build/watchdoghook.dylib; do \
		$(CODESIGN) $(CODESIGN_FLAGS) "$$binary"; \
	done
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements boomerang/entitlements.plist .build/boomerang
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements bootstrapper/entitlements.plist .build/bootstrapper
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements idownloadd/entitlements.plist .build/idownloadd
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements icli.entitlements .build/icli
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements jailbreakd/entitlements.plist .build/jailbreakd
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements hookd/entitlements.plist .build/hookd
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements jbctl/entitlements.plist .build/jbctl
	@$(CODESIGN) $(CODESIGN_FLAGS) --entitlements opainject/entitlements.plist .build/opainject
	@for binary in \
		.build/fallback/CydiaSubstrate.framework/CydiaSubstrate \
		.build/forkfix.dylib \
		.build/launchdhook.dylib \
		.build/libchoma.dylib \
		.build/libjailbreak.dylib \
		.build/libxpf.dylib \
		.build/roothidehooks.dylib \
		.build/systemhook.dylib \
		.build/watchdoghook.dylib \
		.build/boomerang \
		.build/bootstrapper \
		.build/icli \
		.build/idownloadd \
		.build/jailbreakd \
		.build/hookd \
		.build/jbctl \
		.build/opainject; do \
		$(CODESIGN) --verify --strict "$$binary"; \
	done

basebin.tc: codesign-basebin
	"$(TRUSTCACHE)" create \
		-u 00000000-0000-0000-0000-000000000000 \
		.build/basebin.tc \
		.build
	cp .build/basebin.tc basebin.tc

basebin.tar: basebin.tc
	@find ./.build -name ".DS_Store" -delete
	@$(TAR) \
		--sort=name \
		--mtime="@$(SOURCE_DATE_EPOCH)" \
		--clamp-mtime \
		--owner=0 \
		--group=0 \
		--transform "s/^.build/basebin/" \
		-cvf "basebin.tar" ".build"

clean:
	@$(MAKE) -C ChOma $@
	@$(MAKE) -C XPF $@
	@$(MAKE) -C opainject $@
	@$(MAKE) -C libjailbreak $@
	@$(MAKE) -C systemhook $@
	@$(MAKE) -C forkfix $@
	@$(MAKE) -C launchdhook $@
	@$(MAKE) -C hookd $@
	@$(MAKE) -C boomerang $@
	@$(MAKE) -C jbctl $@
	@$(MAKE) -C idownloadd $@
	@$(MAKE) -C watchdoghook $@
	@$(MAKE) -C roothidehooks $@
	@$(MAKE) -C bootstrapper $@
	@$(MAKE) -C jailbreakd $@
	@rm -rf .build
	@rm -rf .include
	@rm -rf basebin.tar
	@rm -rf basebin.tc
	@rm -rf ../build/XPF

.PHONY: clean ChOma XPF opainject libjailbreak system-info-profile systemhook forkfix launchdhook hookd boomerang jbctl idownloadd watchdoghook roothidehooks codesign-basebin basebin.tc basebin.tar jailbreakd bootstrapper subprojects
