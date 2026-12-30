SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

ROOT_DIR      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
CONFIGURATION ?= Release
DERIVED_DATA  ?= $(ROOT_DIR)/build/DerivedData
BOOTSTRAP     ?= $(ROOT_DIR)/build/BootstrapResources/bootstrap-iphoneos-arm64e.tar.zst

.PHONY: all help app resources basebin engine post-jailbreak check check-bootstrap licenses format format-lint clean

all: app

help:
	@echo "make app          Build, sign and pack build/Relaxin.ipa"
	@echo "make resources    Download the bootstrap, Irisin and Umbra"
	@echo "make basebin      Build BaseBin and its packages into build/BaseBinResources"
	@echo "                  CONFIGURATION=Debug for a debug build"
	@echo "make engine       Build RelaxinEngine and RelaxinPostJailbreak, unsigned"
	@echo "make post-jailbreak  Build RelaxinPostJailbreak only"
	@echo "make check        Fail if exploit code or another platform is back, or if"
	@echo "                  kernel values or error codes are mixed up"
	@echo "                  PRODUCTS=<path> to check built files as well"
	@echo "make check-bootstrap  Check the signatures, setuid programs, sudo and libraries"
	@echo "                  of the archive in BOOTSTRAP=<path>"
	@echo "make licenses     Collect the licences in Vendor for the app"
	@echo "make format       Format the C, Objective-C and Swift sources"
	@echo "make format-lint  Check their format"
	@echo "make clean        Remove build/"

app: SCHEME := Relaxin
app:
	@. "$(ROOT_DIR)/.env.sh" && xcodebuild build \
	    -project "$(ROOT_DIR)/RelaxinBase.xcodeproj" -scheme "$(SCHEME)" \
	    -configuration "$(CONFIGURATION)" -destination "generic/platform=iOS" \
	    -derivedDataPath "$(DERIVED_DATA)" CODE_SIGNING_ALLOWED=NO \
	    $(XCODEBUILD_FLAGS)
	@. "$(ROOT_DIR)/.env.sh" && "$(ROOT_DIR)/DevKit/Helpers/package-ipa.sh" \
	    "$(DERIVED_DATA)/Build/Products/$(CONFIGURATION)-iphoneos/Relaxin.app" \
	    "$(ROOT_DIR)/Relaxin/Resources/Relaxin.entitlements" "$(ROOT_DIR)/build/Relaxin.ipa"

resources:
	@"$(ROOT_DIR)/DevKit/Helpers/fetch-resources.sh"

basebin:
	@CONFIGURATION="$(CONFIGURATION)" "$(ROOT_DIR)/DevKit/Helpers/build-basebin-resources.sh"

engine: SCHEME := RelaxinEngine
post-jailbreak: SCHEME := RelaxinPostJailbreak
engine post-jailbreak:
	@. "$(ROOT_DIR)/.env.sh" && xcodebuild build \
	    -project "$(ROOT_DIR)/RelaxinBase.xcodeproj" -scheme "$(SCHEME)" \
	    -configuration "$(CONFIGURATION)" -destination "generic/platform=iOS" \
	    -derivedDataPath "$(DERIVED_DATA)" CODE_SIGNING_ALLOWED=NO \
	    $(XCODEBUILD_FLAGS)

check:
	@"$(ROOT_DIR)/DevKit/Helpers/check-source.sh" $(PRODUCTS)
	@"$(ROOT_DIR)/DevKit/Helpers/check-kernel-info.py"
	@"$(ROOT_DIR)/DevKit/Helpers/check-status.sh"

check-bootstrap:
	@"$(ROOT_DIR)/DevKit/Helpers/check-bootstrap.py" "$(BOOTSTRAP)"

licenses:
	@"$(ROOT_DIR)/DevKit/Helpers/scan-licenses.sh"

format:
	@"$(ROOT_DIR)/DevKit/Helpers/format-c-family.sh" write
	@cd "$(ROOT_DIR)" && swiftformat Relaxin

format-lint:
	@"$(ROOT_DIR)/DevKit/Helpers/format-c-family.sh" lint
	@cd "$(ROOT_DIR)" && swiftformat Relaxin --lint

clean:
	@rm -rf "$(ROOT_DIR)/build"
