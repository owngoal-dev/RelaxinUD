SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

ROOT_DIR      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
CONFIGURATION ?= Release
DERIVED_DATA  ?= $(ROOT_DIR)/build/DerivedData

.PHONY: all help app resources basebin check check-bootstrap test-vm licenses format format-lint clean

all: app

help:
	@echo "make app          Build, sign and pack build/Relaxin.ipa"
	@echo "make resources    Download Irisin, icli, the roothide package and trustcache"
	@echo "make basebin      Build BaseBin and its packages into build/BaseBinResources"
	@echo "                  CONFIGURATION=Debug for a debug build"
	@echo "                  VERBOSE=1 for the full log, which is also in build/Logs"
	@echo "make check        Fail if exploit code or another platform is back, or if"
	@echo "                  kernel values or error codes are mixed up"
	@echo "                  PRODUCTS=<path> to check built files as well"
	@echo "make check-bootstrap  Check the permissions, signatures and libraries of the"
	@echo "                  archive that a new jailbreak root starts from"
	@echo "make test-vm      Run live BaseBin checkpoints on a local phyrw iphone-cli VM"
	@echo "                  VM=Durian to pick a machine (see DevKit/Helpers/test-iphone-cli.py)"
	@echo "make licenses     Collect the licences in Vendor for the app"
	@echo "make format       Format the C, Objective-C and Swift sources"
	@echo "make format-lint  Check their format"
	@echo "make clean        Remove build/"

app:
	@"$(ROOT_DIR)/DevKit/Helpers/run-logged.sh" app xcodebuild build \
	    -project "$(ROOT_DIR)/RelaxinUD.xcodeproj" -scheme Relaxin \
	    -configuration "$(CONFIGURATION)" -destination "generic/platform=iOS" \
	    -derivedDataPath "$(DERIVED_DATA)" CODE_SIGNING_ALLOWED=NO \
	    $(XCODEBUILD_FLAGS)
	@. "$(ROOT_DIR)/.env.sh" && "$(ROOT_DIR)/DevKit/Helpers/package-ipa.sh" \
	    "$(DERIVED_DATA)/Build/Products/$(CONFIGURATION)-iphoneos/Relaxin.app" \
	    "$(ROOT_DIR)/Relaxin/Resources/Relaxin.entitlements" "$(ROOT_DIR)/build/Relaxin.ipa"

resources:
	@"$(ROOT_DIR)/DevKit/Helpers/fetch-resources.sh"

basebin:
	@CONFIGURATION="$(CONFIGURATION)" "$(ROOT_DIR)/DevKit/Helpers/run-logged.sh" basebin \
	    "$(ROOT_DIR)/DevKit/Helpers/build-basebin-resources.sh"

check:
	@"$(ROOT_DIR)/DevKit/Helpers/check-source.sh" $(PRODUCTS)
	@"$(ROOT_DIR)/DevKit/Helpers/check-project-config.py"
	@"$(ROOT_DIR)/DevKit/Helpers/check-vendor-provenance.py"
	@"$(ROOT_DIR)/DevKit/Helpers/check-kernel-info.py"
	@"$(ROOT_DIR)/DevKit/Helpers/check-status.sh"
	@"$(ROOT_DIR)/DevKit/Helpers/check-trustcache-diag.sh"
	@"$(ROOT_DIR)/DevKit/Helpers/check-irisin-managed.py"

check-bootstrap: resources
	@"$(ROOT_DIR)/DevKit/Helpers/check-irisin-managed.py" build/BootstrapResources/irisin.deb
	@"$(ROOT_DIR)/DevKit/Helpers/build-root-archive.py" build/BootstrapResources/roothide.deb build/BootstrapResources/root.tar
	@"$(ROOT_DIR)/DevKit/Helpers/check-bootstrap.py" build/BootstrapResources/root.tar

test-vm:
	@"$(ROOT_DIR)/DevKit/Helpers/test-iphone-cli.py" $(if $(VM),--vm "$(VM)") $(TEST_VM_FLAGS)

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
