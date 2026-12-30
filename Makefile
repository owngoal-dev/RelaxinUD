SHELL := /bin/bash
.SHELLFLAGS := -o pipefail -c

ROOT_DIR      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
CONFIGURATION ?= Release

.PHONY: all help basebin format format-lint clean

all: basebin

help:
	@echo "make basebin      Build BaseBin and its packages into build/BaseBinResources"
	@echo "                  CONFIGURATION=Debug for a debug build"
	@echo "make format       Format the C and Objective-C sources"
	@echo "make format-lint  Check their format"
	@echo "make clean        Remove build/"

basebin:
	@CONFIGURATION="$(CONFIGURATION)" "$(ROOT_DIR)/DevKit/Helpers/build-basebin-resources.sh"

format:
	@"$(ROOT_DIR)/DevKit/Helpers/format-c-family.sh" write

format-lint:
	@"$(ROOT_DIR)/DevKit/Helpers/format-c-family.sh" lint

clean:
	@rm -rf "$(ROOT_DIR)/build"
