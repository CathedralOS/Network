# Run at the repository root. Only the fetch target accesses GitHub.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PIN ?=
export PIN
.PHONY: list local fetch
list:
	@awk -F'"' '/workspace\|::with_member/ {print $$2}' build.omg |
	while read -r member; do
	    name=$$(awk -F'"' '/BuildProduct::Package/ {print $$2}' "$$member/build.omg")
	    test -n "$$name"
	    printf '%s\t%s\n' "$$name" "$$member"
	done

local:
	timeout 900 $(OMEGA) --check --verify build.omg </dev/null
	timeout 120 $(OMEGA) build --compare-tests --build-dir build/consumer tests/packages/build.omg </dev/null

# Compile the DNS exercise and the existing HTTPS application outside
# the checkout. The selected package name comes from its own build.
fetch:
	@[[ $$PIN =~ ^[0-9a-f]{40}$$ ]] || { echo "Set PIN to a published Network commit" >&2; exit 2; }
	work=$$(mktemp -d)
	echo "Consumer directory $$work"
	for project in packages https; do
	    dir="$$work/tests/$$project"
	    mkdir -p "$$dir"
	    cp tests/"$$project"/*.omg "$$dir"
	    awk -f tests/packages/select.awk tests/"$$project"/build.omg >"$$dir/build.omg"
	    ! grep -F 'Source::Path' "$$dir/build.omg" || exit 1
	done
	cp tests/https/Makefile "$$work/tests/https"
	cd "$$work"
	timeout 300 $(OMEGA) build --compare-tests --build-dir build/consumer tests/packages/build.omg </dev/null
	timeout 300 $(OMEGA) build --build-dir build/https tests/https/build.omg </dev/null
	echo "Run make -f tests/https/Makefile peers in $$work on isolated loopback"
