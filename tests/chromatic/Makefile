# Candidate Network against a fixed production consumer. Run only on
# isolated loopback. All build products belong to the consumer checkout.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= python3
BROWSER_REV := 331459e49275610436be28c80e40068727c7bba99c7cce0a492760331a818a3c

.PHONY: check build peers
check: build
	$(MAKE) -f tests/chromatic/Makefile peers

build:
	cd ../Chromatic
	timeout 240 $(OMEGA) build build.omg </dev/null
	timeout 240 $(OMEGA) build --build-dir build/targets/origin_quic targets/origin_quic/build.omg </dev/null
	timeout 240 $(OMEGA) build --build-dir build/targets/origin_selection --profile selection targets/origin_quic/build.omg </dev/null

peers:
	cd ../Chromatic
	node -e 'if (Number(process.versions.node.split(".")[0]) !== 24) throw Error("Expected Node 24")'
	timeout 30 node tests/origin_grant.mjs
	timeout 90 $(PYTHON) tests/socket_http3.py -v
	timeout 90 $(PYTHON) tests/events_http3.py -v
	timeout 150 $(PYTHON) tests/quic_selection.py -v
