# Run from the root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
D := build/differential/l7-services
.PHONY: check
check:
	mkdir -p $(D)
	python3 tests/differential/l7_services_verify.py --inspect $(INSPECT) --tshark $(TSHARK) --work-dir $(D)
	@status=0; timeout 10 $(INSPECT) $(D)/services.pcap --services extra >$(D)/rejected 2>$(D)/diagnostic || status=$$?; \
	test $$status = 2; test ! -s $(D)/rejected
