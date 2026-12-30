SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.PHONY: verify
verify:
	@for station in alice bob;do
	    grep -aFq 'initial program stopped: Returned(0)' "$$station.log"
	done
	grep -aFq 'HTTP read empty 403 and verified 8192 bytes after pause' alice.log
	grep -aFq 'HTTP denied other path and resumed blocked asset writes' bob.log
