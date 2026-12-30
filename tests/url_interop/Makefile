.DEFAULT_GOAL := check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/url_interop
SRC := tests/url_interop
.PHONY: fixtures build run check
fixtures:
	mkdir -p $(D)
	for name in urltestdata toascii IdnaTestV2; do gzip -dc "$(SRC)/fixtures/$$name.json.gz" >"$(D)/$$name.json"; done
	cd $(D) && sha256sum -c ../../$(SRC)/fixtures/SHA256SUMS
	sed 's/\\ud900/\\ufffd/g' $(D)/IdnaTestV2.json >$(D)/scalar.json
	jq -cn --slurpfile urls $(D)/urltestdata.json --slurpfile ascii $(D)/toascii.json --slurpfile idna $(D)/scalar.json -f $(SRC)/project.jq >$(D)/cases.jsonl
	jq -j -f $(SRC)/frame.jq $(D)/cases.jsonl >$(D)/input
build:
	timeout 120 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir $(D) $(SRC)/build.omg </dev/null
run: fixtures build
	timeout 30 $(D)/url_interop <$(D)/input >$(D)/output
	test "$$(wc -l <$(D)/output)" = "$$(wc -l <$(D)/cases.jsonl)"
check: run
	jq -acs --rawfile output $(D)/output -f $(SRC)/compare.jq $(D)/cases.jsonl >$(D)/results.jsonl
	jq -ac 'select(.result=="stricter" or .result=="accepted_invalid" or .result=="different")' $(D)/results.jsonl >$(D)/divergences.jsonl
	jq -rs 'group_by([.source,.result])[] | [.[0].source,.[0].result,length] | @tsv' $(D)/results.jsonl | tee $(D)/summary.tsv
	jq -es 'length == 3750 and all(.result!="accepted_invalid" and .result!="different")' $(D)/results.jsonl >/dev/null
	jq -rs -f $(SRC)/membership.jq $(D)/results.jsonl >$(D)/membership.tsv
	diff -u $(SRC)/membership.tsv $(D)/membership.tsv
	@status=0; printf 'R00000005cut' | timeout 5 $(D)/url_interop >/dev/null || status=$$?; test $$status = 1
