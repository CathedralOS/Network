# Run from the repository root.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
GENERATE = timeout 120 build/generator/capture_bench
INSPECT = timeout 120 build/inspect/inspect
SELECT = eth.type --where eth.type=34997
.PHONY: check large programs

check: programs
	$(GENERATE) p </dev/null >build/test.pcap
	$(GENERATE) n </dev/null >build/test.pcapng
	$(INSPECT) build/test.pcap $(SELECT) </dev/null >build/stream.jsonl
	$(INSPECT) build/test.pcapng $(SELECT) </dev/null >>build/stream.jsonl
	cmp benchmarks/capture/small.jsonl build/stream.jsonl
	head -c -1 build/test.pcapng >build/short.pcapng
	status=0; $(INSPECT) build/short.pcapng $(SELECT) </dev/null >build/short.jsonl || status=$$?; test $$status = 5
	test ! -s build/short.jsonl

large: programs
	time $(GENERATE) P </dev/null | $(INSPECT) /dev/stdin $(SELECT) >build/large.jsonl
	time $(GENERATE) N </dev/null | $(INSPECT) /dev/stdin $(SELECT) >>build/large.jsonl
	cmp benchmarks/capture/large.jsonl build/large.jsonl

programs:
	timeout 120 $(OMEGA) build --build-dir build/generator benchmarks/capture/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null
