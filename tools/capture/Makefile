# Invoke explicitly at the repository root. Default tests never open lo.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/capture
C := timeout 10 $(D)/capture
SRC := tools/capture
.PHONY: check build denial

check: build
	timeout 120 $(OMEGA) build --build-dir $(D)/inspect tools/inspect/build.omg </dev/null
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null >$(D)/selected.pcap 2>$(D)/stats
	cmp $(SRC)/selected.pcap $(D)/selected.pcap
	grep -Fq '"examined":7,"written":3,"timed_out":false,"received":null,"dropped":null,"interface_dropped":null' $(D)/stats
	$(C) --offline $(SRC)/loopback.pcap 58322 2 2 </dev/null 2>$(D)/limited-stats | timeout 10 $(D)/inspect/inspect /dev/stdin udp.dst_port >$(D)/packets.jsonl
	grep -Fq '"examined":3,"written":2' $(D)/limited-stats
	test "$$(wc -l <$(D)/packets.jsonl)" = 2
	grep -Fq '"value":"58322"' $(D)/packets.jsonl
	$(C) --offline tests/replay/dns.pcap 53 10 1 </dev/null >$(D)/empty.pcap 2>$(D)/empty-stats
	test "$$(wc -c <$(D)/empty.pcap)" = 24
	for port in '1 or ip' 0 65536 010; do \
	  rc=0; $(C) --offline $(SRC)/loopback.pcap "$$port" 1 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad || exit 1; \
	done
	rc=0; $(C) --offline tools/inspect/fixtures/tcp.pcap 58322 2 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 5
	rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 2 1 </dev/null >/dev/full 2>/dev/null || rc=$$?; test $$rc = 7
	head -c -1 $(SRC)/loopback.pcap >$(D)/truncated.pcap
	rc=0; $(C) --offline $(D)/truncated.pcap 58322 10 1 </dev/null >$(D)/partial.pcap 2>/dev/null || rc=$$?; test $$rc = 8

build:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 120 $(OMEGA) build --compare-tests --build-dir $(D) $(SRC)/build.omg </dev/null >$(D)/checks.log 2>&1 || { cat $(D)/checks.log; exit 1; }
	test "$$(grep -c 'passed on Psi interpreter, native; native/Psi comparison agrees' $(D)/checks.log)" = 3

# Only on an authorized isolated machine expected to deny capture.
denial: build
	rc=0; $(C) --loopback 58322 1 1 </dev/null >/dev/null 2>$(D)/denied || rc=$$?; test $$rc = 4
	grep -Fq 'permission denied for lo' $(D)/denied
