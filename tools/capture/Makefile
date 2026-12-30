# Invoke explicitly at the repository root. Default tests never open lo.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
D := build/capture
C := timeout 10 $(D)/capture
SRC := tools/capture
.PHONY: check build denial

check: build
	$(MAKE) -f tools/segments/Makefile check
	timeout 120 $(OMEGA) build --build-dir $(D)/inspect tools/inspect/build.omg </dev/null
	timeout 10 $(D)/inspect/inspect build/segments/mixed.pcapng | jq -es 'length==17 and .[0].time=={"ticks":"1024","resolution":138,"offset_seconds":"-1"} and .[8].time=={"ticks":"123","resolution":6,"offset_seconds":"1"} and .[15].interface==8 and .[15].time=={"ticks":"3072","resolution":138,"offset_seconds":"1"}'
	$(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null >$(D)/selected.pcap 2>$(D)/stats
	cmp $(SRC)/selected.pcap $(D)/selected.pcap
	grep -Fq '"examined":7,"written":3,"timed_out":false,"received":null,"dropped":null,"interface_dropped":null' $(D)/stats
	jq -e '.stop=="eof" and .rejected==4 and .late_reads==0 and .idle_polls==0 and .failed_packets==0 and .ticks_per_second>0 and .dump_ticks>=.longest_dump_ticks' $(D)/stats
	dir=$$(mktemp -d $(D)/rotated.XXXXXX); \
	  $(C) --offline $(SRC)/loopback.pcap 58322 10 2 </dev/null 2>$(D)/rotation-stats | \
	    timeout 10 build/segments/segments split "$$dir" 1 256 3 2>$(D)/segments-stats | \
	    timeout 10 $(D)/inspect/inspect /dev/stdin --conversations >$(D)/live.jsonl; \
	  timeout 10 build/segments/segments join "$$dir"/*.pcap 2>$(D)/replay-stats | \
	    timeout 10 $(D)/inspect/inspect /dev/stdin --conversations | cmp - $(D)/live.jsonl
	$(C) --offline $(SRC)/loopback.pcap 58322 2 2 </dev/null 2>$(D)/limited-stats | timeout 10 $(D)/inspect/inspect /dev/stdin udp.dst_port >$(D)/packets.jsonl
	grep -Fq '"examined":3,"written":2' $(D)/limited-stats
	jq -e '.stop=="packet_limit" and .rejected==1' $(D)/limited-stats
	test "$$(wc -l <$(D)/packets.jsonl)" = 2
	grep -Fq '"value":"58322"' $(D)/packets.jsonl
	$(C) --offline tests/replay/dns.pcap 53 10 1 </dev/null >$(D)/empty.pcap 2>$(D)/empty-stats
	test "$$(wc -c <$(D)/empty.pcap)" = 24
	for port in '1 or ip' 0 65536 010; do \
	  rc=0; $(C) --offline $(SRC)/loopback.pcap "$$port" 1 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(D)/bad || exit 1; \
	done
	rc=0; $(C) --offline tools/inspect/fixtures/tcp.pcap 58322 2 1 </dev/null >$(D)/bad 2>/dev/null || rc=$$?; test $$rc = 5
	rc=0; $(C) --offline $(SRC)/loopback.pcap 58322 2 1 </dev/null >/dev/full 2>$(D)/full || rc=$$?; test $$rc = 7
	head -1 $(D)/full | jq -e '.stop=="output_error" and .failed_packets==1 and .written==0'
	head -c -1 $(SRC)/loopback.pcap >$(D)/truncated.pcap
	rc=0; $(C) --offline $(D)/truncated.pcap 58322 10 1 </dev/null >$(D)/partial.pcap 2>$(D)/short || rc=$$?; test $$rc = 8
	head -1 $(D)/short | jq -e '.stop=="input_error" and .written==2 and .rejected==4'

build:
	mkdir -p $(D)
	timeout 120 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 120 $(OMEGA) build --compare-tests --build-dir $(D) $(SRC)/build.omg </dev/null >$(D)/checks.log 2>&1 || { cat $(D)/checks.log; exit 1; }
	test "$$(grep -c 'passed on Psi interpreter, native; native/Psi comparison agrees' $(D)/checks.log)" = 3

# Only on an authorized isolated machine expected to deny capture.
denial: build
	rc=0; $(C) --loopback 58322 1 1 </dev/null >/dev/null 2>$(D)/denied || rc=$$?; test $$rc = 4
	grep -Fq 'permission denied for lo' $(D)/denied

# Optional offline contention experiment. A small Linux pipe fills while its
# reader pauses after the first header. No live device or remote peer.
.PHONY: pressure
pressure: build
	head -c 24 $(SRC)/selected.pcap >$(D)/pressure.pcap
	tail -c +25 $(SRC)/selected.pcap >$(D)/body
	@for n in {1..11}; do cat $(D)/body $(D)/body >$(D)/twice; mv $(D)/twice $(D)/body; done
	cat $(D)/body >>$(D)/pressure.pcap
	$(C) --offline $(D)/pressure.pcap 58322 4096 5 </dev/null 2>$(D)/pressure-stats | \
	  { head -c 24; sleep 0.2; cat; } >$(D)/delayed.pcap
	cat $(D)/pressure-stats
	jq -e '.stop=="packet_limit" and .written==4096 and .failed_packets==0 and .dumps_ge_10ms>0 and .longest_dump_ticks*100>=.ticks_per_second' $(D)/pressure-stats
	head -c "$$(wc -c <$(D)/delayed.pcap)" $(D)/pressure.pcap | cmp - $(D)/delayed.pcap
