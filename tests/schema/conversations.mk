# Run from the repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
PROTOC ?= protoc
TSHARK ?= tshark
TIME ?= /usr/bin/time
INSPECT := timeout 120 build/inspect/inspect
DECODE := timeout 120 $(PROTOC) -Itools/inspect --decode=cathedral.network.v1.Report conversations.proto
D := build/conversation-schema
.PHONY: check scale
check:
	mkdir -p $(D)
	tool=($(INSPECT) tools/inspect/fixtures/application.pcap --conversations --protobuf)
	"$${tool[@]}" >$(D)/report.bin
	$(DECODE) <$(D)/report.bin >$(D)/report.txt
	diff -u tests/schema/conversations.textproto $(D)/report.txt
	$(PROTOC) -Itools/inspect --encode=cathedral.network.v1.Report conversations.proto <tests/schema/conversations.textproto | cmp - $(D)/report.bin
	"$${tool[@]}" --where 'tcp.stream == 1' | $(DECODE) >$(D)/selected
	test "$$(grep -c '^flows {' $(D)/selected)" = 1
	grep -q '^    first: 9$$' $(D)/selected
	grep -q '^    stream: 1$$' $(D)/selected
	grep -q '^  matched_packets: 6$$' $(D)/selected
	status=0
	"$${tool[@]}" --capacity 1 >$(D)/limited.bin 2>/dev/null || status=$$?
	test $$status = 4
	$(DECODE) <$(D)/limited.bin >$(D)/limited
	grep -q '^    limited: 6$$' $(D)/limited
	grep -q '^  schema_version: 1$$' $(D)/limited
	"$${tool[@]}" --where 'tcp.stream == 42' | $(DECODE) >$(D)/empty
	grep -q '^  selected_conversations: 0$$' $(D)/empty
	grep -q '^    count: 2$$' $(D)/empty
	status=0
	"$${tool[@]}" --latency >$(D)/invalid 2>/dev/null || status=$$?
	test $$status = 2
	test ! -s $(D)/invalid

scale:
	mkdir -p $(D)
	timeout 180 omega build --build-dir build/benchmarks/capture tests/benchmarks/capture/build.omg </dev/null
	timeout 120 build/benchmarks/capture/capture_bench F </dev/null >$(D)/distinct.pcap
	ulimit -s 4096
	$(TIME) -f 'inspect %e s %M KiB' $(INSPECT) $(D)/distinct.pcap --conversations --protobuf --capacity 131072 --where 'flow.reverse=true' >$(D)/distinct.pb
	wc -c $(D)/distinct.pb
	$(DECODE) <$(D)/distinct.pb | awk '/^    stream:/ {stream=$$2} /^    last:/ {last=$$2} /^      port:/ {if (!port) port=$$2} /^      stage:/ {if ($$2!="SYN_ACK") exit 2; print stream"\t"last"\t"port; port=0}' | tac >$(D)/rows
	timeout 120 $(TSHARK) -n -r $(D)/distinct.pcap -Y 'tcp.flags.ack==1' -T fields -e tcp.stream -e frame.number -e tcp.dstport >$(D)/reference
	test "$$(wc -l <$(D)/rows)" = 131072
	cmp $(D)/reference $(D)/rows
