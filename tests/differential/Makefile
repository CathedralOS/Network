# Invoke at repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
D := build/differential
TSHARK ?= tshark
EDITCAP ?= editcap
INSPECT ?= build/inspect/inspect
FIELDS := frame.number frame.time_epoch frame.len frame.cap_len eth.type ip.src ip.dst ip.len ip.ttl ip.proto ip.checksum ip.checksum.status ip.frag_offset udp.srcport udp.dstport udp.length udp.checksum udp.checksum.status dns.id dns.flags dns.count.queries dns.count.answers dns.qry.type dns.qry.class dns.resp.type dns.resp.ttl dns.a
.PHONY: compare
compare:
	mkdir -p $(D)
	cp tests/replay/dns.pcap $(D)/dns.pcap
	timeout 10 $(EDITCAP) -F pcapng $(D)/dns.pcap $(D)/dns.pcapng
	timeout 10 $(EDITCAP) -F pcapng -s 42 $(D)/dns.pcap $(D)/short.pcapng
	for capture in $(D)/dns.pcap $(D)/dns.pcapng $(D)/short.pcapng; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -T fields -E occurrence=f -E separator=, $(addprefix -e ,$(FIELDS)) >"$$capture.tshark"; \
	  timeout 10 $(INSPECT) "$$capture" >"$$capture.jsonl"; \
	  jq -Rrcf tests/differential/reference.jq "$$capture.tshark" >"$$capture.reference"; \
	  jq -rcf tests/differential/observed.jq "$$capture.jsonl" >"$$capture.actual"; \
	  test "$$(wc -l <"$$capture.actual")" = 2; \
	  diff -u "$$capture.reference" "$$capture.actual"; \
	done
	jq -es 'all(.[]; .status == "short" and all(.fields[]; .name | startswith("dns.") | not))' $(D)/short.pcapng.jsonl
