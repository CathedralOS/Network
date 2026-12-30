# Invoke at repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
D := build/differential
SRC := tests/differential
TSHARK ?= tshark
EDITCAP ?= editcap
INSPECT ?= build/inspect/inspect
FIELDS := frame.number frame.time_epoch frame.len frame.cap_len $(shell cut -f2 $(SRC)/fields.tsv | tr , '\n' | sort -u)
CHECKSUMS := -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE
.PHONY: compare
compare:
	mkdir -p $(D)
	cp tests/replay/dns.pcap $(D)/dns.pcap
	cp tools/inspect/tcp.pcap $(D)/tcp.pcap
	cp $(SRC)/mixed.pcap $(D)/mixed.pcap
	for name in dns mixed; do timeout 10 $(EDITCAP) -F pcapng $(D)/$$name.pcap $(D)/$$name.pcapng; done
	timeout 10 $(EDITCAP) -F pcapng -s 42 $(D)/dns.pcap $(D)/short.pcapng
	timeout 10 $(EDITCAP) -F pcapng -r -s 62 $(D)/mixed.pcap $(D)/tcp-short.pcapng 2
	for name in dns.pcap dns.pcapng short.pcapng mixed.pcap mixed.pcapng tcp-short.pcapng tcp.pcap; do \
	  capture=$(D)/$$name; \
	  timeout 10 $(TSHARK) -n -r "$$capture" $(CHECKSUMS) -T json $(addprefix -e ,$(FIELDS)) >"$$capture.tshark"; \
	  timeout 10 $(INSPECT) "$$capture" >"$$capture.jsonl"; \
	  jq -Sc --rawfile schema $(SRC)/fields.tsv -f $(SRC)/reference.jq "$$capture.tshark" >"$$capture.reference"; \
	  jq -Scf $(SRC)/observed.jq "$$capture.jsonl" >"$$capture.actual"; \
	  case $$name in mixed.*) n=15;; tcp-short.*) n=1;; tcp.pcap) n=5;; *) n=2;; esac; \
	  test "$$(wc -l <"$$capture.actual")" = "$$n"; \
	  diff -u "$$capture.reference" "$$capture.actual"; \
	done
	jq -es 'all(.[]; .status == "short" and all(.fields[]; .name | startswith("dns.") | not))' $(D)/short.pcapng.jsonl
	jq -e '.status == "short"' $(D)/tcp-short.pcapng.jsonl
	cut -f1 $(SRC)/fields.tsv | LC_ALL=C sort >$(D)/expected-names
	jq -r '.fields | keys[]' $(D)/dns.pcap.actual $(D)/mixed.pcap.actual | LC_ALL=C sort -u >$(D)/observed-names
	diff -u $(D)/expected-names $(D)/observed-names
	timeout 10 $(INSPECT) $(D)/tcp.pcap --follow 1 --hex >$(D)/follow.jsonl
	timeout 10 $(TSHARK) -n -r $(D)/tcp.pcap -T json -e frame.number -e tcp.stream -e frame.len -e frame.cap_len -e tcp.len -e tcp.seq_raw -e tcp.payload -e tcp.srcport >$(D)/follow.tshark
	jq -ne --slurpfile observed $(D)/follow.jsonl --slurpfile reference $(D)/follow.tshark -f $(SRC)/follow.jq
