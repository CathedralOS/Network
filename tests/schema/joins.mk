# Run after the differential join fixtures have been generated.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
PROTOC ?= protoc
INSPECT ?= build/inspect/inspect
D ?= build/differential
SCHEMA := cathedral.network.joins.v1.Report
.PHONY: check
check:
	ulimit -s 6144; for format in pcap pcapng; do \
	  capture=tests/differential/joins.pcap; if test "$$format" = pcapng; then capture=$(D)/joins.pcapng; fi; \
	  timeout 12 $(INSPECT) "$$capture" --joins --protobuf >$(D)/joins.pb; \
	  timeout 12 $(PROTOC) -Itools/inspect --decode=$(SCHEMA) joins.proto <$(D)/joins.pb >$(D)/joins.textproto; \
	  timeout 12 $(PROTOC) -Itools/inspect --encode=$(SCHEMA) joins.proto <$(D)/joins.textproto | cmp - $(D)/joins.pb; \
	  awk -f tests/schema/joins.awk $(D)/joins.textproto >$(D)/joins.observed; \
	  jq -r '. as $$row | (.live[]?,.rejected[]?) | [$$row["flow.first"],.reason,.transaction,.query_packet,.reply_packet,.qtype,.aliases,.ttl_seconds,.resolution,(.dns_delay_ticks!=null),.dns_delay_ticks,(.reply_to_syn_ticks!=null),.reply_to_syn_ticks] | @tsv' $(D)/joins.jsonl | diff -u - $(D)/joins.observed; \
	  test "$$(wc -l <$(D)/joins.observed)" = 9; \
	  awk '/^  status:/ {print tolower($$2)}' $(D)/joins.textproto | diff -u <(jq -r 'select(.status).status' $(D)/joins.jsonl) -; \
	  grep -qx '  selected: 8' $(D)/joins.textproto; grep -qx '  schema_version: 1' $(D)/joins.textproto; \
	done
	timeout 12 $(INSPECT) tests/differential/joins.pcap --joins --protobuf --where 'tcp.stream=7' | timeout 12 $(PROTOC) -Itools/inspect --decode=$(SCHEMA) joins.proto >$(D)/joins.selected
	test "$$(grep -c '^  first: 17$$' $(D)/joins.selected)" = 2
	grep -qx '    ack: 19' $(D)/joins.selected; grep -qx '  selected: 1' $(D)/joins.selected; grep -qx '  reply_packet: 16' $(D)/joins.selected
	timeout 12 $(INSPECT) tests/differential/joins.pcap --joins --protobuf --where 'tcp.stream=99' | timeout 12 $(PROTOC) -Itools/inspect --decode=$(SCHEMA) joins.proto >$(D)/joins.empty
	grep -qx '  selected: 0' $(D)/joins.empty; grep -qx '  queries: 3' $(D)/joins.empty; ! grep -Eq '^(references|connections)' $(D)/joins.empty
	for kind in refs full; do \
	  rc=0; timeout 12 $(INSPECT) $(D)/joins-$$kind.pcap --joins --protobuf >$(D)/joins-$$kind.pb || rc=$$?; test "$$rc" = 4; \
	  timeout 12 $(PROTOC) -Itools/inspect --decode=$(SCHEMA) joins.proto <$(D)/joins-$$kind.pb >$(D)/joins-$$kind.decoded; \
	  timeout 12 $(PROTOC) -Itools/inspect --encode=$(SCHEMA) joins.proto <$(D)/joins-$$kind.decoded | cmp - $(D)/joins-$$kind.pb; \
	done
	grep -qx '  omitted_references: 2' $(D)/joins-refs.decoded
	grep -qx '  omitted_dns: 4' $(D)/joins-full.decoded
	rc=0; timeout 12 $(INSPECT) tests/differential/joins.pcap --joins --protobuf --capture >$(D)/joins-refused 2>/dev/null || rc=$$?; test "$$rc" = 2; test ! -s $(D)/joins-refused
	# Exercise a batch boundary and prevent DNS links across sections.
	for section in {1..32}; do cat $(D)/joins.pcapng; done >$(D)/joins-sections.pcapng
	ulimit -s 6144; timeout 12 $(INSPECT) $(D)/joins-sections.pcapng --joins --protobuf >$(D)/joins-sections.pb
	test "$$(wc -c <$(D)/joins-sections.pb)" -gt 16384
	timeout 12 $(PROTOC) -Itools/inspect --decode=$(SCHEMA) joins.proto <$(D)/joins-sections.pb >$(D)/joins-sections.decoded
	timeout 12 $(PROTOC) -Itools/inspect --encode=$(SCHEMA) joins.proto <$(D)/joins-sections.decoded | cmp - $(D)/joins-sections.pb
	grep -qx '  selected: 256' $(D)/joins-sections.decoded
	test "$$(grep -c '^references {' $(D)/joins-sections.decoded)" = 288
	awk -f tests/schema/joins.awk $(D)/joins-sections.decoded | awk -F '\t' 'int((($$1-1)/19)) != int((($$5-1)/19)) { exit 1 }'
