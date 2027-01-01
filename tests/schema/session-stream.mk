# Protobuf framing differential & canonical round-trip suite for
# `inspect --stream --protobuf` (cathedral.network.stream.v1.Stream) and
# `inspect --session --protobuf` (cathedral.network.session.v1.Session).
#
# Run from the repository root after `make inspect`:
#   make -f tests/schema/session-stream.mk check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
PROTOC ?= protoc
INSPECT ?= build/inspect/inspect
FIXTURES := tools/inspect/fixtures
D := build/session-stream-schema
STREAM_TYPE := cathedral.network.stream.v1.Stream
SESSION_TYPE := cathedral.network.session.v1.Session
DECODE_STREAM := timeout 30 $(PROTOC) -Itools/inspect --decode=$(STREAM_TYPE) stream.proto
ENCODE_STREAM := timeout 30 $(PROTOC) -Itools/inspect --encode=$(STREAM_TYPE) stream.proto
DECODE_SESSION := timeout 30 $(PROTOC) -Itools/inspect --decode=$(SESSION_TYPE) session.proto
ENCODE_SESSION := timeout 30 $(PROTOC) -Itools/inspect --encode=$(SESSION_TYPE) session.proto

.PHONY: check
check:
	mkdir -p $(D)
	ulimit -s 3072

	# 1. --stream --protobuf across PCAP, PCAPNG, filtered --where, --flush-every, and non-seekable stdin pipe.
	for capture in tests/replay/dns.pcap $(FIXTURES)/application.pcap $(FIXTURES)/section-selection.pcapng; do
	  timeout 15 $(INSPECT) "$$capture" --stream --protobuf </dev/null >$(D)/stream.pb
	  $(DECODE_STREAM) <$(D)/stream.pb >$(D)/stream.txt
	  $(ENCODE_STREAM) <$(D)/stream.txt | cmp - $(D)/stream.pb
	  timeout 15 $(INSPECT) "$$capture" --stream </dev/null >$(D)/stream.jsonl
	  pkts=$$(jq -r 'select(.kind=="summary") | .packets' $(D)/stream.jsonl)
	  matched=$$(jq -r 'select(.kind=="summary") | .matched' $(D)/stream.jsonl)
	  flows=$$(jq -r 'select(.kind=="summary") | .flows' $(D)/stream.jsonl)
	  bytes=$$(jq -r 'select(.kind=="summary") | .bytes' $(D)/stream.jsonl)
	  grep -qx '    reason: "eof"' $(D)/stream.txt
	  grep -qx "    packets: $$pkts" $(D)/stream.txt
	  grep -qx "    matched: $$matched" $(D)/stream.txt
	  grep -qx "    flows: $$flows" $(D)/stream.txt
	  grep -qx "    bytes: $$bytes" $(D)/stream.txt
	  grep -qx '    version: 1' $(D)/stream.txt
	done

	# Filtered + periodic checkpoint + live non-seekable stdin pipe.
	cat $(FIXTURES)/application.pcap | timeout 15 $(INSPECT) /dev/stdin --stream --where 'tcp.stream=1' --flush-every 4 --port-fallback --protobuf >$(D)/pipe.pb
	$(DECODE_STREAM) <$(D)/pipe.pb >$(D)/pipe.txt
	$(ENCODE_STREAM) <$(D)/pipe.txt | cmp - $(D)/pipe.pb
	test "$$(grep -c '^    reason: "checkpoint"$$' $(D)/pipe.txt)" = 3
	grep -qx '    reason: "eof"' $(D)/pipe.txt
	grep -qx '    packets: 14' $(D)/pipe.txt
	pipe_matched=$$(cat $(FIXTURES)/application.pcap | timeout 15 $(INSPECT) /dev/stdin --stream --where 'tcp.stream=1' --flush-every 4 --port-fallback | jq -r 'select(.kind=="summary" and .reason=="eof") | .matched')
	grep -qx "    matched: $$pipe_matched" $(D)/pipe.txt

	# 2. --session --protobuf covering all 11 commands (ready, summary, packet, tree, bytes, query + prefilter, timeline, conversations, flow, follow, error recovery, closed).
	printf 'summary\npacket 1\ntree 2\nbytes 1 0 14\nquery udp.dst_port=53\nunknown 1\nquit\n' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf >$(D)/dns-sess.pb
	$(DECODE_SESSION) <$(D)/dns-sess.pb >$(D)/dns-sess.txt
	$(ENCODE_SESSION) <$(D)/dns-sess.txt | cmp - $(D)/dns-sess.pb
	grep -qx '  ready {' $(D)/dns-sess.txt
	grep -qx '  summary {' $(D)/dns-sess.txt
	grep -qx '  bytes {' $(D)/dns-sess.txt
	grep -qx '    data: "\\002\\000\\000\\000\\000\\002\\002\\000\\000\\000\\000\\001\\010\\000"' $(D)/dns-sess.txt
	grep -qx '  query_done {' $(D)/dns-sess.txt
	grep -qx '    matched: 1' $(D)/dns-sess.txt
	grep -qx '    emitted: 1' $(D)/dns-sess.txt
	grep -qx '  error {' $(D)/dns-sess.txt
	grep -qx '    code: 2' $(D)/dns-sess.txt
	grep -qx '  closed {' $(D)/dns-sess.txt
	grep -qx '    requests: 6' $(D)/dns-sess.txt

	# 3. --session --protobuf on application.pcap: O(1) protocol-bitmask pre-filter skip, conversations, flow, and --capacity ordering.
	printf 'query dns\nquery tcp.stream=1 && flow.reverse=true\nconversations\nflow 9\nquit\n' | timeout 15 $(INSPECT) $(FIXTURES)/application.pcap --session --protobuf --capacity 64 >$(D)/app-sess.pb
	$(DECODE_SESSION) <$(D)/app-sess.pb >$(D)/app-sess.txt
	$(ENCODE_SESSION) <$(D)/app-sess.txt | cmp - $(D)/app-sess.pb
	# O(1) prefilter on `query dns`: scanned=14, inspected=0, skipped=14
	grep -qx '    scanned: 14' $(D)/app-sess.txt
	grep -qx '    inspected: 0' $(D)/app-sess.txt
	grep -qx '    skipped: 14' $(D)/app-sess.txt
	grep -qx '  conversations_done {' $(D)/app-sess.txt
	grep -qx '    total: 2' $(D)/app-sess.txt
	grep -qx '  flow_done {' $(D)/app-sess.txt
	grep -qx '    first: 9' $(D)/app-sess.txt
	grep -qx '    matched: 6' $(D)/app-sess.txt

	# 4. --session --protobuf on export.pcap: timeline + follow raw byte previews.
	printf 'timeline 1000000 3000000\nfollow 1\nquit\n' | timeout 15 $(INSPECT) $(FIXTURES)/export.pcap --session --capacity 16 --protobuf >$(D)/exp-sess.pb
	$(DECODE_SESSION) <$(D)/exp-sess.pb >$(D)/exp-sess.txt
	$(ENCODE_SESSION) <$(D)/exp-sess.txt | cmp - $(D)/exp-sess.pb
	grep -qx '  timeline_done {' $(D)/exp-sess.txt
	grep -qx '  follow {' $(D)/exp-sess.txt
	grep -qx '    bytes_a: 5' $(D)/exp-sess.txt
	grep -qx '    bytes_b: 1' $(D)/exp-sess.txt
	grep -qx '    complete_a: true' $(D)/exp-sess.txt
	grep -qx '    complete_b: true' $(D)/exp-sess.txt
	grep -qx '    preview_a: "\\000\\377AB\\n"' $(D)/exp-sess.txt
	grep -qx '    preview_b: "R"' $(D)/exp-sess.txt

	# 5. CLI refusals: duplicate --protobuf fails with exit 2 and empty stdout.
	rc=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf </dev/null >$(D)/refused 2>/dev/null || rc=$$?
	test $$rc = 2 && test ! -s $(D)/refused
	rc=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --stream --protobuf --protobuf </dev/null >$(D)/refused 2>/dev/null || rc=$$?
	test $$rc = 2 && test ! -s $(D)/refused
	@echo "session-stream protobuf schema suite passed"
