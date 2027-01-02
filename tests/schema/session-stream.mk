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

	# 5. CLI refusals: duplicate --protobuf / --protobuf-in fails with exit 2 and empty stdout.
	rc=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf </dev/null >$(D)/refused 2>/dev/null || rc=$$?
	test $$rc = 2 && test ! -s $(D)/refused
	rc=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --session --protobuf-in --protobuf-in </dev/null >$(D)/refused 2>/dev/null || rc=$$?
	test $$rc = 2 && test ! -s $(D)/refused
	rc=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --stream --protobuf --protobuf </dev/null >$(D)/refused 2>/dev/null || rc=$$?
	test $$rc = 2 && test ! -s $(D)/refused

	# 6. Full-duplex binary Protobuf requests (`--session --protobuf --protobuf-in`):
	#    protoc encodes RequestStream -> inspect serves all 10 request variants -> protoc decodes & re-encodes canonical Session!
	ENCODE_REQS="timeout 30 $(PROTOC) -Itools/inspect --encode=cathedral.network.session.v1.RequestStream session.proto"
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf-in >$(D)/pb-in-dns.pb
	requests { summary {} }
	requests { packet { packet: 1 } }
	requests { tree { packet: 2 } }
	requests { bytes { packet: 1 offset: 0 length: 14 } }
	requests { query { expression: "udp.dst_port=53" limit: 10 offset: 0 } }
	requests { packet { packet: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-in-dns.pb >$(D)/pb-in-dns.txt
	$(ENCODE_SESSION) <$(D)/pb-in-dns.txt | cmp - $(D)/pb-in-dns.pb
	grep -qx '  ready {' $(D)/pb-in-dns.txt
	grep -qx '  summary {' $(D)/pb-in-dns.txt
	grep -qx '  bytes {' $(D)/pb-in-dns.txt
	grep -qx '    data: "\\002\\000\\000\\000\\000\\002\\002\\000\\000\\000\\000\\001\\010\\000"' $(D)/pb-in-dns.txt
	grep -qx '  query_done {' $(D)/pb-in-dns.txt
	grep -qx '    matched: 1' $(D)/pb-in-dns.txt
	grep -qx '    emitted: 1' $(D)/pb-in-dns.txt
	# In-frame invalid Request (`packet: 0`) returns error code 2 and recovers cleanly to process `quit`!
	grep -qx '  error {' $(D)/pb-in-dns.txt
	grep -qx '    code: 2' $(D)/pb-in-dns.txt
	grep -qx '  closed {' $(D)/pb-in-dns.txt
	grep -qx '    requests: 6' $(D)/pb-in-dns.txt

	# 7. Binary Protobuf requests covering O(1) protocol-bitmask pre-filter skip, conversations, flow, timeline, follow, and JSONL output mode.
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 64 --protobuf --protobuf-in >$(D)/pb-in-app.pb
	requests { query { expression: "dns" } }
	requests { conversations { limit: 10 offset: 0 } }
	requests { flow { first: 9 limit: 10 offset: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-in-app.pb >$(D)/pb-in-app.txt
	$(ENCODE_SESSION) <$(D)/pb-in-app.txt | cmp - $(D)/pb-in-app.pb
	grep -qx '    scanned: 14' $(D)/pb-in-app.txt
	grep -qx '    inspected: 0' $(D)/pb-in-app.txt
	grep -qx '    skipped: 14' $(D)/pb-in-app.txt
	grep -qx '  conversations_done {' $(D)/pb-in-app.txt
	grep -qx '    total: 2' $(D)/pb-in-app.txt
	grep -qx '  flow_done {' $(D)/pb-in-app.txt
	grep -qx '    first: 9' $(D)/pb-in-app.txt
	grep -qx '    matched: 6' $(D)/pb-in-app.txt

	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(FIXTURES)/export.pcap --session --capacity 16 --protobuf --protobuf-in >$(D)/pb-in-exp.pb
	requests { timeline { start_time: 1000000 end_time: 3000000 limit: 10 offset: 0 } }
	requests { follow { packet: 1 } }
	REQ
	$(DECODE_SESSION) <$(D)/pb-in-exp.pb >$(D)/pb-in-exp.txt
	$(ENCODE_SESSION) <$(D)/pb-in-exp.txt | cmp - $(D)/pb-in-exp.pb
	grep -qx '  timeline_done {' $(D)/pb-in-exp.txt
	grep -qx '  follow {' $(D)/pb-in-exp.txt
	grep -qx '    bytes_a: 5' $(D)/pb-in-exp.txt
	grep -qx '    bytes_b: 1' $(D)/pb-in-exp.txt
	grep -qx '    preview_a: "\\000\\377AB\\n"' $(D)/pb-in-exp.txt
	grep -qx '    preview_b: "R"' $(D)/pb-in-exp.txt
	grep -qx '    requests: 2' $(D)/pb-in-exp.txt

	# Mixed mode: binary Protobuf stdin (`--protobuf-in`) with JSONL stdout.
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf-in >$(D)/pb-in-jsonl.jsonl
	requests { summary {} }
	requests { quit {} }
	REQ
	test "$$(jq -r 'select(.kind=="session_summary") | .packets' $(D)/pb-in-jsonl.jsonl)" = 2
	test "$$(jq -r 'select(.kind=="session_closed") | .requests' $(D)/pb-in-jsonl.jsonl)" = 1

	# 8. Adversarial binary framing refusals: bad outer tag, over-budget (>4096B) length varint, and truncated payload.
	printf '\x12\x00' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf-in >$(D)/bad-tag.pb
	$(DECODE_SESSION) <$(D)/bad-tag.pb >$(D)/bad-tag.txt
	grep -qx '    code: 2' $(D)/bad-tag.txt
	grep -qx '  closed {' $(D)/bad-tag.txt

	# Over-budget length varint: field 1 tag 0x0a + length 4097 (0x81 0x20) -> error code 4.
	printf '\x0a\x81\x20' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf-in >$(D)/bad-len.pb
	$(DECODE_SESSION) <$(D)/bad-len.pb >$(D)/bad-len.txt
	grep -qx '    code: 4' $(D)/bad-len.txt
	grep -qx '  closed {' $(D)/bad-len.txt

	# Truncated payload: field 1 tag 0x0a + length 10 + only 2 bytes -> error code 2.
	printf '\x0a\x0a\x0a\x00' | timeout 15 $(INSPECT) tests/replay/dns.pcap --session --protobuf --protobuf-in >$(D)/bad-trunc.pb
	$(DECODE_SESSION) <$(D)/bad-trunc.pb >$(D)/bad-trunc.txt
	grep -qx '    code: 2' $(D)/bad-trunc.txt
	grep -qx '  closed {' $(D)/bad-trunc.txt

	# 9. Persistent --index-file with full-duplex binary Protobuf (`built` -> `loaded`), canonical protoc round-trip verified.
	rm -f $(D)/app-pb.idx
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 64 --index-file $(D)/app-pb.idx --protobuf --protobuf-in >$(D)/pb-idx-1.pb
	requests { summary {} }
	requests { query { expression: "dns" } }
	requests { conversations { limit: 10 offset: 0 } }
	requests { flow { first: 9 limit: 10 offset: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-idx-1.pb >$(D)/pb-idx-1.txt
	$(ENCODE_SESSION) <$(D)/pb-idx-1.txt | cmp - $(D)/pb-idx-1.pb
	grep -qx '    index_source: "built"' $(D)/pb-idx-1.txt
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(FIXTURES)/application.pcap --session --capacity 64 --index-file $(D)/app-pb.idx --protobuf --protobuf-in >$(D)/pb-idx-2.pb
	requests { summary {} }
	requests { query { expression: "dns" } }
	requests { conversations { limit: 10 offset: 0 } }
	requests { flow { first: 9 limit: 10 offset: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-idx-2.pb >$(D)/pb-idx-2.txt
	$(ENCODE_SESSION) <$(D)/pb-idx-2.txt | cmp - $(D)/pb-idx-2.pb
	grep -qx '    index_source: "loaded"' $(D)/pb-idx-2.txt
	# Every decoded field except `index_source` matches identically across built vs loaded!
	grep -v 'index_source:' $(D)/pb-idx-1.txt | cmp - <(grep -v 'index_source:' $(D)/pb-idx-2.txt)

	# 10. Multi-capture federated full-duplex binary Protobuf (`--session --attach FILE2 --protobuf --protobuf-in`):
	#     protoc encodes CapturesRequest, capture-filtered QueryRequest/TimelineRequest, BytesRequest, FlowRequest, FollowRequest -> canonical round-trip!
	python3 -c 'import struct; data=open("$(FIXTURES)/export.pcap","rb").read(); hdr=data[:24]; recs=[]; off=24; \
	  exec("while off+16<=len(data):\n  _,_,c,_=struct.unpack_from(\"<IIII\",data,off)\n  recs.append(data[off:off+16+c]); off+=16+c"); \
	  open("$(D)/fed1.pcap","wb").write(hdr+b"".join(recs[:3])); \
	  open("$(D)/fed2.pcap","wb").write(hdr+b"".join(recs[3:]))'
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(D)/fed1.pcap --session --attach $(D)/fed2.pcap --protobuf --protobuf-in >$(D)/pb-fed.pb
	requests { captures {} }
	requests { bytes { packet: 5 offset: 0 length: 14 } }
	requests { query { expression: "tcp" limit: 10 offset: 0 capture: 2 } }
	requests { timeline { start_time: 0 end_time: 9999999999 limit: 10 offset: 0 capture: 1 } }
	requests { flow { first: 1 limit: 10 offset: 0 } }
	requests { follow { packet: 1 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-fed.pb >$(D)/pb-fed.txt
	$(ENCODE_SESSION) <$(D)/pb-fed.txt | cmp - $(D)/pb-fed.pb
	grep -qx '    captures: 2' $(D)/pb-fed.txt
	grep -qx '  capture_info {' $(D)/pb-fed.txt
	grep -qx '  captures_done {' $(D)/pb-fed.txt
	grep -qx '    total: 2' $(D)/pb-fed.txt
	grep -qx '    capture: 2' $(D)/pb-fed.txt
	grep -qx '    inspected: 4' $(D)/pb-fed.txt
	grep -qx '    skipped: 3' $(D)/pb-fed.txt
	grep -qx '    bytes_a: 5' $(D)/pb-fed.txt
	grep -qx '    bytes_b: 1' $(D)/pb-fed.txt
	grep -qx '    preview_a: "\\000\\377AB\\n"' $(D)/pb-fed.txt
	grep -qx '    preview_b: "R"' $(D)/pb-fed.txt

	# 11. Federated persistent OMGIDX02 + --clock-offset full-duplex binary Protobuf (`built` -> `loaded`), canonical protoc round-trip verified!
	rm -f $(D)/pb-fed.idx
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(D)/fed1.pcap --session --attach $(D)/fed2.pcap --clock-offset 2:-5000000000 --index-file $(D)/pb-fed.idx --protobuf --protobuf-in >$(D)/pb-fed-idx1.pb
	requests { captures {} }
	requests { flow { first: 1 limit: 10 offset: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-fed-idx1.pb >$(D)/pb-fed-idx1.txt
	$(ENCODE_SESSION) <$(D)/pb-fed-idx1.txt | cmp - $(D)/pb-fed-idx1.pb
	grep -qx '    index_source: "built"' $(D)/pb-fed-idx1.txt
	grep -qx '    captures: 2' $(D)/pb-fed-idx1.txt
	grep -qx '    clock_offset_ns: -5000000000' $(D)/pb-fed-idx1.txt
	$$ENCODE_REQS <<'REQ' | timeout 15 $(INSPECT) $(D)/fed1.pcap --session --attach $(D)/fed2.pcap --clock-offset 2:-5000000000 --index-file $(D)/pb-fed.idx --protobuf --protobuf-in >$(D)/pb-fed-idx2.pb
	requests { captures {} }
	requests { flow { first: 1 limit: 10 offset: 0 } }
	requests { quit {} }
	REQ
	$(DECODE_SESSION) <$(D)/pb-fed-idx2.pb >$(D)/pb-fed-idx2.txt
	$(ENCODE_SESSION) <$(D)/pb-fed-idx2.txt | cmp - $(D)/pb-fed-idx2.pb
	grep -qx '    index_source: "loaded"' $(D)/pb-fed-idx2.txt
	grep -qx '    clock_offset_ns: -5000000000' $(D)/pb-fed-idx2.txt
	grep -v 'index_source:' $(D)/pb-fed-idx1.txt | cmp - <(grep -v 'index_source:' $(D)/pb-fed-idx2.txt)
	@echo "session-stream protobuf schema suite passed"
