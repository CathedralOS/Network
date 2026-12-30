# Run from the repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
OUT := build/simulation
TRACE := $(OUT)/socket-lab.pcapng

.PHONY: replay compare
replay:
	timeout 120 $(OMEGA) build --build-dir $(OUT) examples/simulation/build.omg </dev/null
	timeout 10 $(OUT)/socket_lab </dev/null >$(TRACE)
	timeout 10 $(OUT)/socket_lab </dev/null | cmp - $(TRACE)
	timeout 120 $(OMEGA) run examples/simulation/build.omg </dev/null | cmp - $(TRACE)
	timeout 10 $(INSPECT) $(TRACE) --follow 9 --http >$(OUT)/http.jsonl
	grep -Fq '"repeated_bytes":56,"disputed_bytes":0' $(OUT)/http.jsonl
	test "$$(grep -Fc '"boundary":"fin","status":"fin"' $(OUT)/http.jsonl)" = 2
	timeout 10 $(INSPECT) $(TRACE) --metadata >$(OUT)/metadata.jsonl
	grep -Fq '"received":"13","interface_dropped":"0","delivered":"13"' $(OUT)/metadata.jsonl
	grep -Fq '"received":"6","interface_dropped":"0","delivered":"6"' $(OUT)/metadata.jsonl
	timeout 10 $(INSPECT) $(TRACE) --follow 9 --object 1 >$(OUT)/body
	printf 'hello\n' | cmp - $(OUT)/body

compare: replay
	timeout 10 $(INSPECT) $(TRACE) --tsv frame.length,frame.interface,tcp.src_port,udp.src_port | tail -n +2 >$(OUT)/frames
	timeout 10 $(TSHARK) -n -r $(TRACE) -T fields -e frame.number -e frame.len -e frame.interface_id -e tcp.srcport -e udp.srcport | diff -u $(OUT)/frames -
	test "$$(wc -l <$(OUT)/frames)" = 19
	jq -r 'select(.option=="comment") | [.packet,.text] | @tsv' $(OUT)/metadata.jsonl >$(OUT)/comments
	timeout 10 $(TSHARK) -n -r $(TRACE) -T fields -e frame.number -e frame.comment | diff -u $(OUT)/comments -
	timeout 10 $(TSHARK) -n -r $(TRACE) -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE -Y 'ip.checksum.status == 0 || udp.checksum.status == 0 || tcp.checksum.status == 0 || _ws.malformed' -T fields -e frame.number >$(OUT)/bad
	test ! -s $(OUT)/bad
	timeout 10 $(TSHARK) -n -r $(TRACE) -Y 'tcp.analysis.retransmission && tcp.len > 0' -T fields -e frame.number -e frame.time_epoch -e frame.comment >$(OUT)/retry
	printf '15\t1.012000000\tretry GET\n' | cmp - $(OUT)/retry
	dir=$$(mktemp -d $(OUT)/objects.XXXXXX); \
	  timeout 10 $(TSHARK) -n -r $(TRACE) -q --export-objects http,"$$dir"; \
	  cmp "$$dir/lab" $(OUT)/body
