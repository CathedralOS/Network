# Run from the repository root.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
GENERATE = timeout 120 build/benchmarks/capture/capture_bench
INSPECT = timeout 120 build/inspect/inspect
SELECT = eth.type --where eth.type=34997
.PHONY: check large programs

check: programs
	$(GENERATE) p </dev/null >build/test.pcap
	$(GENERATE) n </dev/null >build/test.pcapng
	$(INSPECT) build/test.pcap $(SELECT) </dev/null >build/stream.jsonl
	$(INSPECT) build/test.pcapng $(SELECT) </dev/null >>build/stream.jsonl
	cmp tests/benchmarks/capture/small.jsonl build/stream.jsonl
	$(GENERATE) t </dev/null >build/bulk-tls.pcap
	# A projected frame or payload may exceed the 16 KiB output buffer.
	dd if=build/test.pcap bs=1 skip=40 count=65520 status=none | od -An -v -tx1 | tr -d '\n ' >build/first-frame.hex
	ulimit -s 4096 && $(INSPECT) build/test.pcap --tsv frame.bytes,frame.captured --where frame.number=1 >build/full-frame.tsv
	tail -n+2 build/full-frame.tsv | cmp - <(printf '1\t%s\t65520\n' "$$(cat build/first-frame.hex)")
	ulimit -s 4096 && $(INSPECT) build/bulk-tls.pcap --tsv tcp.payload --where tcp.payload | tail -n+2 | cut -f2 | tr -d '\n' >build/tls-payload.hex
	$(INSPECT) build/bulk-tls.pcap --follow 1 --large --raw-a | od -An -v -tx1 | tr -d '\n ' | cmp - build/tls-payload.hex
	ulimit -s 6144 && $(INSPECT) build/bulk-tls.pcap --follow 1 --full --tls >build/bulk-tls.jsonl
	test "$$(wc -l <build/bulk-tls.jsonl)" = 1026
	grep -Fq '"offset":31744,"length":1024,"start_packet":3,"end_packet":5' build/bulk-tls.jsonl
	grep -Fq '"available":1048576,"consumed":1048576,"items":1024,"boundary":"fin","status":"fin"' build/bulk-tls.jsonl
	ulimit -s 4096 && $(INSPECT) build/test.pcap --compare build/test.pcapng >build/compare.jsonl
	tail -1 build/compare.jsonl | grep -Fq '"same":1,"changed":32,"removed":0,"added":0'
	for file in build/test.pcap build/test.pcapng; do \
	  $(INSPECT) "$$file" --capture </dev/null | cmp - "$$file"; \
	  $(INSPECT) "$$file" --capture --where 'frame.number=33 && frame.offset>2097152 && frame.time_ticks=4294967297' </dev/null >build/selected-frame.pcap; \
	  $(INSPECT) "$$file" --capture --where eth.type=34997 </dev/null | cmp - build/selected-frame.pcap; \
	  $(INSPECT) "$$file" --capture --where eth.type=34997 </dev/null | $(INSPECT) /dev/stdin eth.type >build/selected.jsonl; \
	  test "$$(wc -l <build/selected.jsonl)" = 1; \
	  grep -Fq '"value":"34997"' build/selected.jsonl; \
	done
	head -c -1 build/test.pcapng >build/short.pcapng
	status=0; $(INSPECT) build/short.pcapng $(SELECT) </dev/null >build/short.jsonl || status=$$?; test $$status = 5
	test ! -s build/short.jsonl
	$(GENERATE) r </dev/null | $(INSPECT) /dev/stdin --follow 1 --raw-a >build/ordered.bin
	for n in {65..96}; do head -c 32768 /dev/zero | tr '\000' "\\$$(printf '%03o' $$n)"; done | cmp - build/ordered.bin
	$(GENERATE) R </dev/null | $(INSPECT) /dev/stdin --follow 1 --sequence >build/oversize-sequence.jsonl
	grep -Fq '"packets":34,"samples":0,"ahead":1,"behind":32' build/oversize-sequence.jsonl
	status=0; $(GENERATE) R </dev/null | $(INSPECT) /dev/stdin --follow 1 --raw-a >build/over-budget.bin || status=$$?; test $$status = 4
	test ! -s build/over-budget.bin
	$(GENERATE) R </dev/null >build/long.pcap
	ulimit -s 3072 && $(INSPECT) build/long.pcap --follow 1 --large --raw-a >build/long.bin
	for n in {65..97}; do head -c 32768 /dev/zero | tr '\000' "\\$$(printf '%03o' $$n)"; done | cmp - build/long.bin
	# Append the original low-address segment after all data, then alter
	# its last payload byte. A late conflict must suppress the whole output.
	tail -c 32824 build/long.pcap >build/repeat
	cat build/long.pcap build/repeat >build/duplicate.pcap
	$(INSPECT) build/duplicate.pcap --follow 1 --large --raw-a | cmp - build/long.bin
	printf X | dd of=build/duplicate.pcap bs=1 seek=$$(($$(wc -c <build/duplicate.pcap)-1)) conv=notrunc status=none
	head -c -32824 build/long.pcap >build/gap.pcap
	for capture in duplicate gap; do \
	  status=0; $(INSPECT) build/$$capture.pcap --follow 1 --large --raw-a >build/refused-stream || status=$$?; \
	  test $$status = 9 && test ! -s build/refused-stream || exit 1; \
	done
	$(GENERATE) C </dev/null >build/clients.pcap
	status=0; (ulimit -s 3072 && $(INSPECT) build/clients.pcap --tcp --where tcp.stream=4095) >build/limited-tcp.jsonl 2>/dev/null || status=$$?; test $$status = 4
	jq -es 'length==3 and .[0].packet==4096 and .[1]["tcp.analysis.acks_frame"]==4096 and .[2].conversations==4096 and .[2].untracked==8192 and .[2].pending==4096' build/limited-tcp.jsonl
	status=0; (ulimit -v 12000 && $(INSPECT) build/clients.pcap --tcp --tsv tcp.analysis.acks_frame) >build/limited-tcp-memory.jsonl 2>/dev/null || status=$$?; test $$status = 4 && test ! -s build/limited-tcp-memory.jsonl
	ulimit -s 4096 && $(INSPECT) /dev/stdin --conversations --capacity 8192 --where 'tcp.stream=8191 && flow.reverse=true' <build/clients.pcap >build/distinct-match.jsonl
	test "$$(wc -l <build/distinct-match.jsonl)" = 2
	grep -Fq '"first":8192,"last":8193' build/distinct-match.jsonl
	grep -Fq '"stream":8191,"matched_packets":1,"first_match":8193' build/distinct-match.jsonl
	grep -Fq '"limited_packets":0,"tracked_conversations":8192' build/distinct-match.jsonl
	ulimit -s 3072; $(INSPECT) build/clients.pcap --conversations --latency --capacity 8192 --where 'flow.reverse=true' | jq -es 'length==2 and .[0].missing==8192 and .[1].incomplete==8192 and .[1].matched_packets==8192 and .[1].limited_packets==0'
	status=0; $(INSPECT) build/clients.pcap --conversations --capacity 8191 --where 'flow.reverse=true' >build/distinct-limit.jsonl 2>build/distinct-limit.stderr || status=$$?; test $$status = 4
	grep -Fq '"limited_packets":2,"tracked_conversations":8191,"matched_packets":8191' build/distinct-limit.jsonl
	for capacity in 0 1048577; do status=0; $(INSPECT) build/clients.pcap --conversations --capacity "$$capacity" >/dev/null 2>/dev/null || status=$$?; test $$status = 2; done
	status=0; (ulimit -v 131072 && $(INSPECT) build/clients.pcap --conversations --capacity 1048576) >build/distinct-memory.jsonl 2>build/distinct-memory.stderr || status=$$?; test $$status = 4
	test ! -s build/distinct-memory.jsonl
	grep -Fq 'cannot allocate conversation index' build/distinct-memory.stderr
	$(GENERATE) f </dev/null >build/flows.pcap
	status=0; (ulimit -s 6144 && $(INSPECT) build/flows.pcap --joins) </dev/null >build/joins-limit.jsonl 2>build/joins-limit.stderr || status=$$?; test $$status = 4
	test "$$(wc -l <build/joins-limit.jsonl)" = 4097
	grep -Fq '"selected":4096' build/joins-limit.jsonl
	grep -Fq '"untracked_packets":1' build/joins-limit.jsonl
	ulimit -s 6144 && $(INSPECT) build/flows.pcap --conversations --where frame.number=4098 </dev/null >build/flow-match.jsonl
	test "$$(wc -l <build/flow-match.jsonl)" = 2
	grep -Fq '"first":4096,"last":4098' build/flow-match.jsonl
	grep -Fq '"first_match":4098,"last_match":4098' build/flow-match.jsonl
	grep -Fq '"limited_packets":1,"tracked_conversations":4096,"matched_packets":1' build/flow-match.jsonl
	status=0; (ulimit -s 6144 && $(INSPECT) build/flows.pcap --tsv tcp.src_port --where 'tcp.stream=4095 && flow.first=4096') </dev/null >build/last.tsv 2>build/last.stderr || status=$$?; test $$status = 4
	printf 'packet\ttcp.src_port\n4096\t53248\n4098\t53248\n' | cmp - build/last.tsv
	grep -Fq 'flow filter table full' build/last.stderr
	status=0; (ulimit -s 6144 && $(INSPECT) build/flows.pcap --tsv flow.first,flow.reverse,tcp.stream --where 'frame.number in {4096..4098}') </dev/null >build/column-limit.tsv 2>build/column-limit.stderr || status=$$?; test $$status = 4
	printf 'packet\tflow.first\tflow.reverse\ttcp.stream\n4096\t4096\t0\t4095\n4098\t4096\t0\t4095\n' | cmp - build/column-limit.tsv
	grep -Fq 'flow filter table full' build/column-limit.stderr
	status=0; $(INSPECT) build/flows.pcap --where '!flow.first' </dev/null >build/unassigned 2>build/last.stderr || status=$$?; test $$status = 4
	test ! -s build/unassigned
	status=0; (ulimit -s 6144 && $(INSPECT) build/flows.pcap --conversations --where 'flow.first=4096 && frame.number=4098') </dev/null >build/last-flow 2>build/last.stderr || status=$$?; test $$status = 4
	cmp build/flow-match.jsonl build/last-flow
	status=0; (ulimit -s 6144 && $(INSPECT) build/flows.pcap --endpoints --where 'tcp.stream=4095') </dev/null >build/last-endpoints 2>build/last.stderr || status=$$?; test $$status = 4
	grep -Fq '"endpoints":2,"conversations":1' build/last-endpoints
	status=0; $(INSPECT) build/flows.pcap --capture --where 'flow.first=4096' </dev/null >build/last.pcap 2>build/last.stderr || status=$$?; test $$status = 4
	$(INSPECT) build/flows.pcap --capture --where 'frame.number=4096 || frame.number=4098' </dev/null | cmp - build/last.pcap
	ulimit -s 6144 && $(INSPECT) build/flows.pcap --endpoints </dev/null >build/flows.jsonl
	test "$$(wc -l <build/flows.jsonl)" = 4098
	grep -Fq '"endpoints":4097,"conversations":4096,"skipped_packets":0,"limited_packets":1' build/flows.jsonl
	grep -Fq '"received":{"packets":8192,"captured":"327680"' build/flows.jsonl
	$(INSPECT) build/flows.pcap --follow 4096 </dev/null >build/late-flow.jsonl
	grep -Fq '"first":4096,"last":4098' build/late-flow.jsonl
	$(INSPECT) build/flows.pcap --follow 4097 </dev/null >build/focused.jsonl
	grep -Fq '"first":4097,"last":4097' build/focused.jsonl
	status=0; $(INSPECT) build/flows.pcap --follow 4098 </dev/null >build/omitted.jsonl || status=$$?; test $$status = 8
	test ! -s build/omitted.jsonl
	status=0; cat build/flows.pcap | $(INSPECT) /dev/stdin --follow 4097 >build/omitted.jsonl || status=$$?; test $$status = 4
	test ! -s build/omitted.jsonl
	# The export fixture uses port 49153. Remove its SYN and FIN from the
	# generated prefix, then repeat the remaining 8191 records past 1 MiB.
	{ head -c24 build/flows.pcap; for i in 1 2 3; do tail -c+81 build/flows.pcap | head -c -56; done; tail -c+25 tools/inspect/fixtures/export.pcap; } >build/late-export.pcap
	$(INSPECT) build/late-export.pcap --follow 24574 --hex | grep -F '"first":24574,"last":24580' >/dev/null
	$(INSPECT) build/late-export.pcap --follow 24574 --sequence | grep -F '"first":24574,"packet":24580' >/dev/null
	for mode in --raw-a --raw-b; do \
	  $(INSPECT) build/late-export.pcap --follow 24574 $$mode | cmp - <($(INSPECT) tools/inspect/fixtures/export.pcap --follow 1 $$mode); \
	done

large: programs
	time $(GENERATE) P </dev/null | $(INSPECT) /dev/stdin $(SELECT) >build/large.jsonl
	time $(GENERATE) N </dev/null | $(INSPECT) /dev/stdin $(SELECT) >>build/large.jsonl
	cmp tests/benchmarks/capture/large.jsonl build/large.jsonl
	ulimit -s 4096 && $(GENERATE) P </dev/null | $(INSPECT) /dev/stdin --compare <($(GENERATE) P </dev/null) >build/compare-large.jsonl
	grep -Fq '"same":65537,"changed":0,"removed":0,"added":0' build/compare-large.jsonl

include tests/benchmarks/capture/rollover.mk
include tests/benchmarks/capture/acked.mk
include tests/benchmarks/capture/alignment.mk

.PHONY: generator
generator:
	timeout 120 $(OMEGA) build --build-dir build/benchmarks/capture tests/benchmarks/capture/build.omg </dev/null

programs: generator
	timeout 120 $(OMEGA) build --build-dir build/inspect tools/inspect/build.omg </dev/null

# Measure only the reader process. Include waiting for the producer.
TIME ?= /usr/bin/time
TSHARK ?= tshark
.PHONY: compare
compare: programs
	@for format in P N; do \
	  $(GENERATE) $$format </dev/null | timeout 120 $(TIME) -f '%e %U %S %M' -o build/inspect-$$format.time build/inspect/inspect /dev/stdin $(SELECT) >build/inspect-$$format.jsonl; \
	  $(GENERATE) $$format </dev/null | timeout 120 $(TIME) -f '%e %U %S %M' -o build/tshark-$$format.time $(TSHARK) -n -r - -Y 'eth.type == 34997' -T fields -e frame.number -e frame.time_epoch -e eth.type >build/tshark-$$format.tsv; \
	  printf '%s inspect ' "$$format"; cat build/inspect-$$format.time; \
	  printf '%s tshark  ' "$$format"; cat build/tshark-$$format.time; \
	done
	cat build/inspect-{P,N}.jsonl | cmp - tests/benchmarks/capture/large.jsonl
	printf '65537\t4294.967297000\t0x88b5\n65537\t1.294967297\t0x88b5\n' | diff -u - <(cat build/tshark-{P,N}.tsv)

# Repeat a real HTTP/2 exchange plus synthetic Ethernet cases. Keep the
# original 24-byte PCAP header once and double only the complete records.
MERGECAP ?= mergecap
.PHONY: mixed mixed-input series
mixed-input: programs
	$(MERGECAP) -a -F pcap -w build/seed.pcap tools/inspect/fixtures/http2.pcap tests/differential/{mixed,dns-answers}.pcap
	head -c 24 build/seed.pcap >build/mixed.pcap
	tail -c +25 build/seed.pcap >build/records
	@for round in {1..15}; do \
	  cat build/records build/records >build/doubled; mv build/doubled build/records; \
	done
	cat build/records >>build/mixed.pcap
	unlink build/records

mixed: mixed-input
	@for run in {1..3}; do \
	  timeout 240 $(TIME) -f '%e %U %S %M' -o build/inspect-$$run.time build/inspect/inspect build/mixed.pcap --tsv tcp.src_port,udp.dst_port --where 'tcp.dst_port=38082 || dns.id' </dev/null >build/inspect.tsv; \
	  printf 'inspect '; cat build/inspect-$$run.time; \
	  timeout 240 $(TIME) -f '%e %U %S %M' -o build/tshark-$$run.time $(TSHARK) -n -M 31744 -r build/mixed.pcap -Y 'tcp.dstport==38082 || dns.id' -T fields -e frame.number -e tcp.srcport -e udp.dstport >build/tshark.tsv 2>build/resets.log; \
	  printf 'tshark  '; cat build/tshark-$$run.time; \
	  test "$$(wc -l <build/tshark.tsv)" = 327680; \
	  awk -F'\t' 'BEGIN {OFS="\t"} {if ($$1 == 1 && NR > 1) offset += 31744; $$1 += offset; print}' build/tshark.tsv | cmp - <(tail -n +2 build/inspect.tsv); \
	done

# Split 1,015,808 packets into exactly 128 files, then reconstruct the input.
# Compare with file-order mergecap using an identical classic PCAP header.
series: mixed-input
	$(MAKE) -f tools/segments/Makefile build
	@dir=$$(mktemp -d build/series.XXXXXX); echo "recordings $$dir"; \
	  timeout 120 $(TIME) -f 'split %e %U %S %M' -o build/split.time \
	    build/segments/segments split "$$dir" 7936 1048576 128 <build/mixed.pcap 2>build/split.stats | cmp - build/mixed.pcap; \
	  cat build/split.time; jq -e '.published==128 and .packets==1015808' build/split.stats; \
	  for run in {1..3}; do \
	    timeout 120 $(TIME) -f 'join %e %U %S %M' -o build/join-$$run.time \
	      build/segments/segments join "$$dir"/*.pcap >build/joined.pcap 2>build/join.stats; \
	    cat build/join-$$run.time; cmp build/mixed.pcap build/joined.pcap; \
	    timeout 120 $(TIME) -f 'mergecap %e %U %S %M' -o build/mergecap-$$run.time \
	      $(MERGECAP) -a -F pcap -w build/joined.pcap "$$dir"/*.pcap; \
	    cat build/mergecap-$$run.time; cmp build/mixed.pcap build/joined.pcap; \
	  done; \
	  jq -e '.inputs==128 and .packets==1015808' build/join.stats; \
	  timeout 120 build/segments/segments join "$$dir"/*.pcap 2>build/ordered.stats | \
	    $(INSPECT) /dev/stdin --tsv tcp.src_port,udp.dst_port --where 'tcp.dst_port=38082 || dns.id' >build/joined.tsv; \
	  test "$$(wc -l <build/joined.tsv)" = 327681; \
	  $(INSPECT) build/mixed.pcap --tsv tcp.src_port,udp.dst_port --where 'tcp.dst_port=38082 || dns.id' | cmp - build/joined.tsv

# Repeat the equal-time packet in each of three sorted fixtures, retaining
# the original section headers, earlier packets and later packets.
ORDERED := build/ordered
define repeat_tie
	head -c $(2) $(1) >$(ORDERED)/$(4)
	dd if=$(1) bs=1 skip=$(2) count=$(3) status=none >$(ORDERED)/record
	@for round in {1..15}; do \
	  cat $(ORDERED)/record $(ORDERED)/record >$(ORDERED)/next; mv $(ORDERED)/next $(ORDERED)/record; \
	done
	cat $(ORDERED)/record >>$(ORDERED)/$(4)
	tail -c +$$((1 + $(2) + $(3))) $(1) >>$(ORDERED)/$(4)
endef

.PHONY: ordered
ordered: programs
	$(MAKE) -f tools/segments/Makefile build
	mkdir -p $(ORDERED)
	$(call repeat_tie,tools/capture/selected.pcap,24,62,micro.pcap)
	$(call repeat_tie,tools/segments/fixtures/nano.pcap,72,48,nano.pcap)
	$(call repeat_tie,tools/segments/fixtures/clocks.pcapng,180,64,clocks.pcapng)
	@files=($(ORDERED)/{micro.pcap,nano.pcap,clocks.pcapng} tests/differential/links.pcapng); \
	  for run in {1..3}; do \
	    timeout 120 $(TIME) -f 'merge %e %U %S %M' -o $(ORDERED)/merge-$$run.time \
	      build/segments/segments merge "$${files[@]}" >$(ORDERED)/actual.pcapng 2>$(ORDERED)/map; \
	    cat $(ORDERED)/merge-$$run.time; \
	    timeout 120 $(TIME) -f 'mergecap %e %U %S %M' -o $(ORDERED)/reference-$$run.time \
	      $(MERGECAP) -I none -F pcapng -w $(ORDERED)/expected.pcapng "$${files[@]}"; \
	    cat $(ORDERED)/reference-$$run.time; \
	  done
	jq -es 'length==10 and .[9].inputs==4 and .[9].packets==98318' $(ORDERED)/map
	for name in expected actual; do \
	  timeout 120 $(TSHARK) -n -r $(ORDERED)/$$name.pcapng -T fields -e frame.interface_id -e frame.time_epoch -e frame.len -e frame.cap_len -e frame.encap_type >$(ORDERED)/$$name.tsv; \
	  timeout 120 $(TSHARK) -n -r $(ORDERED)/$$name.pcapng -x >$(ORDERED)/$$name.raw; \
	  $(INSPECT) $(ORDERED)/$$name.pcapng --tsv udp.src_port,udp.dst_port >$(ORDERED)/$$name.ports; \
	done
	test "$$(wc -l <$(ORDERED)/actual.tsv)" = 98318
	cmp $(ORDERED)/expected.tsv $(ORDERED)/actual.tsv
	cmp $(ORDERED)/expected.raw $(ORDERED)/actual.raw
	cmp $(ORDERED)/expected.ports $(ORDERED)/actual.ports

.PHONY: records
records: programs
	$(GENERATE) t </dev/null >build/bulk-tls.pcap
	ulimit -s 6144 && $(INSPECT) build/bulk-tls.pcap --follow 1 --full --tls >build/bulk-tls.jsonl
	timeout 30 $(TSHARK) -n -r build/bulk-tls.pcap -d tcp.port==443,tls -Y 'tls.record.length' -T fields -e frame.number -e tls.record.length | awk -F '\t' '{n=split($$2,v,","); for(i=1;i<=n;i++) print $$1 "\t" v[i]}' >build/bulk-tls.reference
	jq -r 'select(.kind=="tls") | [.end_packet,.payload] | @tsv' build/bulk-tls.jsonl >build/bulk-tls.actual
	ulimit -s 6144; $(INSPECT) build/bulk-tls.pcap --follow 1 --large --decode tls --tsv tls.record.length | tail -n+2 | diff -u build/bulk-tls.reference -
	# Insert a duplicate of packet 5 before packet 3. Record 32 now starts
	# in packet 4 but its last bytes belong to the earlier packet 3.
	{ head -c136 build/bulk-tls.pcap; dd if=build/bulk-tls.pcap bs=1 skip=32952 count=32760 status=none; tail -c+137 build/bulk-tls.pcap; } >build/repair.pcap
	timeout 10 $(EDITCAP) -F pcapng build/repair.pcap build/repair.pcapng
	$(INSPECT) build/repair.pcapng --follow 1 --large --decode tls --tsv tls.record.number,tls.record.start_packet --where 'tls.record.number in {31..33} && tcp.dst_port=443 && flow.first=1' | tail -n+2 | cmp - <(printf '4\t31\t4\n3\t32\t4\n3\t33\t3\n')
	for options in '' '--capacity 1024'; do \
	  $(INSPECT) build/repair.pcap --follow 1 --large --decode tls --values tls.record.length $$options | jq -es '.[0].first_packet==4 and .[0].last_packet==68 and .[0].packets==33 and .[0].rows==1024 and .[2].records==1024'; \
	done
	printf X | dd of=build/repair.pcap bs=1 seek=199 conv=notrunc status=none
	rc=0; $(INSPECT) build/repair.pcap --follow 1 --large --decode tls --tsv tls.record.length >build/refused-replay || rc=$$?; test "$$rc" = 9; test ! -s build/refused-replay
	# Earlier unrelated flows exhaust the global ranking table.
	$(GENERATE) f </dev/null >build/replay-flows.pcap
	{ head -c24 build/replay-flows.pcap; for pass in 1 2 3; do tail -c+81 build/replay-flows.pcap | head -c -56; done; tail -c+25 build/bulk-tls.pcap; } >build/late-tls.pcap
	$(INSPECT) build/late-tls.pcap --follow 24574 --large --decode tls --tsv flow.first,tcp.stream,tls.record.start_packet --where 'flow.first=24574 && tls.record.number=32' | tail -n+2 | cmp - <(printf '24578\t24574\t\t24576\n')
	$(INSPECT) build/late-tls.pcap --follow 24574 --large --decode tls --where 'tls.record.number=32' | jq -es 'length==2 and (.[0]|has("tcp.stream")|not) and .[1].selected==1 and .[1].records==1024'
	$(INSPECT) build/late-tls.pcap --follow 24574 --large --decode tls --where 'tcp.stream=0' | jq -es 'length==1 and .[0].selected==0'
	test "$$(wc -l <build/bulk-tls.reference)" = 1024
	diff -u build/bulk-tls.reference build/bulk-tls.actual
	ulimit -s 6144 && $(INSPECT) build/bulk-tls.pcap --decode tls 443 --tsv tls.record.length | tail -n+2 | diff -u build/bulk-tls.reference -
	ulimit -s 6144 && $(GENERATE) T </dev/null | $(INSPECT) /dev/stdin --decode tls 443 --where 'tls.record.number>=130816' | jq -es 'length==2 and .[0].packet==8193 and .[0]["tls.record.offset"]==133954560 and .[1].records==130816 and .[1].fin==2'

.PHONY: large-records
large-records: programs
	ulimit -s 6144 && $(GENERATE) g </dev/null | $(INSPECT) /dev/stdin --decode tls 443 --where 'tls.record.offset>=4303322112' | jq -es 'length==2 and .[0].packet==263169 and .[0]["tls.record.number"]==4202464 and .[1].records==4202464 and .[1].fin==2'

.PHONY: long-stream
long-stream: programs
	$(GENERATE) T </dev/null >build/long-stream.pcap
	ulimit -s 3072; timeout 120 $(TIME) -f 'inspect %e %U %S %M' build/inspect/inspect build/long-stream.pcap --follow 1 --large --raw-a >build/long-stream.bin
	test "$$(wc -c <build/long-stream.bin)" = 133955584
	timeout 120 $(TIME) -f 'tshark %e %U %S %M' $(TSHARK) -n -r build/long-stream.pcap -q -z follow,tcp,raw,0 | \
	  perl -ne 'print pack("H*",$$1) if /^([0-9a-f]+)$$/' | cmp - build/long-stream.bin

EDITCAP ?= editcap
.PHONY: long-sse
long-sse: programs
	$(GENERATE) s </dev/null >build/bulk-sse.pcap
	@dir=$$(mktemp -d build/bulk-sse.XXXXXXXX); \
	  timeout 30 $(TSHARK) -n -r build/bulk-sse.pcap -q --export-objects http,"$$dir"; \
	  perl -e 'print "id: retained\nretry: 17\n\n", ("event: tick\ndata: ".("x" x 236)."\n\n") x 32768, "event: t"' | cmp - "$$dir/events"; \
	  ulimit -s 6144; \
	  for arguments in '--decode sse 80' '--follow 1 --large --decode sse'; do \
	    $(INSPECT) build/bulk-sse.pcap $$arguments --tsv sse.data --where 'sse.data' | tail -n+2 | cut -f2 | cmp - <(sed -n 's/^data: //p' "$$dir/events"); \
	  done
	awk 'BEGIN {OFS="\t"; for(event=1;event<=32768;event++) print 5+2*int((event-1)/128),event,24+256*event,"tick","retained",236,17}' >build/bulk-sse.reference
	ulimit -s 6144; for arguments in '--decode sse 80' '--follow 1 --large --decode sse'; do \
	  $(INSPECT) build/bulk-sse.pcap $$arguments --tsv sse.number,sse.end_offset,sse.event,sse.id,sse.data_length,sse.retry_ms | tail -n+2 | cmp - build/bulk-sse.reference; \
	  $(INSPECT) build/bulk-sse.pcap $$arguments --where 'sse.id=retained && sse.event=tick && sse.number=32768' | jq -es \
	    'length==2 and .[0].packet==515 and .[1].ended==1 and .[1].discarded_tails==1 and .[1].selected==1 and .[1].events==32768 and .[1].data_bytes==7733248'; \
	done
	ulimit -s 6144; $(INSPECT) build/bulk-sse.pcap --decode sse 80 --interval 1 --sum sse.data_length --where 'sse.event=tick' | jq -es \
	  '.[-2].scanned==519 and .[-2].events==32768 and .[-2].packets==256 and .[-2].captured=="8398848" and .[-2].original=="8398848" and .[-1].selected==32768 and .[-2].measures[0].sum=="7733248" and all(.[:-2][]; .events==128*.packets and .events*236==(.measures[0].sum|tonumber))'
	ulimit -s 6144; $(INSPECT) build/bulk-sse.pcap --decode sse 80 --capture --where 'sse.number=32768' | \
	  cmp - <($(INSPECT) build/bulk-sse.pcap --capture --where 'frame.number=515')
	ulimit -s 6144; $(INSPECT) build/bulk-sse.pcap --decode sse 80 --capture-flows --where 'sse.number=32768' | cmp - build/bulk-sse.pcap
	# Mutate a private copy only after replay begins. The blocked pipe keeps
	# the last chunk unread. Require a verified prefix and an explicit error.
	@dir=$$(mktemp -d build/flow-change.XXXXXXXX); \
	  capture="$$dir/changing.pcap"; cp build/bulk-sse.pcap "$$capture"; \
	  length=$$(stat -c%s "$$capture"); last=$$(tail -c1 "$$capture" | od -An -tu1); \
	  set +e; $(INSPECT) "$$capture" --tcp --capture-flows --where 'frame.number=1' 2>"$$dir/errors" | { \
	    head -c24 >"$$dir/header"; \
	    if ((last)); then printf '\000'; else printf '\001'; fi | dd of="$$capture" bs=1 seek=$$((length-1)) conv=notrunc status=none; \
	    cat >"$$dir/tail"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/errors"; \
	  test $$(stat -c%s "$$capture") = "$$length"; \
	  prefix=$$((24+$$(stat -c%s "$$dir/tail"))); test "$$prefix" -gt 24; test "$$prefix" -lt "$$length"; \
	  cat "$$dir/header" "$$dir/tail" | cmp -n "$$prefix" - build/bulk-sse.pcap; \
	  rm "$$dir/"{changing.pcap,errors,header,tail}; rmdir "$$dir"

.PHONY: long-http
long-http: programs
	$(GENERATE) h </dev/null >build/bulk-http.pcap
	timeout 30 $(TSHARK) -n -r build/bulk-http.pcap -d tcp.port==80,http -Y http -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http.request_in -e http.content_length >build/bulk-http.reference
	test "$$(wc -l <build/bulk-http.reference)" = 4
	ulimit -s 4096; $(INSPECT) build/bulk-http.pcap --follow 1 --large --decode http --tsv tcp.stream,http.request.method,http.response.code,http.request_in,http.content_length | tail -n+2 | diff -u build/bulk-http.reference -
	$(INSPECT) build/bulk-http.pcap --follow 1 --large --decode http --where 'flow.first=1 && flow.reverse=true && http.body_length>2097152 && http.chunked=true' | jq -es 'length==2 and .[0].packet==263 and .[0]["http.request_in"]==133 and .[0]["http.body_length"]==2097157 and .[1].requests==2 and .[1].responses==2 and .[1].fin==2'
	ulimit -s 4096; $(INSPECT) build/bulk-http.pcap --decode http 80 --tsv tcp.stream,http.request.method,http.response.code,http.request_in,http.content_length | tail -n+2 | diff -u build/bulk-http.reference -
	ulimit -s 4096; $(INSPECT) build/bulk-http.pcap --decode web 80 --transfers --tsv web.response.body_length,web.response.headers_in,web.transfer_time_ticks | tail -n+2 | cmp - <(printf '131\t2097152\t4\t128\n263\t2097157\t134\t130\n')
	# Both pairs use explicit framing. All payload carriers qualify.
	ulimit -s 4096; $(INSPECT) build/bulk-http.pcap --decode http 80 --capture-exchanges --where http.request | \
	  cmp - <($(INSPECT) build/bulk-http.pcap --capture --where tcp.payload)
	$(GENERATE) H </dev/null >build/pipeline.pcap
	# The 103 and the first final response share a packet. The second
	# request shares its packet, but its response also needs the FIN.
	ulimit -s 6144; for predicate in 'http.response.interim=true' 'http.request.method=HEAD' 'http.response.code=200'; do \
	  $(INSPECT) build/pipeline.pcap --decode http 80 --capture-exchanges --where "$$predicate" | \
	    cmp - <($(INSPECT) build/pipeline.pcap --capture --where 'frame.number in {3,4}'); \
	done
	ulimit -s 6144; for predicate in 'http.host=b.test' 'http.response.code=201' 'http.request_number=2' 'http.request_in=3'; do \
	  $(INSPECT) build/pipeline.pcap --decode http 80 --capture-exchanges --where "$$predicate" | \
	    cmp - <($(INSPECT) build/pipeline.pcap --capture --where 'frame.number in {3,4,6}'); \
	done
	$(INSPECT) build/pipeline.pcap --follow 1 --large --decode http --tsv http.host,http.request.uri.path,http.request.method,http.body_length,http.response.code,http.response.request_method,http.request_in,http.request_number | tail -n+2 | cmp - <(printf '3\ta.test\t/length\tHEAD\t0\t\t\t\t1\n3\tb.test\t/store\tPUT\t2\t\t\t\t2\n4\t\t\t\t0\t103\tHEAD\t3\t1\n4\t\t\t\t0\t200\tHEAD\t3\t1\n6\t\t\t\t5\t201\tPUT\t3\t2\n')
	$(INSPECT) build/pipeline.pcap --follow 1 --large --decode http --values tcp.stream | jq -es '.[0].rows==5 and .[0].packets==3 and .[0].last_packet==6 and .[2].requests==2 and .[2].responses==3'
	ulimit -s 4096; $(INSPECT) build/pipeline.pcap --follow 1 --large --decode http --latency | jq -es 'length==4 and .[2].samples==2 and .[2].excluded==3 and .[3].responses==3'
	$(INSPECT) build/pipeline.pcap --follow 1 --large --decode http --where 'http.host=b.test && http.request.uri.path=/store' | jq -es 'length==2 and .[0]["http.request.method"]=="PUT" and (tostring|contains("secret")|not) and (.[0]|has("http.host")|not)'
	ulimit -s 3072; $(INSPECT) build/bulk-http.pcap --follow 1 --large --objects | jq -es \
	  'map([.number,.status,.length,.parts,.chunked])==[[1,200,2097152,1,false],[2,200,2097157,2,true]]'
	@dir=$$(mktemp -d build/bulk-http.XXXXXXXX); \
	  timeout 30 $(TSHARK) -n -r build/bulk-http.pcap -q --export-objects http,"$$dir"; \
	  timeout 30 $(EDITCAP) -F pcapng build/bulk-http.pcap "$$dir/all.pcapng"; \
	  ulimit -s 3072; \
	  for file in build/bulk-http.pcap "$$dir/all.pcapng"; do \
	    $(INSPECT) "$$file" --follow 1 --large --object 1 | cmp - "$$dir/fixed"; \
	    $(INSPECT) "$$file" --follow 1 --large --object 2 | cmp - "$$dir/chunked"; \
	    $(INSPECT) "$$file" --decode web 80 --object --where 'web.exchange_id=1' | cmp - "$$dir/fixed"; \
	    $(INSPECT) "$$file" --decode web 80 --object --where 'web.response.body_length>2097152' | cmp - "$$dir/chunked"; \
	  done
	# Pause the pipe after the first verified bytes. Change a late
	# payload byte before its chunk can be loaded for output.
	@dir=$$(mktemp -d build/body-change.XXXXXXXX); \
	  capture="$$dir/input"; cp build/bulk-http.pcap "$$capture"; \
	  offset=$$(($$(stat -c%s "$$capture")-184)); \
	  original=$$(od -An -tu1 -j"$$offset" -N1 "$$capture"); \
	  set +e; $(INSPECT) "$$capture" --decode web 80 --object --where 'web.exchange_id=2' 2>"$$dir/errors" | { \
	    head -c1024 >"$$dir/prefix"; \
	    if ((original)); then printf '\000'; else printf '\001'; fi | dd of="$$capture" bs=1 seek="$$offset" conv=notrunc status=none; \
	    cat >>"$$dir/prefix"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/errors"; \
	  length=$$(stat -c%s "$$dir/prefix"); test "$$length" -gt 1024; test "$$length" -lt 2097157; \
	  $(INSPECT) build/bulk-http.pcap --follow 1 --large --object 2 >"$$dir/control"; \
	  cmp -n "$$length" "$$dir/prefix" "$$dir/control"; \
	  rm "$$dir/"{input,prefix,errors,control}; rmdir "$$dir"
	# The last response ends 3 empty TCP records (3 * 56 bytes) before
	# EOF. Corrupt its last CRLF and try exporting the earlier object.
	cp build/bulk-http.pcap build/late-framing.pcap
	printf X | dd of=build/late-framing.pcap bs=1 seek=$$(($$(wc -c <build/late-framing.pcap)-169)) conv=notrunc status=none
	status=0; $(INSPECT) build/late-framing.pcap --follow 1 --large --object 1 >build/refused-http || status=$$?; test $$status = 10; test ! -s build/refused-http
	status=0; $(INSPECT) build/late-framing.pcap --decode web 80 --object --where 'web.exchange_id=1' >build/refused-http || status=$$?; test $$status = 10; test ! -s build/refused-http
	status=0; $(INSPECT) build/late-framing.pcap --follow 1 --large --decode http --tsv http.host >build/refused-http || status=$$?; test $$status = 10; test ! -s build/refused-http
	timeout 30 $(EDITCAP) -F pcapng build/bulk-http.pcap build/late-gap.pcapng 245
	status=0; $(INSPECT) build/late-gap.pcapng --follow 1 --large --object 1 >build/refused-http || status=$$?; test $$status = 9; test ! -s build/refused-http
	status=0; $(INSPECT) build/late-gap.pcapng --decode web 80 --object --where 'web.exchange_id=1' >build/refused-http || status=$$?; test $$status = 9; test ! -s build/refused-http

# The 61-byte third PCAP record starts at byte 136 and carries 5 TCP
# payload bytes. Require exact acceptance at the range bound.
.PHONY: stream-capacity
stream-capacity: programs
	dd if=tools/inspect/fixtures/export.pcap of=build/repeated-record bs=1 skip=136 count=61 status=none
	cp build/repeated-record build/records
	for pass in {1..20}; do cat build/records build/records >build/doubled-records; mv build/doubled-records build/records; done
	{ head -c136 tools/inspect/fixtures/export.pcap; cat build/records; tail -c+198 tools/inspect/fixtures/export.pcap; } >build/repeated.pcap
	$(INSPECT) build/repeated.pcap --follow 1 --large --raw-a | cmp - <(printf '\000\377AB\n')
	cat build/repeated-record >>build/repeated.pcap
	status=0; $(INSPECT) build/repeated.pcap --follow 1 --large --raw-a >build/refused-stream || status=$$?; test $$status = 4
	test ! -s build/refused-stream

# Exercise a full index and an omitted value without a staging file for the million rows.
.PHONY: capacity
capacity: programs
	$(GENERATE) f </dev/null >build/benchmarks/capture/ports.pcap
	ulimit -s 6144 && $(INSPECT) build/benchmarks/capture/ports.pcap --values tcp.src_port --capacity 4097 >build/benchmarks/capture/ports.jsonl
	jq -es 'length==4098 and .[0].value=="49153" and .[0].last_packet==8193 and .[4095].occurrences==2 and .[4096].occurrences==1 and .[-1].retained==4097 and .[-1].omitted_occurrences==0' build/benchmarks/capture/ports.jsonl
	rc=0; $(INSPECT) build/benchmarks/capture/ports.pcap --values tcp.src_port --capacity 4096 >build/benchmarks/capture/limit.jsonl 2>/dev/null || rc=$$?; test $$rc = 4
	jq -es 'length==4097 and .[0].last_packet==8193 and .[4095].last_packet==4098 and .[-1].retained==4096 and .[-1].omitted_occurrences==1' build/benchmarks/capture/limit.jsonl
	ulimit -s 6144; \
	{ head -c24 build/benchmarks/capture/ports.pcap; for n in {1..128}; do tail -c+25 build/benchmarks/capture/ports.pcap; done; } | \
	$(INSPECT) /dev/stdin --values frame.number --capacity 1048576 --where 'frame.number<=1048576' | \
	awk -F'"' 'NR<=1048576 && ($$4!="kind" || $$6!="field_value" || $$14+0!=NR){bad=1} NR==1048577 && /"retained":1048576,"omitted_occurrences":0,"saturated":false/{summary=1} END{if (bad || !summary || NR!=1048577)exit 1}'

# Compare event extraction on a 128 MiB capture. Exclude generation and
# output normalization from both time/RSS measurements.
.PHONY: replay
replay: programs
	$(GENERATE) T </dev/null >build/replay-long.pcap
	ulimit -s 6144; timeout 120 $(TIME) -f 'inspect %e %U %S %M' build/inspect/inspect build/replay-long.pcap --follow 1 --large --decode tls --tsv tcp.stream,tls.record.length --where 'flow.first=1 && tcp.stream=0 && tls.record.length' >build/replay-long.tsv
	timeout 120 $(TIME) -f 'tshark %e %U %S %M' $(TSHARK) -n -r build/replay-long.pcap -d tcp.port==443,tls -Y 'tcp.stream==0 && tls.record.length' -T fields -e frame.number -e tcp.stream -e tls.record.length >build/replay-long.raw
	awk -F '\t' '{count=split($$3,sizes,",");for(record=1;record<=count;record++)print $$1"\t"$$2"\t"sizes[record]}' build/replay-long.raw >build/replay-long.reference
	test "$$(wc -l <build/replay-long.reference)" = 130816
	tail -n+2 build/replay-long.tsv | cmp - build/replay-long.reference

include tests/benchmarks/capture/conversations.mk
include tests/benchmarks/capture/tcp-analysis.mk

# Identify the same frames using independent checksum verification.
.PHONY: expert
expert: mixed-input
	ulimit -s 3072; timeout 240 $(TIME) -f '%e %U %S %M' -o build/inspect-expert.time build/inspect/inspect build/mixed.pcap --tsv expert.checksum --where 'expert.checksum>0' </dev/null >build/inspect-expert.tsv
	timeout 240 $(TIME) -f '%e %U %S %M' -o build/tshark-expert.time $(TSHARK) -n -M 31744 -r build/mixed.pcap -o ip.check_checksum:TRUE -o tcp.check_checksum:TRUE -o udp.check_checksum:TRUE -Y '_ws.expert && (ip.checksum.status==0 || tcp.checksum.status==0 || udp.checksum.status==0 || icmp.checksum.status==0)' -T fields -e frame.number -e ip.checksum.status -e udp.checksum.status -e tcp.checksum.status -e icmp.checksum.status >build/tshark-expert.tsv 2>build/expert-resets.log
	awk -F '\t' '{if ($$1<previous) offset+=31744;previous=$$1;count=0; for (column=2;column<=5;column++) if ($$column=="0") count++;print ($$1+offset) "\t" count}' build/tshark-expert.tsv | cmp - <(tail -n+2 build/inspect-expert.tsv)
	awk 'NR>1 {bad+=$$2} END {print NR-1,bad;exit (NR!=98305 || bad!=131072)}' build/inspect-expert.tsv
	cat build/{inspect,tshark}-expert.time
include tests/benchmarks/capture/merge.mk

# Measure headless indexed `--session` + persistent `OMGIDX01` cold-build vs warm-reload
# throughput, latency, O(1) random access, De Morgan bitmask pre-filtering, and peak RSS
# across both a 1,048,576-packet capture and a >4 GiB (65,537 x 64 KiB) capture.
SESSION_MEASURE = python3 -c 'import resource, subprocess, sys, time; label, out = sys.argv[1], sys.argv[2]; t0 = time.perf_counter(); subprocess.run(sys.argv[3:], check=True); dt = time.perf_counter() - t0; ru = resource.getrusage(resource.RUSAGE_CHILDREN); open(out, "w").write(f"{label} elapsed={dt:.4f}s user={ru.ru_utime:.4f}s sys={ru.ru_stime:.4f}s maxrss={ru.ru_maxrss}KiB\n")'
.PHONY: session-bench
session-bench: programs
	@echo "=== 1. Generating 1,048,576-packet seekable PCAP ==="
	$(GENERATE) f </dev/null >build/benchmarks/capture/sbench_base.pcap
	{ head -c24 build/benchmarks/capture/sbench_base.pcap; for n in {1..128}; do tail -c+25 build/benchmarks/capture/sbench_base.pcap; done; } >build/benchmarks/capture/sbench_1m.pcap
	rm -f build/benchmarks/capture/sbench_1m.idx
	@echo "=== 1a. 1,048,704-packet --session COLD index build + O(1) random access + bitmask-skip query ==="
	ulimit -s 3072; printf 'packet 1\npacket 524288\npacket 1048704\nquery dns\ntimeline 0 9999999999 --limit 5\nquit\n' \
	  | timeout 120 $(SESSION_MEASURE) 1M_cold build/benchmarks/capture/sbench_1m_cold.time \
	    build/inspect/inspect build/benchmarks/capture/sbench_1m.pcap --session --capacity 1048704 --index-file build/benchmarks/capture/sbench_1m.idx \
	  >build/benchmarks/capture/sbench_1m_cold.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==1048704 and .packets==1048704 and .index_source=="built"' build/benchmarks/capture/sbench_1m_cold.jsonl >/dev/null
	jq -e 'select(.kind=="query_done") | .scanned==1048704 and .inspected==0 and .skipped==1048704 and .matched==0' build/benchmarks/capture/sbench_1m_cold.jsonl >/dev/null
	@echo "=== 1b. 1,048,704-packet --session WARM OMGIDX01 reload + identical queries ==="
	ulimit -s 3072; printf 'packet 1\npacket 524288\npacket 1048704\nquery dns\ntimeline 0 9999999999 --limit 5\nquit\n' \
	  | timeout 120 $(SESSION_MEASURE) 1M_warm build/benchmarks/capture/sbench_1m_warm.time \
	    build/inspect/inspect build/benchmarks/capture/sbench_1m.pcap --session --capacity 1048704 --index-file build/benchmarks/capture/sbench_1m.idx \
	  >build/benchmarks/capture/sbench_1m_warm.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==1048704 and .packets==1048704 and .index_source=="loaded"' build/benchmarks/capture/sbench_1m_warm.jsonl >/dev/null
	tail -n +2 build/benchmarks/capture/sbench_1m_cold.jsonl | cmp - <(tail -n +2 build/benchmarks/capture/sbench_1m_warm.jsonl)
	cat build/benchmarks/capture/sbench_1m_cold.time build/benchmarks/capture/sbench_1m_warm.time
	rm -f build/benchmarks/capture/sbench_base.pcap build/benchmarks/capture/sbench_1m.pcap build/benchmarks/capture/sbench_1m.idx
	@echo "=== 2. Generating >4 GiB (65,537 x 64 KiB) seekable PCAP ==="
	$(GENERATE) P </dev/null >build/benchmarks/capture/sbench_4g.pcap
	test "$$(stat -c %s build/benchmarks/capture/sbench_4g.pcap)" -gt 4294967296
	rm -f build/benchmarks/capture/sbench_4g.idx
	@echo "=== 2a. >4 GiB --session COLD index build + O(1) packet 65537 past 4 GiB offset ==="
	ulimit -s 3072; printf 'packet 65537\nquery eth.type=34997\nquit\n' \
	  | timeout 180 $(SESSION_MEASURE) 4GiB_cold build/benchmarks/capture/sbench_4g_cold.time \
	    build/inspect/inspect build/benchmarks/capture/sbench_4g.pcap --session --capacity 65537 --index-file build/benchmarks/capture/sbench_4g.idx \
	  >build/benchmarks/capture/sbench_4g_cold.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==65537 and .packets==65537 and .index_source=="built"' build/benchmarks/capture/sbench_4g_cold.jsonl >/dev/null
	jq -e 'select(.kind=="query_done") | .matched==1 and .emitted==1' build/benchmarks/capture/sbench_4g_cold.jsonl >/dev/null
	@echo "=== 2b. >4 GiB --session WARM OMGIDX01 reload + O(1) packet 65537 past 4 GiB offset ==="
	ulimit -s 3072; printf 'packet 65537\nquery eth.type=34997\nquit\n' \
	  | timeout 120 $(SESSION_MEASURE) 4GiB_warm build/benchmarks/capture/sbench_4g_warm.time \
	    build/inspect/inspect build/benchmarks/capture/sbench_4g.pcap --session --capacity 65537 --index-file build/benchmarks/capture/sbench_4g.idx \
	  >build/benchmarks/capture/sbench_4g_warm.jsonl
	jq -e 'select(.kind=="session_ready") | .indexed==65537 and .packets==65537 and .index_source=="loaded"' build/benchmarks/capture/sbench_4g_warm.jsonl >/dev/null
	tail -n +2 build/benchmarks/capture/sbench_4g_cold.jsonl | cmp - <(tail -n +2 build/benchmarks/capture/sbench_4g_warm.jsonl)
	cat build/benchmarks/capture/sbench_4g_cold.time build/benchmarks/capture/sbench_4g_warm.time
	rm -f build/benchmarks/capture/sbench_4g.pcap build/benchmarks/capture/sbench_4g.idx
