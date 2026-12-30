# Run after make inspect. Use protobuf's own text reader for every row.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
PROTOC ?= protoc
TSHARK ?= tshark
D := build/tcp-schema
TYPE := cathedral.network.tcp.v1.Report
DECODE := timeout 60 $(PROTOC) -Itools/inspect --decode=$(TYPE) tcp.proto
INSPECT := timeout 60 build/inspect/inspect

.PHONY: check
check:
	mkdir -p $(D)
	ulimit -s 3072
	for name in stalled window; do gzip -dc tests/differential/$$name.pcap.gz >$(D)/$$name.pcap; done
	for capture in $(D)/{stalled,window}.pcap tests/differential/joins.pcap tools/inspect/fixtures/tcp.pcap tests/replay/dns.pcap; do
	  $(INSPECT) /dev/stdin --tcp --protobuf <"$$capture" >$(D)/report.pb
	  $(DECODE) <$(D)/report.pb >$(D)/decoded
	  $(PROTOC) -Itools/inspect --encode=$(TYPE) tcp.proto <$(D)/decoded | cmp - $(D)/report.pb
	  $(INSPECT) "$$capture" --tcp | jq -r '
	    if .kind=="tcp_analysis" then [.packet,."tcp.stream",."flow.first",."flow.reverse",(."tcp.analysis.acks_frame"//0),(."tcp.analysis.ack_rtt_ticks"//"0"),(."tcp.analysis.repeated_bytes"//"0"),(."tcp.analysis.zero_window_start"//0),(."tcp.analysis.zero_window_time_ticks"//"0")]
	    else ["summary",.selected,.untracked,.segments,.acknowledged,.timed_acks,.stalls,.reopened] end | @tsv' >$(D)/json.tsv
	  awk 'BEGIN {OFS="\t"}
	    /^  packet:/ {packet=$$2}
	    /^  stream:/ {stream=$$2}
	    /^  first:/ {first=$$2}
	    /^  reverse:/ {reverse=($$2=="true")}
	    /^    ack_packet:/ {ack=$$2}
	    /^    delta_ticks:/ {rtt=$$2}
	    /^    repeated:/ {repeated=$$2}
	    /^    start_frame:/ {start=$$2}
	    /^    ticks:/ {print packet,stream,first,reverse,ack,rtt,repeated,start,$$2}
	    /^summary / {summary++}
	    /^  version:/ {version=$$2}
	    /^  (selected|untracked):/ || /^    (records|acked|measured|stalls|reopened):/ {total[$$1]=$$2}
	    END {if(summary!=1 || version!=1) exit 1; print "summary",total["selected:"],total["untracked:"],total["records:"],total["acked:"],total["measured:"],total["stalls:"],total["reopened:"]}' $(D)/decoded | diff -u $(D)/json.tsv -
	done
	awk -f tests/differential/repeats.awk tests/differential/tcp-feedback.hex >$(D)/repeats.hex
	text2pcap -q -l 101 $(D)/repeats.hex $(D)/repeats.pcapng
	$(INSPECT) $(D)/repeats.pcapng --tcp --protobuf --where tcp.analysis.retransmission >$(D)/repeats.pb
	$(DECODE) <$(D)/repeats.pb >$(D)/repeats
	$(PROTOC) -Itools/inspect --encode=$(TYPE) tcp.proto <$(D)/repeats | cmp - $(D)/repeats.pb
	awk '/^  packet:/ {packet=$$2} /^    kind:/ {kind=$$2} /^    peer_frame:/ {peer=$$2} /^    duplicates:/ {print packet,kind,peer,$$2}' $(D)/repeats | cmp - <(printf '9 REPEAT_FAST 8 2\n11 REPEAT_SPURIOUS 10 0\n13 REPEAT_OBSERVED 10 0\n')
	$(INSPECT) $(D)/repeats.pcapng --tcp --expert --protobuf >$(D)/expert.pb
	$(DECODE) <$(D)/expert.pb >$(D)/expert
	$(PROTOC) -Itools/inspect --encode=$(TYPE) tcp.proto <$(D)/expert | cmp - $(D)/expert.pb
	awk '/^  packet:/ {packet=$$2} /^    code:/ {code=$$2} /^    severity:/ {print packet,code,$$2}' $(D)/expert | cmp - <(printf '%s\n' \
	  '7 CODE_DUPLICATE_ACK SEVERITY_NOTE' '8 CODE_DUPLICATE_ACK SEVERITY_NOTE' '9 CODE_FAST_RETRANSMISSION SEVERITY_WARNING' \
	  '10 CODE_DUPLICATE_SACK SEVERITY_NOTE' '11 CODE_SPURIOUS_RETRANSMISSION SEVERITY_WARNING' '13 CODE_RETRANSMISSION SEVERITY_WARNING' \
	  '14 CODE_DUPLICATE_ACK SEVERITY_NOTE' '14 CODE_DUPLICATE_SACK SEVERITY_NOTE')
	for line in '  selected: 7' '    matching: 15' '    notes: 5' '    warnings: 3' '    omitted: 0'; do grep -Fxq "$$line" $(D)/expert; done
	$(INSPECT) $(D)/repeats.pcapng --tcp --expert --protobuf --where 'frame.number<=6' | $(DECODE) >$(D)/quiet
	grep -x '  selected: 0' $(D)/quiet
	grep -x '    matching: 6' $(D)/quiet
	# Preserve a wrapped zero ACK, its exact request and the independent
	# capture delay. No application payload appears in these observations.
	for family in 4 6; do
	  capture=tests/tcp_linux/idle-$$family.pcap
	  match='tcp.analysis.keep_alive || tcp.analysis.keep_alive_ack'
	  $(INSPECT) "$$capture" --tcp --expert --protobuf --where "$$match" >$(D)/idle.pb
	  $(DECODE) <$(D)/idle.pb >$(D)/idle
	  $(PROTOC) -Itools/inspect --encode=$(TYPE) tcp.proto <$(D)/idle | cmp - $(D)/idle.pb
	  $(INSPECT) "$$capture" --tcp --expert --where "$$match" | jq -r '
	    select(.kind=="tcp_expert") |
	    [.packet, .findings[0].name, ."tcp.analysis.keep_alive_candidates", (."tcp.analysis.keep_alive_frame"//0), (."tcp.analysis.keep_alive_delay_ticks"//0)] | @tsv' >$(D)/idle.tsv
	  awk 'BEGIN {OFS="\t"}
	    /^  packet:/ {packet=$$2}
	    /^    keep_alive_candidates:/ {count=$$2}
	    /^    keep_alive_frame:/ {frame=$$2}
	    /^    keep_alive_delay / {delay=1}
	    /^      ticks:/ && delay {ticks=$$2; delay=0}
	    /^    code:/ {
	      if ($$2=="CODE_KEEP_ALIVE") {name="tcp.keep_alive"; probes++}
	      else if ($$2=="CODE_KEEP_ALIVE_ACK") {name="tcp.keep_alive_ack"; replies++}
	      else exit 1
	      print packet,name,count,frame,ticks
	    }
	    END {if(probes!=8 || replies!=8) exit 1}' $(D)/idle | diff -u $(D)/idle.tsv -
	done
	# Raw segment sequence numbers, acknowledgment fields and lengths.
	$(INSPECT) $(D)/stalled.pcap --tcp --protobuf | $(DECODE) >$(D)/stalled
	$(TSHARK) -n -r $(D)/stalled.pcap -Y tcp -T fields -e frame.number -e tcp.seq_raw -e tcp.ack_raw -e tcp.window_size_value -e tcp.len >$(D)/reference
	test "$$(wc -l <$(D)/reference)" = 169
	awk 'BEGIN {OFS="\t"} /^  packet:/ {packet=$$2} /^    sequence:/ {seq=$$2} /^    acknowledgment:/ {ack=$$2} /^    window:/ {size=$$2} /^    declared_payload:/ {print packet,seq,ack,size,$$2}' $(D)/stalled | diff -u $(D)/reference -
	$(INSPECT) $(D)/stalled.pcap --decode tcp 44058 --protobuf --flows 1 --where tcp.analysis.zero_window_reopened | $(DECODE) >$(D)/selected
	for line in '  packet: 74' '  port: 44058' '    position: POSITION_CONTROL' '    progress: PROGRESS_REPEATED' '    time: TIME_NONE' '    start_frame: 70' '    ticks: 1312004' '  selected: 1' '    records: 169'; do grep -Fxq "$$line" $(D)/selected; done
	# Flow pressure retains an explicit partial count. A torn read never
	# appends a summary, even when a full batch was already flushed.
	status=0
	$(INSPECT) tests/differential/joins.pcap --tcp --protobuf --flows 1 >$(D)/partial 2>/dev/null || status=$$?
	test $$status = 4
	$(DECODE) <$(D)/partial | grep -x '  untracked: 9'
	head -c-1 $(D)/stalled.pcap >$(D)/cut
	status=0
	$(INSPECT) $(D)/cut --tcp --protobuf >$(D)/partial 2>/dev/null || status=$$?
	test $$status = 5
	test -s $(D)/partial
	$(DECODE) <$(D)/partial >$(D)/prefix
	if grep -q '^summary ' $(D)/prefix; then exit 1; fi
	for options in '--tcp --expert --tsv tcp.stream' '--decode tls 443 --expert --protobuf' '--tcp --protobuf --expert' '--decode tls 443 --protobuf' '--tcp --protobuf --tsv tcp.stream' '--tcp --protobuf --where http.time'; do
	  status=0
	  $(INSPECT) $(D)/stalled.pcap $$options >$(D)/bad 2>/dev/null || status=$$?
	  test $$status = 2
	  test ! -s $(D)/bad
	done

# Requires the benchmark generator from tests/benchmarks/capture/Makefile programs.
TIME ?= /usr/bin/time
.PHONY: scale
scale:
	mkdir -p $(D)
	timeout 120 build/benchmarks/capture/capture_bench F </dev/null >$(D)/flows.pcap
	ulimit -s 3072
	$(TIME) -f '%e %U %S %M' -o $(D)/measurement timeout 180 build/inspect/inspect $(D)/flows.pcap --tcp --protobuf --flows 131072 --where tcp.analysis.acks_frame >$(D)/acks.pb
	timeout 180 $(TSHARK) -n -r $(D)/flows.pcap -Y tcp.analysis.acks_frame -T fields -e frame.number -e tcp.stream -e tcp.analysis.acks_frame >$(D)/links
	test "$$(wc -l <$(D)/links)" = 131072
	timeout 180 $(PROTOC) -Itools/inspect --decode=$(TYPE) tcp.proto <$(D)/acks.pb | awk 'BEGIN {OFS="\t"}
	  /^  packet:/ {packet=$$2}
	  /^  stream:/ {stream=$$2}
	  /^    ack_packet:/ {print packet,stream,$$2}
	  /^    time: TIME_MEASURED$$/ {measured++}
	  /^  selected:/ {selected=$$2}
	  /^  untracked:/ {untracked=$$2}
	  /^    records:/ {records=$$2}
	  END {exit !(records==262144 && selected==131072 && measured==selected && untracked=="0")}' | cmp - $(D)/links
	wc -c $(D)/acks.pb
	cat $(D)/measurement
