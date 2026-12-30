# Controlled local benchmark. Capture program, system time and TShark
# versions alongside the results when reporting performance.
.PHONY: conversations million-flows
conversations: COUNT = 131072
conversations: FIXTURE = F
million-flows: COUNT = 1048576
million-flows: FIXTURE = M
conversations million-flows: programs
	$(GENERATE) $(FIXTURE) </dev/null >build/distinct.pcap
	ulimit -s 4096 && $(TIME) -f 'inspect %e s %M KiB' $(INSPECT) build/distinct.pcap --conversations --capacity $(COUNT) --where 'flow.reverse=true' >build/distinct.jsonl
	tail -1 build/distinct.jsonl | jq -e '.kind=="summary" and .limited_packets==0 and .skipped_packets==0 and .conversations==$(COUNT) and .matched_packets==$(COUNT)'
	$(TIME) -f 'tshark %e s %M KiB' timeout 240 $(TSHARK) -n -r build/distinct.pcap -Y 'tcp.flags.ack==1' -T fields -e tcp.stream -e frame.number -e tcp.dstport >build/distinct.tshark
	test "$$(wc -l <build/distinct.tshark)" = $(COUNT)
	jq -r 'select(.kind=="conversation") | if .a.packets==1 and .b.packets==1 and .last==.first_match and .first==.stream+1 and .tcp.opening=="syn_ack" then [.stream,.last,.a.port]|@tsv else error("invalid conversation") end' build/distinct.jsonl | tac | cmp - build/distinct.tshark

	ulimit -s 4096 && $(TIME) -f 'inspect projection %e s %M KiB' $(INSPECT) /dev/stdin --tsv tcp.stream,tcp.dst_port --flows $(COUNT) --where 'flow.reverse=true' <build/distinct.pcap >build/distinct.tsv
	tail -n+2 build/distinct.tsv | awk -F '\t' 'BEGIN {OFS="\t"} {print $$2,$$1,$$3}' | cmp - build/distinct.tshark

# Use the same fixture for a projection, a histogram, a capture subset and
# an endpoint report. Original stream IDs must survive packet selection.
.PHONY: flow-options
check: flow-options
flow-options: programs
	$(GENERATE) C </dev/null >build/original.pcap
	ulimit -s 4096 && $(INSPECT) /dev/stdin --tsv tcp.stream,flow.first --flows 8192 --where 'tcp.stream=8191' <build/original.pcap | cmp - <(printf 'packet\ttcp.stream\tflow.first\n8192\t8191\t8192\n8193\t8191\t8192\n')
	$(INSPECT) build/original.pcap --values tcp.stream --capacity 8192 --flows 8192 --where 'flow.reverse=true' | tail -1 | jq -e '.retained==8192 and .omitted_occurrences==0 and .rows==8192'
	$(INSPECT) build/original.pcap --capture --flows 8192 --where 'tcp.stream=8191' | cmp - <($(INSPECT) build/original.pcap --capture --where 'frame.number in {8192..8193}')
	$(INSPECT) build/original.pcap --endpoints --flows 8192 --where 'tcp.stream=8191' | tail -1 | jq -e '.conversations==1 and .endpoints==2 and .limited_packets==0'
	$(INSPECT) build/original.pcap --flows 8192 --where 'flow.first=8192 && flow.reverse=true' | jq -se 'length==1 and .[0].packet==8193'
	status=0; $(INSPECT) build/original.pcap --flows 8191 --where '!tcp.stream' >build/negated.jsonl 2>build/negated.stderr || status=$$?; test $$status = 4
	test ! -s build/negated.jsonl && grep -Fq 'flow filter table full' build/negated.stderr
	status=0; $(INSPECT) build/original.pcap --tsv tcp.stream --flows 8191 >build/limited.tsv 2>build/limited.stderr || status=$$?; test $$status = 4
	test "$$(wc -l <build/limited.tsv)" = 16383
	for options in '--tsv tcp.stream --flows' '--tsv tcp.stream --flows -1' '--flows 1' '--flows 0 --where flow.first' \
	    '--flows 1048577 --where flow.first' '--flows 1 --flows 2' '--decode tls 443 --flows -1 --where flow.first' \
	    '--tsv tcp.stream --flows 2 --capacity 2' '--conversations --flows 2' '--metadata --flows 2' '--joins --flows 2'; do \
	    status=0; $(INSPECT) build/missing.pcap $$options >build/refused.tsv 2>/dev/null || status=$$?; test $$status = 2; test ! -s build/refused.tsv; \
	done
	status=0; (ulimit -v 131072 && $(INSPECT) build/original.pcap --values tcp.stream --capacity 8192 --flows 1048576) >build/flow-memory.out 2>build/flow-memory.err || status=$$?; test $$status = 4
	test ! -s build/flow-memory.out && grep -Fq 'cannot allocate conversation index' build/flow-memory.err

# No packets leave the generator. Compare both directions for every
# address and TCP port. Keep normalization outside the timed commands.
.PHONY: endpoints million-endpoints endpoint-options
endpoints: COUNT = 8192
endpoints: FIXTURE = C
million-endpoints: COUNT = 1048576
million-endpoints: FIXTURE = M
endpoints million-endpoints: programs
	$(GENERATE) $(FIXTURE) </dev/null >build/endpoint.pcap
	ulimit -s 4096 && $(TIME) -f 'inspect endpoints %e s %M KiB' $(INSPECT) /dev/stdin --endpoints --capacity $(COUNT) <build/endpoint.pcap >build/endpoints.jsonl
	tail -1 build/endpoints.jsonl | jq -e '.kind=="endpoint_summary" and .endpoints==$(COUNT)+1 and .conversations==$(COUNT) and .limited_packets==0 and .skipped_packets==0'
	$(TIME) -f 'tshark endpoints %e s %M KiB' timeout 300 $(TSHARK) -n -r build/endpoint.pcap -q -z endpoints,tcp >build/endpoints.reference
	awk 'NF==8 && $$1~/^[0-9]+\./ {split($$1,ip,"."); address=(((ip[1]*256)+ip[2])*256+ip[3])*256+ip[4];printf "%.0f\t%s\t%s\t%s\t%s\t%s\n",address,$$2,$$5,$$6,$$7,$$8}' build/endpoints.reference | LC_ALL=C sort >build/endpoints.tsv
	test "$$(wc -l <build/endpoints.tsv)" = $$(( $(COUNT) + 1 ))
	jq -r 'select(.kind=="endpoint")|[.ip_low,.port,.sent.packets,.sent.original,.received.packets,.received.original]|@tsv' build/endpoints.jsonl | LC_ALL=C sort | cmp - build/endpoints.tsv

check: endpoint-options
endpoint-options: flow-options
	$(INSPECT) build/original.pcap --endpoints --capacity 8192 --flows 8192 --where 'flow.reverse=true' >build/returning.jsonl
	jq -se 'length==8194 and .[0].port==443 and .[0].sent.packets==8192 and .[0].received.packets==0 and .[0].first==8193 and .[0].last==16384 and .[-1].limited_packets==0' build/returning.jsonl
	$(INSPECT) build/original.pcap --endpoints --capacity 8191 | tail -1 | jq -e '.conversations==8191 and .limited_packets==2'
	$(INSPECT) build/original.pcap --endpoints --capacity 1 --flows 8192 --where 'tcp.stream=8191' | tail -1 | jq -e '.conversations==1 and .limited_packets==0'
	$(INSPECT) build/original.pcap --endpoints --capacity 1 --where 'frame.number=99999' | jq -se 'length==1 and .[0].endpoints==0'
	status=0; (ulimit -v 131072 && $(INSPECT) build/original.pcap --endpoints --capacity 1048576) >build/endpoints-memory.out 2>/dev/null || status=$$?; test $$status = 4
	test ! -s build/endpoints-memory.out

	# The index fits but scan buffers or endpoint rows cannot be mapped.
	for memory in 6200 8100; do \
	    status=0; (ulimit -s 4096 && ulimit -v $$memory && $(INSPECT) build/original.pcap --endpoints --capacity 8192) >build/scan-memory.out 2>build/scan-memory.err || status=$$?; \
	    test $$status = 4; test ! -s build/scan-memory.out; grep -Fq 'capture resource limit reached' build/scan-memory.err; \
	done
