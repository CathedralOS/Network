# Use the same reverse-order SYN-ACK workload as the conversation listing.
.PHONY: tcp-flows million-tcp-flows
tcp-flows: COUNT = 131072
tcp-flows: FIXTURE = F
million-tcp-flows: COUNT = 1048576
million-tcp-flows: FIXTURE = M
tcp-flows million-tcp-flows: programs
	$(GENERATE) $(FIXTURE) </dev/null >build/$@.pcap
	ulimit -s 3072; $(TIME) -f 'inspect %e s %M KiB' $(INSPECT) build/$@.pcap --tcp --tsv tcp.stream,tcp.analysis.acks_frame,tcp.analysis.ack_rtt --flows $(COUNT) --where tcp.analysis.acks_frame >build/$@.tsv
	$(TIME) -f 'tshark %e s %M KiB' timeout 300 $(TSHARK) -n -r build/$@.pcap -Y tcp.analysis.acks_frame -T fields -e frame.number -e tcp.stream -e tcp.analysis.acks_frame -e tcp.analysis.ack_rtt >build/$@.tshark
	test "$$(wc -l <build/$@.tshark)" = $(COUNT)
	tail -n+2 build/$@.tsv | cmp - build/$@.tshark

.PHONY: tcp-flow-options
check: tcp-flow-options
tcp-flow-options: flow-options
	ulimit -s 3072; $(INSPECT) /dev/stdin --tcp --tsv tcp.stream,tcp.analysis.acks_frame,tcp.analysis.ack_rtt --flows 8192 --where 'tcp.stream=8191 && flow.reverse=true' <build/original.pcap | cmp - <(printf 'packet\ttcp.stream\ttcp.analysis.acks_frame\ttcp.analysis.ack_rtt\n8193\t8191\t8192\t0.000001000\n')
	$(INSPECT) build/original.pcap --decode tcp 57343 --flows 8192 | jq -es 'length==3 and .[0].packet==8192 and .[1]["tcp.analysis.acks_frame"]==8192 and .[2].flow_capacity==8192 and .[2].conversations==1 and .[2].pending==1 and .[2].untracked==0'
	$(INSPECT) build/original.pcap --decode tcp 80 --latency --flows 8192 | jq -es 'length==2 and .[0].samples==0 and .[1].conversations==0 and .[1].segments==0 and .[1].pending==0'
	$(INSPECT) build/original.pcap --tcp --values tcp.analysis.acks_frame --capacity 8192 --flows 8192 | tail -2 | jq -es '.[0].retained==8192 and .[0].omitted_occurrences==0 and .[1].segments==16384 and .[1].pending==8192'
	status=0; $(INSPECT) build/original.pcap --tcp --latency --flows 8191 --where 'flow.reverse=true' >build/tcp-short.jsonl 2>/dev/null || status=$$?; test $$status = 4
	jq -es '.[-2].samples==8191 and .[-1].flow_capacity==8191 and .[-1].selected==8191 and .[-1].untracked==2 and .[-1].pending==8191' build/tcp-short.jsonl
	head -c24 build/original.pcap | $(INSPECT) /dev/stdin --tcp --flows 1048576 | jq -es 'length==1 and .[0].flow_capacity==1048576 and .[0].conversations==0 and .[0].untracked==0'
	# An incomplete batch at either side of the 64-column boundary.
	for slots in 1 63 64 65; do \
	  status=0; $(INSPECT) build/original.pcap --tcp --flows $$slots --where "tcp.stream=$$((slots - 1))" >build/tcp-edge.jsonl 2>/dev/null || status=$$?; test $$status = 4; \
	  jq -es --argjson slots $$slots 'length==3 and .[0].packet==$$slots and .[1]["tcp.analysis.acks_frame"]==$$slots and .[2].conversations==$$slots and .[2].untracked==(8192-$$slots)*2' build/tcp-edge.jsonl; \
	done
	for options in '--tcp --flows 0' '--tcp --flows 1048577' '--tcp --flows -1' '--tcp --flows 2 --flows 3' '--tcp --flows 1 --capacity 3' '--decode http 80 --flows 1048577' '--follow 1 --large --decode tls --flows 3'; do \
	  status=0; $(INSPECT) build/missing.pcap $$options >build/tcp-refused.tsv 2>/dev/null || status=$$?; test $$status = 2; test ! -s build/tcp-refused.tsv; \
	done
	# The first limit denies sequence history. The second denies the index.
	for memory in 10000 58000; do \
	  status=0; (ulimit -v $$memory && $(INSPECT) build/original.pcap --tcp --tsv tcp.stream --flows 8192) >build/tcp-memory.tsv 2>/dev/null || status=$$?; test $$status = 4; test ! -s build/tcp-memory.tsv; \
	done

# Only one in 8,192 connections touches this explicit port. Keep the
# global TCP ranks in both directions across the reverse reply sweep.
.PHONY: application-flows million-application-flows
application-flows: COUNT = 131072
application-flows: FIXTURE = F
million-application-flows: COUNT = 1048576
million-application-flows: FIXTURE = M
application-flows million-application-flows: programs
	$(GENERATE) $(FIXTURE) </dev/null >build/$@.pcap
	ulimit -s 4096; $(TIME) -f 'inspect %e s %M KiB' $(INSPECT) /dev/stdin --timeline tls:57343 --flows $(COUNT) <build/$@.pcap >build/$@.events
	$(TIME) -f 'tshark %e s %M KiB' timeout 300 $(TSHARK) -n -r build/$@.pcap -Y tcp.port==57343 -T fields -e frame.number -e tcp.stream >build/$@.reference
	test "$$(wc -l <build/$@.reference)" = $$(( $(COUNT) / 4096 ))
	jq -r 'select(.kind=="tcp_control") | [.packet,."tcp.stream"] | @tsv' build/$@.events | diff -u build/$@.reference -
	tail -1 build/$@.events | jq -e '.conversations==($(COUNT)/8192) and .events==($(COUNT)/4096) and .flow_capacity==$(COUNT) and .decoder_capacity==4096 and .decoder_skipped_packets==0 and .untracked==0 and .exhausted==0'
