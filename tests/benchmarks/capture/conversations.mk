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
