# Synthetic wrap, sparse ranges and the Linux window, stalled and proxy peers.
.PHONY: tcp-coverage
compare: tcp-coverage
tcp-coverage: tcp-windows handshake-latency
	timeout 10 $(TEXT2PCAP) -q -l 101 $(SRC)/tcp-coverage.hex $(D)/tcp-coverage.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/tcp-coverage.pcapng -o tcp.check_checksum:TRUE -o ip.check_checksum:TRUE -Y 'tcp.checksum.status==1 && ip.checksum.status==1' -T fields -e frame.number | cmp - <(seq 1 24)
	timeout 10 $(EDITCAP) -s 42 -r -F pcapng $(D)/tcp-coverage.pcapng $(D)/tcp-snap.pcapng 1-11
	ulimit -s 3072; for capture in $(D)/{tcp-coverage,tcp-snap}.pcapng $(D)/{window,stalled,opening-proxy}.pcap; do \
	  target=$(D)/coverage-$$(basename "$$capture"); filter=tcp; query=tcp.analysis.new_bytes; \
	  if [[ "$$capture" == *.pcapng ]]; then filter='tcp.stream==0'; query='tcp.stream=0 && tcp.analysis.new_bytes'; fi; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y "$$filter" -T fields -e frame.number -e tcp.stream -e tcp.srcport -e tcp.seq_raw -e tcp.len -e tcp.payload -e tcp.flags.syn -e tcp.flags.fin -e tcp.flags.reset | \
	    awk -f $(SRC)/tcp-coverage.awk >"$$target.reference"; \
	  test -s "$$target.reference"; \
	  timeout 10 $(INSPECT) "$$capture" --tcp --tsv tcp.analysis.new_bytes,tcp.analysis.repeated_bytes,tcp.analysis.filled_bytes,tcp.analysis.missing_bytes --where "$$query" | \
	    tail -n+2 | diff -u "$$target.reference" -; \
	done
	# A bridge can fill holes and repeat previous positions in the same frame.
	timeout 10 $(INSPECT) $(D)/tcp-coverage.pcapng --tcp --where 'tcp.analysis.filled_bytes>0' | jq -es 'map(.packet)==[6,7,null] and .[1]["tcp.analysis.new_bytes"]==3 and .[1]["tcp.analysis.repeated_bytes"]==8 and .[1]["tcp.analysis.missing_bytes"]==0 and .[-1].filled_bytes=="5"'
	timeout 10 $(INSPECT) $(D)/tcp-coverage.pcapng --tcp --where 'tcp.analysis.coverage_unknown' | jq -es 'map(.packet)==[20,21,23,24,null] and .[-1].coverage_unknown==4 and .[-1].coverage_limit==2 and all(.[:-1][]; has("tcp.analysis.new_bytes")|not) and .[0]["tcp.analysis.coverage_limit"]==1 and .[2]["tcp.analysis.ambiguous"]==1'
	timeout 10 $(INSPECT) $(D)/tcp-coverage.pcapng --tcp --values tcp.analysis.repeated_bytes --where 'tcp.analysis.repeated_bytes>tcp.analysis.new_bytes' | jq -es '.[-1].selected==2 and .[-1].repeated_bytes=="14"'
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --interval 1 --where 'tcp.analysis.repeated_bytes>0' | jq -es 'length==3 and .[0].packets==1 and .[-1].new_bytes=="160000" and .[-1].repeated_bytes=="1024" and .[-1].coverage_unknown==0'
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --tsv tcp.analysis.repeated_bytes --where 'tcp.analysis.repeated_bytes>0' | cmp - <(printf 'packet\ttcp.analysis.repeated_bytes\n69\t1024\n')
	# The Linux receiver stalled before acknowledging all 160000 bytes.
	timeout 10 $(INSPECT) $(D)/stalled.pcap --follow 1 --large --acked-a >$(D)/acked-sent
	timeout 10 $(INSPECT) $(D)/stalled.pcap --follow 1 --large --acked-b >$(D)/acked-received
	test "$$(wc -c <$(D)/acked-sent)" = 160000 && test ! -s $(D)/acked-received
	timeout 10 $(TSHARK) -n -r $(D)/stalled.pcap -q -z follow,tcp,raw,0 | awk 'NR>6 && !/^===/' | tr -d '\n' | cmp - <(od -An -v -tx1 $(D)/acked-sent | tr -d ' \n')
