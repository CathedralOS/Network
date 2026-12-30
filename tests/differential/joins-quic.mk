.PHONY: quic-joins
compare: quic-joins
quic-joins:
	mkdir -p $(D)
	awk -f $(SRC)/joins-packets.awk -f $(SRC)/joins-quic.awk >$(D)/joins-quic.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/joins-quic.dump $(D)/joins-quic.pcap
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 >$(D)/joins-quic.jsonl
	jq -esf $(SRC)/joins-quic.jq $(D)/joins-quic.jsonl
	timeout 10 $(EDITCAP) -F pcapng $(D)/joins-quic.pcap $(D)/joins-quic.pcapng
	timeout 10 $(INSPECT) /dev/stdin --joins --quic 8443 --where 'frame.number==7 && udp.stream==1' <$(D)/joins-quic.pcapng | \
	  jq -es 'length==2 and .[0]."quic.connection.number"==1 and .[0].dns.candidates==2 and .[-1].selected==1 and .[-1].connections==6'
	timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 --where 'frame.number==10' | \
	  jq -es 'length==1 and .[-1].selected==0 and .[-1].connections==6'
	# TShark supplies UDP bytes and capture clocks only. Parse the clear
	# headers with the independent flight and attempt scripts.
	gzip -dc $(SRC)/quic-paths.pcap.gz >$(D)/quic-paths.pcap
	timeout 15 $(TSHARK) -n --disable-protocol quic -r $(D)/quic-paths.pcap -Y \
	  'not ((udp.port==35441 or udp.port==35448) and ((ip.src==127.0.0.0/8 and ip.dst==127.0.0.0/8) or (ipv6.src==::1 and ipv6.dst==::1)))' \
	  -T fields -e frame.number >$(D)/quic-paths.unexpected
	test ! -s $(D)/quic-paths.unexpected
	timeout 15 $(TSHARK) -n --disable-protocol quic -r $(D)/quic-paths.pcap -T fields -e frame.number -e frame.time_epoch >$(D)/quic-paths.clock
	@for port in 35448 35441; do \
	  timeout 15 $(TSHARK) -n --disable-protocol quic -r $(D)/quic-paths.pcap -T fields -e frame.number -e frame.time_epoch \
	    -e udp.stream -e udp.srcport -e udp.dstport -e udp.payload | awk -v port="$$port" -f $(SRC)/quic-flight.awk >$(D)/quic-$$port.headers; \
	  awk -f $(SRC)/quic-attempt.awk $(D)/quic-paths.clock $(D)/quic-$$port.headers >$(D)/quic-$$port.attempts; \
	  timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic "$$port" >"$(D)/quic-$$port.jsonl"; \
	  jq -rf tests/differential/quic-attempt.jq \
	    "$(D)/quic-$$port.jsonl" | diff -u $(D)/quic-$$port.attempts -; \
	done
	jq -es 'length==9 and (.[0:8]|group_by(."udp.stream")|map(length))==[4,4] and all(.[:8][]; .dns.status=="missing" and .status=="server_handshake") and .[-1].short_only_flows==0' $(D)/quic-35448.jsonl
	jq -es 'length==7 and .[-1].connections==6 and .[-1].short_only_flows==6 and .[-1].short_headers>6' $(D)/quic-35441.jsonl
	awk -v pressure=1 -f $(SRC)/joins-packets.awk -f $(SRC)/joins-quic.awk >$(D)/quic-busy.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/quic-busy.dump $(D)/quic-busy.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/quic-busy.pcap --joins --quic 8443 >$(D)/quic-busy.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==9 and .[-1].connections==8 and .[-1].limits==2' $(D)/quic-busy.jsonl
	@for args in '--quic' '--quic 0' '--quic 65536' '--quic 443 --protobuf' '--quic 443 --capture --capture' '--quic 443 --where quic.first_handshake'; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins $$args >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done

.PHONY: quic-phases
compare: quic-phases
quic-phases: quic-joins
	timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 --latency | \
	  jq -es 'map(.samples)==[4,4,3,3,2,1,null] and map(.missing)==[2,2,3,3,4,5,null] and .[-1].selected==6 and .[-1].first_conflict==8'
	# Retry precedes both the later server Initial and the Handshake.
	timeout 10 $(INSPECT) $(D)/joins-quic.pcapng --joins --quic 8443 --latency --where 'frame.number==3' | \
	  jq -es '.[2].p50.low=="0.001000000" and .[2].p50.low_packet==4 and .[3].p50.low=="0.009000000" and .[3].p50.low_packet==12 and .[4].p50.low_packet==12 and .[5].p50.low=="0.003000000"'
	# Compare independent UDP clocks and parsed connection IDs, four
	# attempts sharing each socket. Both response and handshake are timed.
	awk -F '\t' 'function measure(metric,ticks,packet, key) {key=metric FS $$2; sum[key]+=ticks; count[key]++; \
	  if (count[key]==1 || ticks+0<low[key]) {low[key]=ticks; first[key]=packet} if (count[key]==1 || ticks+0>high[key]) {high[key]=ticks; last[key]=packet}} \
	  {measure("quic.time",$$7,$$6);measure("quic.handshake_time",$$9,$$8)} \
	  END {for (key in sum) printf "%s\t%d\t%d\t%d\t%.9f\n",key,count[key],first[key],last[key],sum[key]/count[key]/1000000}' \
	  $(D)/quic-35448.attempts | sort >$(D)/quic-phases.reference
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic 35448 --latency --by udp.stream >$(D)/quic-phases.jsonl
	jq -r 'select(.kind=="latency_group" and (.metric=="quic.time" or .metric=="quic.handshake_time")) | [.metric,.value,.samples,.low_packet,.high_packet,.mean] | @tsv' \
	  $(D)/quic-phases.jsonl | sort | diff -u $(D)/quic-phases.reference -
	jq -es 'length==25 and .[0].missing==4 and .[1].missing==4 and .[-1].selected==8 and .[-2].missing==8' $(D)/quic-phases.jsonl
	timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic 35441 --latency --by ipv6.dst | \
	  jq -es '.[-1].short_only_flows==6 and .[-1].selected==6 and .[6].samples==3 and .[7].absent==3 and .[8].samples==6'
	rc=0; timeout 10 $(INSPECT) $(D)/quic-busy.pcap --joins --quic 8443 --latency >$(D)/quic-busy-times 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==7 and .[-1].limits==2 and .[-1].selected==8 and all(.[:6][]; .missing==8)' $(D)/quic-busy-times
	for args in '--by' '--by quic.time' '--by quic.connection.number' '--by udp.stream,tcp.stream' '--capture'; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 --latency $$args >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done

.PHONY: quic-evidence
compare: quic-evidence
quic-evidence: quic-joins
	# Two live DNS answers, one opening and a complete datagram containing
	# the server Initial, Handshake and an opaque short-header suffix.
	timeout 10 $(EDITCAP) -F pcap -r $(D)/joins-quic.pcap $(D)/quic-kept.pcap 1-2 5-7 11
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 --capture --where 'frame.number=7' | cmp - $(D)/quic-kept.pcap
	timeout 10 $(INSPECT) $(D)/joins-quic.pcapng --joins --quic 8443 --capture --where 'frame.number=7' >$(D)/quic-kept.pcapng
	timeout 10 $(INSPECT) $(D)/joins-quic.pcapng --capture --where 'frame.number in {1,2,5,6,7,11}' | cmp - $(D)/quic-kept.pcapng
	timeout 10 $(INSPECT) $(D)/quic-kept.pcapng --joins --quic 8443 | \
	  jq -es 'length==2 and .[0].evidence_packets==[5,6] and .[0].dns.candidates==2 and .[-1].short_headers==1'
	# A Retry without observed continuation is exportable. A disputed
	# Retry, ambiguous version list or missing Handshake blocks the batch.
	timeout 10 $(EDITCAP) -F pcap -r $(D)/joins-quic.pcap $(D)/quic-retry.pcap 1-4
	timeout 10 $(INSPECT) $(D)/quic-retry.pcap --joins --quic 8443 --capture | cmp - $(D)/quic-retry.pcap
	for opening in 3 17 18 21; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins --quic 8443 --capture --where "frame.number in {7,$$opening}" >$(D)/quic-refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 9; test ! -s $(D)/quic-refused; \
	done
	# Both complete long headers fit, but the final short header was clipped.
	timeout 10 $(EDITCAP) -s 55 -F pcap $(D)/quic-kept.pcap $(D)/quic-clipped.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/quic-clipped.pcap --joins --quic 8443 --capture >$(D)/quic-refused 2>/dev/null || rc=$$?; test "$$rc" = 9; test ! -s $(D)/quic-refused
	awk -v overflow=1 -f $(SRC)/joins-packets.awk -f $(SRC)/joins-quic.awk >$(D)/quic-overflow.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/quic-overflow.dump $(D)/quic-overflow.pcap
	for input in busy overflow; do \
	  rc=0; timeout 10 $(INSPECT) "$(D)/quic-$$input.pcap" --joins --quic 8443 --capture >$(D)/quic-refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 4; test ! -s $(D)/quic-refused; \
	done
	# Independently extract the peer packets through each first server
	# Handshake. Later short-only paths cannot be assigned to an attempt.
	@for port in 35448 35441; do \
	  packets=$$(awk -F '\t' '$$12!="" && !done[$$12] {if (!seen[$$1]++) print $$1; if ($$17!="") done[$$12]=1}' "$(D)/quic-$$port.headers"); \
	  timeout 10 $(EDITCAP) -F pcap -r $(D)/quic-paths.pcap $(D)/quic-handshakes.pcap $$packets; \
	  timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic "$$port" --capture | cmp - $(D)/quic-handshakes.pcap; \
	  timeout 10 $(INSPECT) $(D)/quic-handshakes.pcap --joins --quic "$$port" | jq -es 'length>6 and all(.[:-1][]; .evidence=="complete") and .[-1].short_only_flows==0'; \
	done
	timeout 10 $(EDITCAP) -F pcap -r $(D)/quic-paths.pcap $(D)/quic-path.pcap 3 4 10 15
	timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic 35448 --capture --where 'frame.number=3' | cmp - $(D)/quic-path.pcap
