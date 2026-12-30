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
	    -e udp.stream -e udp.srcport -e udp.dstport -e udp.payload | awk -v port="$$port" -f $(SRC)/quic-flight.awk >$(D)/quic-paths.headers; \
	  awk -f $(SRC)/quic-attempt.awk $(D)/quic-paths.clock $(D)/quic-paths.headers >$(D)/quic-paths.attempts; \
	  timeout 10 $(INSPECT) $(D)/quic-paths.pcap --joins --quic "$$port" >"$(D)/quic-$$port.jsonl"; \
	  jq -rf tests/differential/quic-attempt.jq \
	    "$(D)/quic-$$port.jsonl" | diff -u $(D)/quic-paths.attempts -; \
	done
	jq -es 'length==9 and (.[0:8]|group_by(."udp.stream")|map(length))==[4,4] and all(.[:8][]; .dns.status=="missing" and .status=="server_handshake") and .[-1].short_only_flows==0' $(D)/quic-35448.jsonl
	jq -es 'length==7 and .[-1].connections==6 and .[-1].short_only_flows==6 and .[-1].short_headers>6' $(D)/quic-35441.jsonl
	awk -v pressure=1 -f $(SRC)/joins-packets.awk -f $(SRC)/joins-quic.awk >$(D)/quic-busy.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/quic-busy.dump $(D)/quic-busy.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/quic-busy.pcap --joins --quic 8443 >$(D)/quic-busy.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==9 and .[-1].connections==8 and .[-1].limits==2' $(D)/quic-busy.jsonl
	@for args in '--quic' '--quic 0' '--quic 65536' '--quic 443 --protobuf' '--quic 443 --capture' '--quic 443 --where quic.first_handshake'; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-quic.pcap --joins $$args >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done
