# Compare exact bucket endpoints and nearest-rank bounds with TShark.
.PHONY: latency
compare: latency
latency: http-events tcp-dns-events
	ulimit -s 4096; timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --latency >$(D)/http-latency.jsonl
	cut -f7 $(D)/http-events.reference | sed '/^$$/d' | sort | uniq -c | awk 'BEGIN{OFS="\t"} {print $$1,$$2,$$2}' >$(D)/http-latency.reference
	jq -r 'select(.kind=="latency_bucket") | [.count,.low,.high] | @tsv' $(D)/http-latency.jsonl | diff -u $(D)/http-latency.reference -
	jq -es 'length==4 and .[1].cumulative==4 and .[2].field=="http.time" and .[2].samples==4 and .[2].missing==0 and .[2].excluded==4 and .[2].p50.rank==2 and .[2].p50.high=="0.045339000" and .[2].p95.low=="0.046356000" and .[2].p99.high_packet==11 and .[3].selected==8' $(D)/http-latency.jsonl
	ulimit -s 4096; timeout 10 $(INSPECT) $(D)/http-reuse.pcap --follow 17 --large --decode http --latency --where 'http.time>=0.046 && tcp.stream=1' | jq -es 'length==3 and .[1].samples==1 and .[1].p50.high_packet==27 and .[1].excluded==0'
	timeout 10 $(INSPECT) $(D)/http-clock.pcap --decode http 38080 --latency --where http.response | jq -es '.[1].missing==1 and .[1].samples==1 and .[1].excluded==0'
	awk -F '\t' 'BEGIN{OFS="\t"} $$6!="" {print $$1,$$6,$$6}' $(D)/tcp-dns-events.reference >$(D)/dns-latency.reference
	ulimit -s 4096; for arguments in '--decode dns 53' '--follow 1 --large --decode dns'; do \
	  timeout 10 $(INSPECT) $(TCP_DNS_INPUT) $$arguments --latency --where 'dns.tcp.status=ok' >$(D)/dns-latency.jsonl; \
	  jq -r 'select(.kind=="latency_bucket") | [.low_packet,.low,.high] | @tsv' $(D)/dns-latency.jsonl | diff -u $(D)/dns-latency.reference -; \
	  jq -es 'length==4 and .[2].samples==2 and .[2].missing==0 and .[2].excluded==2 and .[2].p50.low_packet==5 and .[2].p95.high_packet==6 and .[3].matched==2' $(D)/dns-latency.jsonl; \
	done
	timeout 10 $(INSPECT) $(D)/tcp-dns-gap.pcapng --decode dns 53 --latency | jq -es 'length==2 and .[0].samples==0 and .[0].missing==2 and .[0].excluded==0 and (.[0]|has("p50")|not) and .[1].gap==1'
	timeout 10 $(INSPECT) $(D)/tcp-dns-bad.pcap --decode dns 53 --latency | jq -es 'length==2 and .[0].missing==2 and .[0].excluded==2 and .[1].ambiguous==1'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --latency --where 'dns.time>9' | jq -es 'length==2 and .[0].samples==0 and .[0].missing==0 and .[0].excluded==0'
	for arguments in '--decode dns 53 --latency --capacity 99' '--decode sse 80 --latency' '--decode http 80 --latency --tsv tcp.stream' '--follow 1 --large --decode websocket --latency'; do \
	  status=0; timeout 10 $(INSPECT) $(TCP_DNS_INPUT) $$arguments >$(D)/latency-errors 2>/dev/null || status=$$?; test $$status = 2 && test ! -s $(D)/latency-errors; \
	done
	# Repeat the object capture with 32 distinct durations in one bucket.
	# The fixed-size histogram must bound the actual median and tail ranks.
	perl -0777 -e 'my $$file=<>; print substr($$file,0,24); for my $$copy (0..15) {' \
	  -e 'my $$offset=24; my $$packet=0; my $$request_us; while ($$offset<length $$file) {' \
	  -e '++$$packet; my $$length=16+unpack("V",substr($$file,$$offset+8,4));' \
	  -e 'my $$frame=substr($$file,$$offset,$$length); $$offset+=$$length;' \
	  -e 'if ($$packet==4 || $$packet==8) { $$request_us=unpack("V",substr($$frame,4,4)) }' \
	  -e 'if ($$packet==6 || $$packet==11) { my $$delay=10000+2*$$copy+($$packet==11); substr($$frame,4,4)=pack("V",$$request_us+$$delay) }' \
	  -e 'print $$frame; }}' \
	  $(HTTP_INPUT) >$(D)/http-dense.pcap
	timeout 10 $(TSHARK) -n -r $(D)/http-dense.pcap -d tcp.port==38080,http -Y http.time -T fields -e http.time | sort >$(D)/http-dense.reference
	test "$$(wc -l <$(D)/http-dense.reference)" = 32
	ulimit -s 4096; timeout 10 $(INSPECT) $(D)/http-dense.pcap --decode http 38080 --latency --where 'http.response.code=200' >$(D)/http-dense.jsonl
	jq -es --rawfile times $(D)/http-dense.reference '($$times|split("\n")) as $$sorted | length==3 and .[0].count==32 and .[0].low==$$sorted[0] and .[0].high==$$sorted[31] and .[1].p50.rank==16 and .[1].p95.rank==31 and .[1].p99.rank==32 and .[1].p99.low==$$sorted[31] and all(.[1] | .p50,.p95,.p99; .low<=$$sorted[.rank-1] and .high>=$$sorted[.rank-1])' $(D)/http-dense.jsonl

.PHONY: udp-latency
compare: udp-latency
udp-latency:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r tests/differential/joins.pcap -Y dns.time -T fields -e frame.number -e dns.time | sort -nk2 >$(D)/udp-latency.reference
	ulimit -s 3072; timeout 10 $(INSPECT) tests/differential/joins.pcap --dns --latency >$(D)/udp-latency.jsonl
	jq -r 'select(.kind=="latency_bucket") | [.low_packet,.low] | @tsv' $(D)/udp-latency.jsonl | diff -u $(D)/udp-latency.reference -
	jq -es 'length==5 and .[3].field=="dns.time" and .[3].samples==3 and .[3].missing==1 and .[3].excluded==3 and .[3].p50.low_packet==7 and .[3].p95.high_packet==2 and .[4].kind=="dns_udp_summary" and .[4].queries==3 and .[4].matched==3 and .[4].unmatched==1' $(D)/udp-latency.jsonl
	ulimit -s 3072; timeout 10 $(INSPECT) tests/replay/dns.pcap --dns --latency --flows 512 --where 'dns.flags.response=true && flow.reverse=true' | jq -es 'length==3 and .[0].low_packet==2 and .[1].samples==1 and .[1].excluded==0 and .[2].queries==1 and .[2].selected==1'
	timeout 10 $(INSPECT) tests/differential/dns-answers.pcap --dns --latency | jq -es 'length==2 and .[0].samples==0 and .[0].missing==2 and .[1].unmatched==2'
	# The same elapsed time is six ticks in one section and 6,000 in the next.
	timeout 10 $(EDITCAP) -F nsecpcap tests/replay/dns.pcap $(D)/dns-latency-ns.pcap
	timeout 10 $(EDITCAP) -F pcapng tests/replay/dns.pcap $(D)/dns-latency-us.pcapng
	timeout 10 $(EDITCAP) -F pcapng $(D)/dns-latency-ns.pcap $(D)/dns-latency-ns.pcapng
	cat $(D)/dns-latency-us.pcapng $(D)/dns-latency-ns.pcapng >$(D)/dns-latency-clocks.pcapng
	timeout 10 $(INSPECT) $(D)/dns-latency-clocks.pcapng --dns | jq -es '.[1].section==0 and .[1].delta_ticks=="6" and .[3].section==1 and .[3].delta_ticks=="6000" and .[3].request==3'
	timeout 10 $(INSPECT) $(D)/dns-latency-clocks.pcapng --dns --latency | jq -es 'length==3 and .[0].count==2 and .[0].low=="0.000006000" and .[0].low==.[0].high and .[1].buckets==1 and .[2].matched==2'
	# Two outstanding identical questions leave the response ambiguous.
	{ head -c112 tests/replay/dns.pcap; tail -c+25 tests/replay/dns.pcap; } >$(D)/dns-latency-tie.pcap
	timeout 10 $(INSPECT) $(D)/dns-latency-tie.pcap --dns --latency | jq -es 'length==2 and .[0].samples==0 and .[0].missing==1 and .[1].ambiguous==1'
	for arguments in '--dns --latency --capacity 512' '--dns --latency --where dns.time' '--dns --latency --latency'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap $$arguments >$(D)/udp-latency-errors 2>/dev/null || status=$$?; test $$status = 2 && test ! -s $(D)/udp-latency-errors; \
	done

.PHONY: handshake-latency
compare: handshake-latency
handshake-latency:
	mkdir -p $(D)
	gzip -dc tests/differential/proxy-peer.pcap.gz >$(D)/opening-proxy.pcap
	timeout 10 $(TSHARK) -n -r $(D)/opening-proxy.pcap -Y tcp.analysis.initial_rtt -T fields -e frame.number -e tcp.stream -e tcp.analysis.initial_rtt | \
	  awk -F '\t' 'BEGIN{OFS="\t"} !observed[$$2]++ {print $$1,$$3}' | sort -nk2 >$(D)/opening-proxy.reference
	test "$$(wc -l <$(D)/opening-proxy.reference)" = 9
	ulimit -s 3072; timeout 10 $(INSPECT) $(D)/opening-proxy.pcap --conversations --latency --where 'tcp.dst_port=30660' >$(D)/opening-proxy.jsonl
	jq -r 'select(.kind=="latency_bucket") | [.low_packet,.low] | @tsv' $(D)/opening-proxy.jsonl | diff -u $(D)/opening-proxy.reference -
	jq -es '.[-2].samples==9 and .[-2].p50.low=="0.000119000" and .[-2].p99.high=="0.001486000" and .[-1].measured==9' $(D)/opening-proxy.jsonl
	timeout 10 $(TSHARK) -n -r tests/differential/joins.pcap -Y tcp.analysis.initial_rtt -T fields -e frame.number -e tcp.stream -e tcp.analysis.initial_rtt | \
	  awk -F '\t' 'BEGIN{OFS="\t"} !observed[$$2]++ {print $$1,$$3}' | sort -nk2 >$(D)/tcp-latency.reference
	test "$$(wc -l <$(D)/tcp-latency.reference)" = 2
	ulimit -s 3072; timeout 10 $(INSPECT) tests/differential/joins.pcap --conversations --latency >$(D)/tcp-latency.jsonl
	jq -r 'select(.kind=="latency_bucket") | [.low_packet,.low] | @tsv' $(D)/tcp-latency.jsonl | diff -u $(D)/tcp-latency.reference -
	jq -es 'length==4 and .[2].field=="tcp.analysis.initial_rtt" and .[2].samples==2 and .[2].missing==6 and .[2].excluded==4 and .[2].p50.low_packet==19 and .[2].p95.low_packet==5 and .[3].kind=="tcp_handshake_summary" and .[3].tcp==8 and .[3].incomplete==5 and .[3].midstream==1' $(D)/tcp-latency.jsonl
	# A predicate matching a later packet selects the opening once.
	ulimit -s 3072; timeout 10 $(INSPECT) $(HTTP_INPUT) --conversations --latency --capacity 16 --where 'frame.number>=10' | jq -es 'length==3 and .[0].low_packet==3 and .[1].samples==1 and .[2].matched_packets>1'
	timeout 10 $(INSPECT) tests/replay/dns.pcap --conversations --latency | jq -es 'length==2 and .[0].samples==0 and .[0].missing==0 and .[0].excluded==1 and .[1].tcp==0'
	for packet in 1 2 3; do timeout 10 $(EDITCAP) -r -F pcap $(HTTP_INPUT) $(D)/opening-$$packet.pcap $$packet; done
	for repeated in 1 2; do \
	  { cat $(D)/opening-1.pcap; tail -c+25 $(D)/opening-$$repeated.pcap; tail -c+25 $(D)/opening-2.pcap; tail -c+25 $(D)/opening-3.pcap; } >$(D)/opening-repeat.pcap; \
	  timeout 10 $(INSPECT) $(D)/opening-repeat.pcap --conversations --latency | jq -es 'length==2 and .[0].missing==1 and .[0].samples==0 and .[1].ambiguous==1 and .[1].tcp==1'; \
	done
	timeout 10 $(EDITCAP) -r -t -1 -F pcap $(HTTP_INPUT) $(D)/opening-earlier.pcap 3
	{ cat $(D)/opening-1.pcap; tail -c+25 $(D)/opening-2.pcap; tail -c+25 $(D)/opening-earlier.pcap; } >$(D)/opening-backward.pcap
	timeout 10 $(INSPECT) $(D)/opening-backward.pcap --conversations --latency | jq -es 'length==2 and .[0].missing==1 and .[0].samples==0 and .[1].untimed==1'
	status=0; timeout 10 $(INSPECT) tests/differential/joins.pcap --conversations --latency --capacity 1 >$(D)/opening-limited.jsonl 2>/dev/null || status=$$?; test $$status = 4
	jq -es '.[-1].limited_packets>0 and .[-1].tracked_conversations==1' $(D)/opening-limited.jsonl
	for arguments in '--conversations --latency --flows 10' '--conversations --latency --where http.time' '--endpoints --latency'; do \
	  status=0; timeout 10 $(INSPECT) $(HTTP_INPUT) $$arguments >$(D)/opening-errors 2>/dev/null || status=$$?; test $$status = 2 && test ! -s $(D)/opening-errors; \
	done

.PHONY: latency-groups
compare: latency-groups
latency-groups: latency udp-latency
	# Cross-check arithmetic with TShark's independently paired observations.
	timeout 10 $(TSHARK) -n -r tests/differential/joins.pcap -Y 'dns.flags.response == 1' -T fields -e dns.qry.type -e dns.time | \
	  awk -F '\t' '$$2=="" {missing[$$1]++;next} {count[$$1]++;total[$$1]+=$$2} END{for (key in count) printf "%s\t%d\t%d\t%.9f\n",key,count[key],missing[key],total[key]/count[key]}' | sort >$(D)/udp-by-type
	# The renderer accepts 127 decimal places. Check all digits of 17 ms / 3.
	timeout 10 $(INSPECT) tests/differential/joins.pcap --dns --latency --by frame.interface | jq -es '.[0].samples==3 and .[0].missing==1 and .[0].mean==("0.005"+("6"*124))'
	ulimit -s 3072; timeout 10 $(INSPECT) tests/differential/joins.pcap --dns --latency --by dns.qtype >$(D)/udp-groups
	jq -r 'select(.kind=="latency_group") | [.value,.samples,.missing,.mean] | @tsv' $(D)/udp-groups | sort | diff -u $(D)/udp-by-type -
	jq -es '.[0].low_packet==7 and .[0].high_packet==2 and .[2].groups==2 and .[2].field=="dns.qtype" and .[-2].samples==3' $(D)/udp-groups
	timeout 10 $(INSPECT) $(D)/dns-latency-clocks.pcapng --dns --latency --by dns.qtype | jq -es '.[0].samples==2 and .[0].mean=="0.000006000" and .[0].low_packet==2 and .[0].high_packet==2'
	awk -F '\t' '$$7!="" {count[$$2]++;total[$$2]+=$$7} END{for (key in count) printf "%s\t%d\t%.9f\n",key,count[key],total[key]/count[key]}' $(D)/http-events.reference | sort >$(D)/http-by-stream
	ulimit -s 4096; timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --latency --by tcp.stream | jq -r 'select(.kind=="latency_group") | [.value,.samples,.mean] | @tsv' | sort | diff -u $(D)/http-by-stream -
	timeout 10 $(INSPECT) $(D)/http-reuse.pcap --follow 17 --large --decode http --latency --by http.response.code --where 'http.time>=0.046' | jq -es '.[0].value=="200" and .[0].samples==1 and .[0].low_packet==27 and .[0].mean=="0.046356000"'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --latency --by dns.qtype | jq -es '.[0].value=="28" and .[0].mean=="1.000000000" and .[1].value=="1" and .[1].mean=="2.000000000"'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --tcp --latency --by tcp.src_port | jq -es '.[0].value=="53" and .[0].samples==3 and .[1].samples==3 and .[1].value=="49153"'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --tcp --latency --by udp.src_port | jq -es '.[0].groups==0 and .[0].absent==6 and .[2].samples==6'
	# Every PCAPNG section has a different key. Omitted keys still affect the global report.
	for copy in {1..257}; do cat $(D)/dns-latency-us.pcapng; done >$(D)/many-latency.pcapng
	status=0; timeout 10 $(INSPECT) $(D)/many-latency.pcapng --dns --latency --by frame.section >$(D)/full-groups 2>/dev/null || status=$$?; test $$status = 4
	jq -es '.[256].groups==256 and .[256].omitted==1 and .[-2].samples==257' $(D)/full-groups
	for fields in '' 'http.host' 'http.time' 'tls.record.length' 'tcp.stream,frame.number' 'frame.contains' 'tcp.stream --by tcp.stream'; do \
	  code=0; timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --latency --by $$fields >$(D)/bad-groups 2>/dev/null || code=$$?; test $$code = 2 && test ! -s $(D)/bad-groups; \
	done
