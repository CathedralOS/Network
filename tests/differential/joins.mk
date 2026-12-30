.PHONY: joins
compare: joins
JOIN_CAPTURE = $(SRC)/joins.pcap
JOIN_FIELDS = frame.number frame.time_epoch ip.src ip.dst ipv6.src ipv6.dst dns.response_to dns.time dns.a dns.aaaa dns.resp.ttl tcp.stream tcp.flags.syn tcp.flags.ack tcp.analysis.initial_rtt
joins:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n $(CHECKSUMS) -r $(JOIN_CAPTURE) -T fields $(addprefix -e ,$(JOIN_FIELDS)) >$(D)/joins.fields
	awk -f $(SRC)/joins.awk $(D)/joins.fields >$(D)/joins.reference
	test "$$(wc -l <$(D)/joins.reference)" = 5
	awk -F '\t' '$$15!="" {print $$12 "\t" int($$15*1000000+0.5)}' $(D)/joins.fields >$(D)/joins.rtt
	ulimit -s 6144; timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins >$(D)/joins.jsonl
	jq -r '. as $$row | .live[]? | [$$row["flow.first"],$$row.stream,.query_packet,.reply_packet,.ttl_seconds,.dns_delay_ticks,.reply_to_syn_ticks] | @tsv' $(D)/joins.jsonl | diff -u $(D)/joins.reference -
	jq -r 'select(.tcp.opening=="complete") | [.stream,.tcp.initial_rtt_ticks] | @tsv' $(D)/joins.jsonl | diff -u $(D)/joins.rtt -
	jq -es 'map(.status) == ["candidate","ambiguous","candidate","expired","incomplete","missing","midstream","candidate",null] and .[0].live[0].aliases==1 and .[1].live[1].reply_to_syn_ticks=="0" and .[2].rejected[0].reason=="expired" and .[4].rejected[0].transaction=="unmatched" and .[4].rejected[0].query_packet==null and .[7].live[0].qtype==28 and .[8].selected==8 and .[8].responses==4 and .[8].unpaired==1 and (tostring|contains("example.test")|not)' $(D)/joins.jsonl
	timeout 10 $(EDITCAP) -F pcapng $(JOIN_CAPTURE) $(D)/joins.pcapng
	timeout 10 $(INSPECT) /dev/stdin --joins --where 'flow.first=17 && tcp.stream=7 && ipv6.dst=2001:db8::8' <$(D)/joins.pcapng | jq -es 'length==2 and .[0].live[0].query_packet==15 and .[0].tcp.ack_packet==19 and .[1].queries==3'
	timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins --where 'tcp.src_port=443' | jq -es 'length==1 and .[0].selected==0 and .[0].answer_sets==4'
	rc=0; timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins --where 'http.request' >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2
	# The captured prefix ends after the first question. No reply is complete.
	timeout 10 $(EDITCAP) -F pcap -s 60 $(JOIN_CAPTURE) $(D)/joins-short.pcap
	timeout 10 $(INSPECT) $(D)/joins-short.pcap --joins | jq -es '.[0].status=="missing" and .[-1].incomplete==5 and .[-1].queries==2 and .[-1].answer_sets==0'
	# Set the first A record's RDLENGTH to three bytes.
	cp $(JOIN_CAPTURE) $(D)/joins-invalid.pcap
	printf '\000\003' | dd of=$(D)/joins-invalid.pcap bs=1 seek=214 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/joins-invalid.pcap --joins | jq -es '.[0].status=="missing" and .[-1].incomplete==1 and .[-1].answer_sets==3'
	# Ten copies of the first transaction precede the first SYN.
	{ head -c24 $(JOIN_CAPTURE); for repeat in {1..10}; do tail -c+25 $(JOIN_CAPTURE) | head -c196; done; tail -c+221 $(JOIN_CAPTURE) | head -c56; } >$(D)/joins-refs.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/joins-refs.pcap --joins >$(D)/joins-refs.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es '.[0].status=="ambiguous" and .[0].candidates==10 and (.[0].live|length)==8 and .[-1].omitted_references==2' $(D)/joins-refs.jsonl
	# Saturation is explicit, preserving all earlier selected snapshots.
	{ head -c24 $(JOIN_CAPTURE); for repeat in {1..65}; do tail -c+25 $(JOIN_CAPTURE); done; } >$(D)/joins-full.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/joins-full.pcap --joins >$(D)/joins-full.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es '.[0].candidates==1 and .[0].live[0].reply_packet==2 and .[-1].answer_sets==256 and .[-1].omitted_dns==4' $(D)/joins-full.jsonl
	# Replay both candidates once, including rejected TTL evidence.
	ulimit -s 6144; for capture in $(JOIN_CAPTURE) $(D)/joins.pcapng; do \
	  select_join() { \
	    timeout 10 $(INSPECT) "$$capture" --joins --capture --where "$$1" | cmp - <(timeout 10 $(INSPECT) "$$capture" --capture --where "$$2"); \
	  }; \
	  select_join 'flow.first=17 && tcp.stream=7' 'frame.number in {15,16,17,18,19}'; \
	  select_join 'flow.first in {3,8}' 'frame.number<=8'; \
	  select_join 'flow.first in {9,10}' 'frame.number in {1,2,6,7,9,10}'; \
	  select_join 'flow.first in {12,13,14}' 'frame.number in {11,12,13,14}'; \
	  select_join 'tcp.src_port=443' 'frame.number=0'; \
	done
	# Independent packet extraction on the IPv4 opening and DNS exchange.
	timeout 10 $(EDITCAP) -F pcap -r $(JOIN_CAPTURE) $(D)/joins-opening.pcap 1-5
	timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins --capture --where 'tcp.stream=0' | cmp - $(D)/joins-opening.pcap
	timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins --capture | cmp - $(JOIN_CAPTURE)
	@for input in $(D)/joins-refs.pcap $(D)/joins-full.pcap; do \
	  rc=0; timeout 10 $(INSPECT) "$$input" --joins --capture >$(D)/joins-refused 2>/dev/null || rc=$$?; test "$$rc" = 4; test ! -s $(D)/joins-refused; \
	done
	rc=0; cat $(JOIN_CAPTURE) | timeout 10 $(INSPECT) /dev/stdin --joins --capture >$(D)/joins-refused 2>/dev/null || rc=$$?; test "$$rc" = 3; test ! -s $(D)/joins-refused
	head -c-1 $(JOIN_CAPTURE) >$(D)/joins-truncated.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/joins-truncated.pcap --joins --capture --where 'tcp.stream=0' >$(D)/joins-refused 2>/dev/null || rc=$$?; test "$$rc" = 5; test ! -s $(D)/joins-refused
	@for options in '--flows 1' '--capture' '--where http.request'; do \
	  rc=0; timeout 10 $(INSPECT) $(JOIN_CAPTURE) --joins --capture $$options >$(D)/joins-refused 2>/dev/null || rc=$$?; test "$$rc" = 2; test ! -s $(D)/joins-refused; \
	done
	$(MAKE) -s -f tests/schema/joins.mk check D=$(D) INSPECT=$(INSPECT)

.PHONY: tls-joins
compare: tls-joins
TEXT2PCAP ?= text2pcap
tls-joins:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -nr $(SRC)/tls-controls.pcap.gz -Tfields -e frame.number -e tcp.payload | awk -f $(SRC)/joins-tls.awk >$(D)/joins-tls.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/joins-tls.dump $(D)/joins-tls.pcap
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/joins-tls.pcap --joins --tls 443 >$(D)/joins-tls.jsonl
	# Independently recover each selected phase and completion packet.
	timeout 10 $(TSHARK) -nr $(D)/joins-tls.pcap -Y 'tcp.stream==0 or frame.number<3' -Tfields \
	  -e frame.number -e frame.time_relative -e dns.qry.name -e dns.response_to -e tcp.stream -e tcp.analysis.initial_rtt \
	  -e tls.handshake.type -e tls.handshake.extensions_server_name | \
	  awk -F '\t' 'function micros(time) { return int(time*1000000+.5) } \
	    $$4!="" {query=$$4; reply=$$1; name=tolower($$3)} $$6!="" && !ack {ack=$$1} \
	    $$7=="1" {client=$$1; sni=$$8} $$7~/^2(,|$$)/ {server=$$1} {ticks[$$1]=micros($$2)} \
	    END {if (!name || name!=sni || !query || !ack || !client || !server) exit 1; OFS="\t"; \
	      print query,reply,ack,client,server,ticks[client]-ticks[ack],ticks[server]-ticks[client],ticks[server]-ticks[query]}' >$(D)/joins-tls.reference
	jq -r 'select(.stream==0) | [.live[0].query_packet,.live[0].reply_packet,.tcp.ack_packet,.tls.client_packet,.tls.server_packet,.tls.ack_to_client_ticks,.tls.response_ticks,.tls.query_to_response_ticks] | @tsv' \
	  $(D)/joins-tls.jsonl | diff -u $(D)/joins-tls.reference -
	jq -esf $(SRC)/joins-tls.jq $(D)/joins-tls.jsonl
	timeout 10 $(TSHARK) -nr $(SRC)/tls-controls.pcap.gz -Tfields -e frame.number -e tcp.payload | awk -v pressure=1 -f $(SRC)/joins-tls.awk >$(D)/joins-busy.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/joins-busy.dump $(D)/joins-busy.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/joins-busy.pcap --joins --tls 443 >$(D)/joins-busy.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==66 and .[64].tls.status=="limit" and .[-1].tls_limited==1 and all(.[:64][]; .tls.status=="partial")' $(D)/joins-busy.jsonl
	timeout 10 $(INSPECT) $(D)/joins-busy.pcap --joins --tls 443 --where 'tcp.stream=64' | \
	  jq -es 'length==2 and .[0].stream==64 and .[0].tls.status=="unanswered" and .[-1].tls_limited==0'
	timeout 10 $(EDITCAP) -F pcapng $(D)/joins-tls.pcap $(D)/joins-tls.pcapng
	timeout 10 $(INSPECT) /dev/stdin --joins --tls 443 --where 'tcp.stream=2' <$(D)/joins-tls.pcapng | \
	  jq -es 'length==2 and .[0].stream==2 and .[0].tls.agreeing_replies==[20] and .[-1].selected==1 and .[-1].responses==12'
	gzip -dc $(SRC)/tls-retry.pcap.gz | timeout 10 $(INSPECT) /dev/stdin --joins --tls 18445 | \
	  jq -es 'length==2 and .[0].tls.status=="retry" and .[0].tls.client_packet==4 and .[0].tls.server_packet==6 and .[0].tls.version==772'
	gzip -dc $(SRC)/tls-controls.pcap.gz | timeout 10 $(INSPECT) /dev/stdin --joins --tls 18444 | \
	  jq -es 'map(.tls.alert)==[70,120,null,null] and .[2].tls.status=="server_hello" and .[2].tls.server_packet==26'
	for args in '--tls' '--tls 0' '--tls 65536' '--tls abc' '--tls 443 --protobuf' '--tls 443 --capture'; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-tls.pcap --joins $$args >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done

.PHONY: service-times
compare: service-times
service-times: tls-joins
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/joins-tls.pcap --joins --tls 443 --latency >$(D)/service-times.jsonl
	jq -esf $(SRC)/service-times.jq $(D)/service-times.jsonl
	# Recover the first connection's six phase durations from the TShark clock.
	timeout 10 $(TSHARK) -nr $(D)/joins-tls.pcap -Y 'tcp.stream==0 or frame.number<3' -Tfields -e frame.number -e frame.time_relative | \
	  awk '{ticks[$$1]=int($$2*1000000+.5)} END {print ticks[2]-ticks[1];print ticks[3]-ticks[2];print ticks[5]-ticks[3];print ticks[7]-ticks[5];print ticks[9]-ticks[7];print ticks[9]-ticks[1]}' >$(D)/service-times.reference
	timeout 10 $(INSPECT) $(D)/joins-tls.pcapng --joins --tls 443 --latency --where 'tcp.stream=0' | \
	  jq -r 'select(.samples==1 and .p50.low==.p99.high) | (.p50.low|tonumber)*1000000|round' | diff -u $(D)/service-times.reference -
	timeout 10 $(INSPECT) $(D)/joins-tls.pcap --joins --tls 443 --latency --where 'tcp.stream=2' | \
	  jq -es 'map(.samples)==[0,0,1,1,1,0,null] and .[-1].selected==1 and .[-1].responses==12'
	timeout 10 $(INSPECT) $(D)/joins-tls.pcap --joins --tls 8443 --latency | \
	  jq -es 'length==7 and all(.[:6][]; .samples==0 and .missing==0 and .p50==null) and .[-1].selected==0'
	rc=0; timeout 10 $(INSPECT) $(D)/joins-busy.pcap --joins --tls 443 --latency >$(D)/service-limited.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==7 and .[2].samples==65 and .[4].missing==65 and .[-1].tls_limited==1' $(D)/service-limited.jsonl
