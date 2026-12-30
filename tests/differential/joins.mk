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
