# Invoke at repository root after make inspect.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
D := build/differential
SRC := tests/differential
TSHARK ?= tshark
EDITCAP ?= editcap
INSPECT ?= build/inspect/inspect
FIELDS := frame.number frame.time_epoch frame.len frame.cap_len $(shell cut -f2 $(SRC)/fields.tsv | tr , '\n' | sort -u)
CHECKSUMS := -o tcp.relative_sequence_numbers:FALSE -o ip.check_checksum:TRUE -o udp.check_checksum:TRUE -o tcp.check_checksum:TRUE
.PHONY: compare
compare:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(SRC)/mqtt.pcap -d tcp.port==19883,mqtt -Y mqtt -T json -e frame.number -e tcp.srcport -e tcp.len -e mqtt.msgtype -e mqtt.len -e mqtt.msgid -e mqtt.qos -e mqtt.msg -e mqtt.topic_len -e mqtt.clientid_len -e mqtt.sub.qos -e mqtt.suback.qos -e mqtt.conack.val >$(D)/mqtt-reference
	timeout 10 $(INSPECT) $(SRC)/mqtt.pcap --follow 1 --mqtt >$(D)/mqtt-observed
	jq -es --slurpfile packets $(D)/mqtt-reference -f $(SRC)/mqtt.jq $(D)/mqtt-observed
	ulimit -s 6144 && timeout 10 $(INSPECT) $(SRC)/mqtt.pcap --follow 1 --full --mqtt >$(D)/mqtt-full
	jq -es --slurpfile packets $(D)/mqtt-reference -f $(SRC)/mqtt.jq $(D)/mqtt-full
	jq -c 'select(.kind=="mqtt")' $(D)/mqtt-observed | cmp - <(jq -c 'select(.kind=="mqtt")' $(D)/mqtt-full)
	timeout 10 $(INSPECT) $(SRC)/closed-ws.pcap --follow 1 --full --mqtt | jq -es 'length==2 and .[0].items==0 and .[1].items==0 and .[1].status=="unpaired"'
	timeout 10 $(INSPECT) tests/cathedral_http/exchange.pcap --follow 13 --object 1 | cmp - <(printf NET-HTTP)
	timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --objects | cmp - tools/inspect/fixtures/objects.jsonl
	@dir=$$(mktemp -d "$(D)/objects.XXXXXXXX"); \
	  timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/objects.pcap -q --export-objects http,"$$dir"; \
	  timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --object 1 | cmp - "$$dir/intro"; \
	  timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --object 2 | cmp - "$$dir/part"; \
	  timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --large --object 1 | cmp - "$$dir/intro"; \
	  timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --large --object 2 | cmp - "$$dir/part"; \
	  printf 'first\n' | cmp - "$$dir/intro"; \
	  { head -c8192 /dev/zero | tr '\000' A; printf 'final\n'; } | cmp - "$$dir/part"
	$(EDITCAP) tools/inspect/fixtures/objects.pcap $(D)/object-gap.pcapng 11
	status=0; timeout 10 $(INSPECT) $(D)/object-gap.pcapng --follow 1 --object 1 >$(D)/body || status=$$?; test $$status = 9; test ! -s $(D)/body
	status=0; timeout 10 $(INSPECT) $(D)/object-gap.pcapng --follow 1 --large --object 1 >$(D)/body || status=$$?; test $$status = 9; test ! -s $(D)/body
	status=0; timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --object 3 >$(D)/body || status=$$?; test $$status = 11; test ! -s $(D)/body
	status=0; timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --object 0 >$(D)/body || status=$$?; test $$status = 2; test ! -s $(D)/body
	timeout 10 $(INSPECT) --fields >$(D)/field-catalog
	timeout 10 $(INSPECT) --filters >$(D)/filter-catalog
	jq -es --slurpfile fields $(D)/field-catalog '(length == (map(.name)|unique|length)) and ([.[]|select(.id)|{version,id,name}]==$$fields) and all(.[]; (.type|length)>0 and (.bare or (.operators|length)>0))' $(D)/filter-catalog
	cp tests/replay/dns.pcap $(D)/dns.pcap
	cp tools/inspect/fixtures/tcp.pcap $(D)/tcp.pcap
	cp $(SRC)/mixed.pcap $(D)/mixed.pcap
	cp $(SRC)/tcp-options.pcap $(D)/tcp-options.pcap
	cp $(SRC)/ipv6-options.pcap $(D)/ipv6-options.pcap
	cp $(SRC)/dns-answers.pcap $(D)/dns-answers.pcap
	cp $(SRC)/ntp.pcap $(D)/ntp.pcap
	$(MAKE) -s -f $(SRC)/ntp.mk
	cp $(SRC)/stun.pcap $(D)/stun.pcap
	cp $(SRC)/ndp.pcap $(D)/ndp.pcap
	cp tools/inspect/fixtures/export.pcap $(D)/export.pcap
	cp $(SRC)/links.pcapng $(D)/links.pcapng
	for name in dns mixed; do timeout 10 $(EDITCAP) -F pcapng $(D)/$$name.pcap $(D)/$$name.pcapng; done
	# Compare identical packets across a rewrap and a clock change.
	timeout 10 $(EDITCAP) -F pcapng -t 15 $(D)/mixed.pcap $(D)/shifted.pcapng
	timeout 10 $(INSPECT) $(D)/mixed.pcap --compare $(D)/shifted.pcapng | jq -es 'length==1 and .[0].kind=="comparison" and .[0].same==15 and .[0].changed==0'
	# Raise the second DNS answer TTL by one. Check occurrence, owner and span.
	cp $(D)/dns-answers.pcap $(D)/ttl.pcap
	printf '\055' | dd of=$(D)/ttl.pcap bs=1 seek=139 count=1 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -r $(D)/ttl.pcap -Y 'frame.number==1' -T fields -e dns.resp.ttl | grep -Fxq '120,301,600'
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --compare $(D)/ttl.pcap | jq -es 'length==3 and .[0].first_byte==99 and .[0].layers==0 and .[0].fields==1 and .[1].kind=="field_difference" and .[1].name=="dns.answer.ttl" and .[1].before.value=="300" and .[1].after.value=="301" and .[1].after.offset==96 and .[1].after.layer==8 and .[2].same==1 and .[2].changed==1'
	# Equal-length ALPN bytes can change while all numeric fields match.
	cp $(SRC)/svcb.pcap $(D)/opaque.pcap
	printf '4' | dd of=$(D)/opaque.pcap bs=1 seek=152 count=1 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -r $(D)/opaque.pcap -Y 'frame.number==1' -T fields -e dns.svcb.svcparam.alpn | grep -Fxq 'h2,h4'
	timeout 10 $(INSPECT) $(SRC)/svcb.pcap --compare $(D)/opaque.pcap | jq -es 'length==2 and .[0].first_byte==112 and .[0].layers==0 and .[0].fields==0 and .[1].same==2 and .[1].changed==1'
	# A valid snaplen cut differs from an incomplete container.
	timeout 10 $(EDITCAP) -s 80 $(D)/dns-answers.pcap $(D)/cut.pcapng
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --compare $(D)/cut.pcapng | jq -es '.[0].after.status=="short" and .[0].first_byte==80 and .[0].layers>0 and ([.[]|select(.kind=="field_difference" and .name=="dns.answer.ttl" and .after==null)]|length)==3 and .[-1].changed==1'
	head -c -1 $(D)/cut.pcapng >$(D)/torn.pcapng
	status=0; timeout 10 $(INSPECT) $(D)/dns-answers.pcap --compare $(D)/torn.pcapng >$(D)/partial || status=$$?; test $$status = 5
	jq -es 'length>0 and all(.[]; .kind!="comparison")' $(D)/partial
	timeout 10 $(INSPECT) $(D)/dns.pcap --capture --where frame.number=1 >$(D)/one.pcap
	timeout 10 $(INSPECT) $(D)/one.pcap --compare $(D)/dns.pcap | jq -es 'length==2 and .[0].packet==2 and .[0].before==null and .[1].added==1'
	timeout 10 $(INSPECT) $(D)/dns.pcap --compare $(D)/one.pcap | jq -es 'length==2 and .[0].packet==2 and .[0].after==null and .[1].removed==1'
	status=0; timeout 10 $(INSPECT) $(D)/dns.pcap --compare $(D)/one.pcap --tree || status=$$?; test $$status = 2
	status=0; timeout 10 $(INSPECT) $(D)/dns.pcap --compare || status=$$?; test $$status = 2
	timeout 10 $(EDITCAP) -F pcapng -s 42 $(D)/dns.pcap $(D)/short.pcapng
	timeout 10 $(EDITCAP) -F pcapng -r -s 62 $(D)/mixed.pcap $(D)/tcp-short.pcapng 2
	for name in dns.pcap dns.pcapng short.pcapng mixed.pcap mixed.pcapng tcp-short.pcapng tcp.pcap links.pcapng tcp-options.pcap ipv6-options.pcap dns-answers.pcap ntp.pcap stun.pcap ndp.pcap; do \
	  capture=$(D)/$$name; \
	  timeout 10 $(TSHARK) -n -r "$$capture" $(CHECKSUMS) -T json $(addprefix -e ,$(FIELDS)) >"$$capture.tshark"; \
	  timeout 10 $(INSPECT) "$$capture" >"$$capture.jsonl"; \
	  jq -Sc --rawfile schema $(SRC)/fields.tsv -f $(SRC)/reference.jq "$$capture.tshark" >"$$capture.reference"; \
	  jq -Scf $(SRC)/observed.jq "$$capture.jsonl" >"$$capture.actual"; \
	  case $$name in stun.pcap|ndp.pcap) n=4;; ipv6-options.pcap) n=3;; links.*) n=6;; mixed.*) n=15;; tcp-short.*) n=1;; tcp.pcap) n=5;; *) n=2;; esac; \
	  test "$$(wc -l <"$$capture.actual")" = "$$n"; \
	  diff -u "$$capture.reference" "$$capture.actual"; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -T jsonraw --no-duplicate-keys >"$$capture.raw"; \
	  timeout 10 $(INSPECT) "$$capture" --tree >"$$capture.tree"; \
	  jq -es --slurpfile plain "$$capture.jsonl" --slurpfile raw "$$capture.raw" -f $(SRC)/tree.jq "$$capture.tree"; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -q -z io,phs >"$$capture.phs"; \
	  timeout 10 $(INSPECT) "$$capture" --stats >"$$capture.stats"; \
	  jq -es --slurpfile frames "$$capture.reference" --rawfile phs "$$capture.phs" -f $(SRC)/statistics.jq "$$capture.stats"; \
	done
	jq -es 'all(.[]; .status == "short" and all(.fields[]; .name | startswith("dns.") | not))' $(D)/short.pcapng.jsonl
	for capture in $(D)/dns.pcap $(D)/dns.pcapng; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -T json -e dns.qry.name -e dns.qry.type -e dns.response_to -e dns.time >"$$capture.dns-ref"; \
	  timeout 10 $(INSPECT) "$$capture" --dns >"$$capture.dns"; \
	  jq -es --slurpfile reference "$$capture.dns-ref" -f $(SRC)/dns.jq "$$capture.dns"; \
	  timeout 10 $(INSPECT) "$$capture" --capture --where dns.answer.ttl >"$$capture.selected"; \
	  timeout 10 $(TSHARK) -n -r "$$capture.selected" -T fields -e frame.time_epoch -e frame.len -e frame.cap_len -e dns.id -e dns.qry.name -e dns.resp.ttl >"$$capture.subset"; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y dns.resp.ttl -T fields -e frame.time_epoch -e frame.len -e frame.cap_len -e dns.id -e dns.qry.name -e dns.resp.ttl | cmp - "$$capture.subset"; \
	  test "$$(wc -l <"$$capture.subset")" = 1; \
	done
	timeout 10 $(INSPECT) $(D)/links.pcapng --capture --where 'sll.interface_index=7' >$(D)/selected-links.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/selected-links.pcapng -T fields -e frame.interface_id -e sll.ifindex -e frame.time_epoch -e frame.len >$(D)/selected-links.tsv
	timeout 10 $(TSHARK) -n -r $(D)/links.pcapng -Y 'sll.ifindex==7' -T fields -e frame.interface_id -e sll.ifindex -e frame.time_epoch -e frame.len | cmp - $(D)/selected-links.tsv
	test -s $(D)/selected-links.tsv
	timeout 10 $(TSHARK) -n -r $(D)/links.pcapng -Y 'frame.interface_id == 3 && frame.number >= 5 && frame.len > 70 && frame.cap_len >= 78' -T fields -e frame.number -e sll.ifindex >$(D)/metadata.reference.tsv
	timeout 10 $(INSPECT) $(D)/links.pcapng --tsv sll.interface_index --where 'frame.interface=3 && frame.number>=5 && frame.length>70 && frame.captured>=78' >$(D)/metadata.actual.tsv
	tail -n +2 $(D)/metadata.actual.tsv | diff -u $(D)/metadata.reference.tsv -
	test "$$(wc -l <$(D)/metadata.reference.tsv)" = 1
	timeout 10 $(TSHARK) -n -r $(D)/short.pcapng -Y 'frame.cap_len < frame.len' -T fields -e frame.number -e udp.srcport >$(D)/truncated.reference.tsv
	timeout 10 $(INSPECT) $(D)/short.pcapng --tsv udp.src_port --where 'frame.truncated=true && frame.status=short' >$(D)/truncated.actual.tsv
	tail -n +2 $(D)/truncated.actual.tsv | diff -u $(D)/truncated.reference.tsv -
	test "$$(wc -l <$(D)/truncated.reference.tsv)" = 2
	jq -e '.status == "short"' $(D)/tcp-short.pcapng.jsonl
	cut -f1 $(SRC)/fields.tsv | LC_ALL=C sort >$(D)/expected-names
	jq -r '.fields | keys[]' $(D)/dns.pcap.actual $(D)/mixed.pcap.actual $(D)/links.pcapng.actual $(D)/tcp-options.pcap.actual $(D)/ipv6-options.pcap.actual $(D)/dns-answers.pcap.actual $(D)/ntp.pcap.actual $(D)/stun.pcap.actual $(D)/ndp.pcap.actual | LC_ALL=C sort -u >$(D)/observed-names
	diff -u $(D)/expected-names $(D)/observed-names
	for name in dns.pcap dns.pcapng stun.pcap tcp.pcap export.pcap; do \
	  capture=$(D)/$$name; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -T json -e frame.number -e frame.time_epoch -e frame.len -e frame.cap_len -e ip.src -e ip.dst -e tcp.srcport -e tcp.dstport -e udp.srcport -e udp.dstport -e tcp.stream -e udp.stream -e tcp.analysis.initial_rtt >"$$capture.streams"; \
	  timeout 10 $(INSPECT) "$$capture" --conversations >"$$capture.flows"; \
	  timeout 10 $(INSPECT) "$$capture" --conversations --where 'frame.number=2' >"$$capture.match"; \
	  jq -es --slurpfile filtered "$$capture.match" --slurpfile reference "$$capture.streams" -f $(SRC)/conversations.jq "$$capture.flows"; \
	done
	timeout 10 $(INSPECT) $(D)/export.pcap --conversations --where 'udp' | jq -es 'length == 1 and .[0].conversations==0 and .[0].tracked_conversations==1'
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/application.pcap -Y 'tcp.stream == 1 && tcp.srcport == 443' -T fields -e frame.number -e tcp.srcport >$(D)/tcp-stream.reference
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --tsv tcp.src_port --where 'tcp.stream=1 && flow.first=9 && flow.reverse=true' >$(D)/tcp-stream.actual
	tail -n +2 $(D)/tcp-stream.actual | diff -u $(D)/tcp-stream.reference -
	test "$$(wc -l <$(D)/tcp-stream.reference)" = 2
	timeout 10 $(TSHARK) -n -r $(D)/stun.pcap -Y 'udp.stream >= 1' -T fields -e frame.number -e udp.srcport >$(D)/udp-stream.reference
	timeout 10 $(INSPECT) $(D)/stun.pcap --tsv udp.src_port --where 'udp.stream>=1 && flow.reverse=false && !tcp.stream' >$(D)/udp-stream.actual
	tail -n +2 $(D)/udp-stream.actual | diff -u $(D)/udp-stream.reference -
	test "$$(wc -l <$(D)/udp-stream.reference)" = 2
	timeout 10 $(INSPECT) $(D)/dns.pcapng --capture --where 'udp.stream=0 && flow.reverse=true' | cmp - $(D)/dns.pcapng.selected
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --capture --where 'tcp.stream=1' >$(D)/tcp-stream.pcap
	timeout 10 $(TSHARK) -n -r $(D)/tcp-stream.pcap -T fields -e frame.time_epoch -e frame.len -e tcp.seq_raw -e tcp.srcport >$(D)/stream-frames.actual
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/application.pcap -Y 'tcp.stream==1' -T fields -e frame.time_epoch -e frame.len -e tcp.seq_raw -e tcp.srcport | diff -u $(D)/stream-frames.actual -
	test "$$(wc -l <$(D)/stream-frames.actual)" = 6
	timeout 10 $(INSPECT) $(D)/tcp.pcap --follow 1 --hex >$(D)/follow.jsonl
	timeout 10 $(TSHARK) -n -r $(D)/tcp.pcap -T json -e frame.number -e tcp.stream -e frame.len -e frame.cap_len -e tcp.len -e tcp.seq_raw -e tcp.payload -e tcp.srcport >$(D)/follow.tshark
	jq -ne --slurpfile observed $(D)/follow.jsonl --slurpfile reference $(D)/follow.tshark -f $(SRC)/follow.jq
	for tuple in export:1:0 application:1:0 application:9:1 tcp:1:0; do \
	  IFS=: read -r name first stream <<<"$$tuple"; \
	  capture=tools/inspect/fixtures/$$name.pcap; target=$(D)/sequence-$$name-$$first; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -o tcp.relative_sequence_numbers:FALSE -Y "tcp.stream==$$stream" -T json -e frame.number -e tcp.seq_raw -e tcp.nxtseq -e tcp.ack_raw -e tcp.window_size_value -e tcp.len -e tcp.analysis.acks_frame -e tcp.analysis.ack_rtt -e tcp.analysis.lost_segment >"$$target.reference"; \
	  timeout 10 $(INSPECT) "$$capture" --follow "$$first" --sequence >"$$target.rows"; \
	  jq -es --argjson first "$$first" --slurpfile reference "$$target.reference" -f $(SRC)/sequence.jq "$$target.rows"; \
	done
	jq -es '.[-1].samples==6 and .[-1].pending==0 and .[3].acks_packet==3 and .[3].ack_rtt_ticks=="1000000"' $(D)/sequence-export-1.rows
	jq -es '.[-1].ahead==1 and .[-1].behind==2 and .[1].distance==1 and .[1].discarded==1 and .[-1].samples==0' $(D)/sequence-tcp-1.rows
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/export.pcap -q -z follow,tcp,raw,0 >$(D)/raw.tshark
	timeout 10 $(INSPECT) tools/inspect/fixtures/export.pcap --follow 1 --raw-a | od -An -tx1 -v | tr -d ' \n' >$(D)/raw-a
	timeout 10 $(INSPECT) tools/inspect/fixtures/export.pcap --follow 1 --raw-b | od -An -tx1 -v | tr -d ' \n' >$(D)/raw-b
	test -s $(D)/raw-a && test -s $(D)/raw-b
	grep -E '^[0-9a-f]+$$' $(D)/raw.tshark | tr -d '\n' | cmp - $(D)/raw-a
	grep -E '^[[:blank:]]+[0-9a-f]+$$' $(D)/raw.tshark | tr -d '\t \n' | cmp - $(D)/raw-b
	timeout 10 $(EDITCAP) -F pcapng tools/inspect/fixtures/export.pcap $(D)/raw.pcapng
	for side in a b; do timeout 10 $(INSPECT) $(D)/raw.pcapng --follow 1 --large --raw-$$side | od -An -tx1 -v | tr -d ' \n' | cmp - $(D)/raw-$$side; done
	for kind in udp tcp; do \
	  case $$kind in udp) capture=$(D)/dns.pcap;; tcp) capture=tools/inspect/fixtures/export.pcap;; esac; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -q -z "endpoints,$$kind" >$(D)/$$kind.endpoints; \
	  timeout 10 $(INSPECT) "$$capture" --endpoints >$(D)/$$kind.endpoint-rows; \
	  jq -es --rawfile endpoints $(D)/$$kind.endpoints -f $(SRC)/endpoints.jq $(D)/$$kind.endpoint-rows; \
	done
	timeout 10 $(TSHARK) -n -r $(D)/mixed.pcap -Y 'ipv6.src == 2001:db8::/32 && (vlan.id || udp.srcport > 1024) && !ipv6.fraghdr.ident' -T fields -e frame.number -e tcp.seq_raw -e udp.srcport >$(D)/mixed.reference.tsv
	timeout 10 $(INSPECT) $(D)/mixed.pcap --tsv tcp.seq,udp.src_port --where 'ipv6.src == 2001:db8::/32 && (vlan.tci || udp.src_port > 1024) && !ipv6.fragment_id' >$(D)/mixed.actual.tsv
	tail -n +2 $(D)/mixed.actual.tsv | diff -u $(D)/mixed.reference.tsv -
	timeout 10 $(TSHARK) -n -r $(D)/dns.pcap -Y 'ip.src == 192.0.2.0/24 && frame contains 65:78:61:6d:70:6c:65 && dns.resp.ttl >= 300' -T fields -e frame.number -e udp.srcport -e dns.resp.ttl >$(D)/dns.reference.tsv
	timeout 10 $(INSPECT) $(D)/dns.pcap --tsv udp.src_port,dns.answer.ttl --where 'ipv4.src == 192.0.2.0/24 && frame.contains=6578616d706c65 && dns.answer.ttl >= 300' >$(D)/dns.actual.tsv
	tail -n +2 $(D)/dns.actual.tsv | diff -u $(D)/dns.reference.tsv -
	timeout 10 $(TSHARK) -n -r $(D)/dns-answers.pcap -Y 'lower(dns.qry.name) == "example.test" && dns.aaaa == 2001:db8::/32 && dns.flags.response == 1' -T fields -e frame.number -e dns.resp.type -e dns.resp.ttl -e dns.resp.len >$(D)/answers.reference.tsv
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --tsv dns.answer.type,dns.answer.ttl,dns.answer.length --where 'dns.qname=EXAMPLE.test && dns.answer.aaaa=2001:db8::/32 && dns.flags.response=true' >$(D)/answers.actual.tsv
	tail -n +2 $(D)/answers.actual.tsv | diff -u $(D)/answers.reference.tsv -
	test "$$(wc -l <$(D)/answers.reference.tsv)" = 1
	timeout 10 $(TSHARK) -n -r $(D)/dns-answers.pcap -Y 'dns.qry.name matches "(^|[.])test$$" && dns.flags.rcode == 3' -T fields -e frame.number -e dns.flags.rcode >$(D)/negative.reference.tsv
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --tsv dns.rcode --where 'dns.qname_suffix=test && dns.rcode=3' >$(D)/negative.actual.tsv
	tail -n +2 $(D)/negative.actual.tsv | diff -u $(D)/negative.reference.tsv -
	test "$$(wc -l <$(D)/negative.reference.tsv)" = 1
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --follow 1 --http >$(D)/application.jsonl
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --follow 9 --tls >>$(D)/application.jsonl
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/application.pcap -T json -e frame.number -e http.request.method -e http.response.code -e websocket.opcode -e websocket.payload_length -e tls.record.content_type -e tls.record.length >$(D)/application.tshark
	jq -es --slurpfile tshark $(D)/application.tshark -f $(SRC)/application.jq $(D)/application.jsonl
	timeout 10 $(TSHARK) -n -r $(D)/tcp-options.pcap -Y 'tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.flags & 0xc0' -T fields -e frame.number -e tcp.options.mss_val -e tcp.options.wscale.shift -e tcp.options.timestamp.tsval >$(D)/options.reference.tsv
	timeout 10 $(INSPECT) $(D)/tcp-options.pcap --tsv tcp.options.mss,tcp.options.window_scale,tcp.options.timestamp --where 'tcp.flags.syn=true && tcp.flags.ack=false && tcp.flags & 0xc0' >$(D)/options.actual.tsv
	tail -n +2 $(D)/options.actual.tsv | diff -u $(D)/options.reference.tsv -
	test -s $(D)/options.reference.tsv
	timeout 10 $(INSPECT) tools/inspect/fixtures/fragments.pcapng >$(D)/fragment-records.jsonl
	timeout 10 $(INSPECT) tools/inspect/fixtures/fragments.pcapng --reassemble --where 'dns.id=0x1234' >$(D)/datagrams.jsonl
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/fragments.pcapng -o ip.defragment:FALSE -o ipv6.defragment:FALSE -T json -e ip.id -e ip.flags.mf -e ip.frag_offset -e ipv6.fraghdr.ident -e ipv6.fraghdr.more -e ipv6.fraghdr.offset -e ipv6.dstopts.len_oct >$(D)/fragment-wire.json
	for pair in '1 4' '5 6' '7 8'; do \
	  read -r first last <<<"$$pair"; \
	  timeout 10 $(EDITCAP) -F pcapng -r tools/inspect/fixtures/fragments.pcapng $(D)/pair-$$last.pcapng "$$first" "$$last"; \
	  timeout 10 $(TSHARK) -n -2 -r $(D)/pair-$$last.pcapng -o ip.defragment:TRUE -o ipv6.defragment:TRUE -o udp.check_checksum:TRUE -T json -e ip.fragment -e ipv6.fragment -e ip.reassembled.length -e ipv6.reassembled.length -e udp.srcport -e udp.dstport -e udp.checksum.status -e dns.id -e dns.qry.type >$(D)/pair-$$last.json; \
	  jq -es --argjson first "$$first" --argjson last "$$last" --slurpfile pair $(D)/pair-$$last.json --slurpfile records $(D)/fragment-records.jsonl --slurpfile wire $(D)/fragment-wire.json -f $(SRC)/fragments.jq $(D)/datagrams.jsonl; \
	done
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/http2.pcap -d tcp.port==38082,http2 -Y http2.type -T json -e frame.number -e tcp.srcport -e http2.type -e http2.flags -e http2.streamid -e http2.length -e http2.header.name -e http2.headers.method -e http2.headers.status >$(D)/http2-reference
	timeout 10 $(INSPECT) tools/inspect/fixtures/http2.pcap --follow 1 --http2 >$(D)/http2-observed
	jq -es --slurpfile reference $(D)/http2-reference -f $(SRC)/http2.jq $(D)/http2-observed
	timeout 10 $(INSPECT) $(SRC)/tcp-dns.pcap --follow 1 --dns >$(D)/tcp-dns.jsonl
	timeout 10 $(TSHARK) -n -2 -r $(SRC)/tcp-dns.pcap $(CHECKSUMS) -o tcp.desegment_tcp_streams:TRUE -o dns.desegment_dns_messages:TRUE -T json -e frame.number -e ip.checksum.status -e tcp.checksum.status -e dns.length -e dns.id -e dns.flags -e dns.qry.type -e dns.qry.class -e dns.response_to -e dns.count.answers -e dns.count.queries >$(D)/tcp-dns.tshark
	jq -es --slurpfile tshark $(D)/tcp-dns.tshark -f $(SRC)/tcp-dns.jq $(D)/tcp-dns.jsonl
	ulimit -s 6144 && timeout 10 $(INSPECT) $(SRC)/tcp-dns.pcap --follow 1 --full --dns >$(D)/tcp-dns-full.jsonl
	jq -es --slurpfile tshark $(D)/tcp-dns.tshark -f $(SRC)/tcp-dns.jq $(D)/tcp-dns-full.jsonl
	ulimit -s 6144 && timeout 10 $(INSPECT) tools/inspect/fixtures/objects.pcap --follow 1 --full --http >$(D)/full-http.jsonl
	jq -es '([.[]|select(.kind=="http")|[.request,.from,.start_packet,.end_packet,.payload,.chunked]]==[[1,"a",4,4,0,false],[1,"b",6,6,6,false],[2,"a",8,8,0,false],[2,"b",10,11,8198,true]]) and .[-1].status=="fin" and .[-1].consumed==8692' $(D)/full-http.jsonl
	timeout 10 $(TSHARK) -n -r $(SRC)/closed-ws.pcap $(CHECKSUMS) -Y 'tcp.checksum.status==1 && ip.checksum.status==1' -T fields -e frame.number | cmp - <(seq 1 10)
	timeout 10 $(TSHARK) -n -r $(SRC)/closed-ws.pcap -Y websocket -T fields -e frame.number -e websocket.opcode -e websocket.payload_length | awk -F '\t' '{n=split($$2,v,",");split($$3,l,",");for(i=1;i<=n;i++)print $$1 "\t" v[i] "\t" l[i]}' >$(D)/full-ws.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(SRC)/closed-ws.pcap --follow 1 --full --http >$(D)/full-ws.jsonl
	jq -r 'select(.kind=="websocket")|[.end_packet,.opcode,.payload]|@tsv' $(D)/full-ws.jsonl | diff -u $(D)/full-ws.reference -
	jq -es 'length==7 and .[0].start_packet==4 and .[0].end_packet==5 and .[1].status_code==101 and .[2].masked and .[-1].status=="fin" and .[-2].status=="fin"' $(D)/full-ws.jsonl
	timeout 10 $(INSPECT) $(SRC)/closed-ws.pcap --follow 1 --full --http2 | jq -es 'length==2 and all(.[]; .status=="invalid" and .items==0)'
	timeout 10 $(TSHARK) -n -r $(SRC)/tcp-dns.pcap -q -z 'io,stat,3,,tcp.len > 0' >$(D)/interval.reference
	timeout 10 $(INSPECT) $(SRC)/tcp-dns.pcap --interval 3 >$(D)/interval.jsonl
	timeout 10 $(INSPECT) $(SRC)/tcp-dns.pcap --interval 3 --where 'tcp.payload_length>0' >$(D)/filtered-interval.jsonl
	jq -es --rawfile reference $(D)/interval.reference --slurpfile filtered $(D)/filtered-interval.jsonl -f $(SRC)/interval.jq $(D)/interval.jsonl
	timeout 10 $(TSHARK) -n -r $(D)/mixed.pcap -Y 'eth && vlan && tcp && tcp.port==51201 && (ip.addr==198.51.100.55 || ipv6.addr==2001:db8:0:2::/64)' -T fields -e frame.number -e vlan.id -e vlan.priority >$(D)/vlan.reference.tsv
	timeout 10 $(INSPECT) $(D)/mixed.pcap --tsv vlan.id,vlan.priority --where 'eth && vlan && tcp && tcp.port=51201 && (ipv4.addr=198.51.100.55 || ipv6.addr=2001:db8:0:2::/64)' >$(D)/vlan.actual.tsv
	tail -n +2 $(D)/vlan.actual.tsv | diff -u $(D)/vlan.reference.tsv -
	test "$$(wc -l <$(D)/vlan.reference.tsv)" = 2
	timeout 10 $(TSHARK) -n -r $(D)/ipv6-options.pcap -Y 'ipv6 && (ipv6.fraghdr || ipv6.routing || ah)' -T fields -e frame.number -e ipv6.hlim >$(D)/extensions.reference.tsv
	timeout 10 $(INSPECT) $(D)/ipv6-options.pcap --tsv ipv6.hop_limit --where 'ipv6 && (ipv6.fragment || ipv6.routing || ipv6.authentication)' >$(D)/extensions.actual.tsv
	tail -n +2 $(D)/extensions.actual.tsv | diff -u $(D)/extensions.reference.tsv -
	test "$$(wc -l <$(D)/extensions.reference.tsv)" = 3
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/hello.pcap -d tcp.port==38443,tls -Y 'tls.handshake.type==1 || tls.handshake.type==2' -T json -e frame.number -e tls.handshake.type -e tls.handshake.length -e tls.handshake.version -e tls.handshake.ciphersuite -e tls.handshake.extensions.supported_version -e tls.handshake.extensions_alpn_str -e tls.handshake.extensions_server_name >$(D)/hellos-reference
	timeout 10 $(INSPECT) tools/inspect/fixtures/hello.pcap --follow 1 --tls >$(D)/hellos-observed
	timeout 10 $(INSPECT) tools/inspect/fixtures/hello.pcap --follow 14 --tls >>$(D)/hellos-observed
	jq -es --slurpfile packets $(D)/hellos-reference -f $(SRC)/hello.jq $(D)/hellos-observed
	ulimit -s 6144 && timeout 10 $(INSPECT) tools/inspect/fixtures/http2.pcap --follow 1 --full --http2 >$(D)/http2-full
	jq -c 'select(.kind=="http2")' $(D)/http2-observed | cmp - <(jq -c 'select(.kind=="http2")' $(D)/http2-full)
	jq -es '[.[]|select(.kind=="application_end" and .consumed==.available and .status=="fin")]|length==2' $(D)/http2-full
	ulimit -s 6144 && timeout 10 $(INSPECT) tools/inspect/fixtures/hello.pcap --follow 1 --full --tls >$(D)/hellos-full
	timeout 10 $(INSPECT) tools/inspect/fixtures/hello.pcap --follow 14 --full --tls >>$(D)/hellos-full
	jq -c 'select(.kind=="tls")' $(D)/hellos-observed | cmp - <(jq -c 'select(.kind=="tls")' $(D)/hellos-full)
	status=0; timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --follow 9 --full --tls >$(D)/no-fin || status=$$?; test $$status = 9; test ! -s $(D)/no-fin
	status=0; timeout 10 $(INSPECT) tools/inspect/fixtures/http2.pcap --follow 1 --full --hex || status=$$?; test $$status = 2
	status=0; timeout 10 $(INSPECT) tools/inspect/fixtures/http2.pcap --follow 1 --full || status=$$?; test $$status = 2
	timeout 10 $(TSHARK) -n -r $(D)/ntp.pcap -Y 'ntp && ntp.flags.mode==4 && ntp.stratum<16' -T fields -e frame.number -e ntp.flags.mode -e ntp.stratum >$(D)/ntp.reference.tsv
	timeout 10 $(INSPECT) $(D)/ntp.pcap --tsv ntp.mode,ntp.stratum --where 'ntp && ntp.mode==4 && ntp.stratum<16' >$(D)/ntp.actual.tsv
	tail -n +2 $(D)/ntp.actual.tsv | diff -u $(D)/ntp.reference.tsv -
	test "$$(wc -l <$(D)/ntp.reference.tsv)" = 1
	timeout 10 $(TSHARK) -n -r $(D)/stun.pcap -Y 'stun && (stun.att.ipv4==192.0.2.0/24 || stun.att.ipv6==2001:db8::/32)' -T fields -e frame.number -e stun.att.port >$(D)/stun.reference.tsv
	timeout 10 $(INSPECT) $(D)/stun.pcap --tsv stun.mapped.port --where 'stun && (stun.mapped.ipv4=192.0.2.0/24 || stun.mapped.ipv6=2001:db8::/32)' >$(D)/stun.actual.tsv
	tail -n +2 $(D)/stun.actual.tsv | diff -u $(D)/stun.reference.tsv -
	test "$$(wc -l <$(D)/stun.reference.tsv)" = 2
	timeout 10 $(TSHARK) -n -r $(D)/ndp.pcap -Y '(icmpv6.opt.prefix == 2001:db8::/32 && icmpv6.opt.prefix.flag.a==1) || (icmpv6.nd.na.target_address == fe80::2 && icmpv6.opt.target_linkaddr == 02:00:00:00:00:02)' -T fields -e frame.number -e icmpv6.type -e icmpv6.opt.type >$(D)/ndp.reference.tsv
	timeout 10 $(INSPECT) $(D)/ndp.pcap --tsv icmp.type,ndp.option.type --where 'ndp && ((ndp.prefix=2001:db8::/32 && ndp.prefix.autonomous=true) || (ndp.target=fe80::2 && ndp.target_mac=02:00:00:00:00:02))' >$(D)/ndp.actual.tsv
	tail -n +2 $(D)/ndp.actual.tsv | diff -u $(D)/ndp.reference.tsv -
	test "$$(wc -l <$(D)/ndp.reference.tsv)" = 2
	timeout 10 $(TSHARK) -n -r $(SRC)/svcb.pcap -T fields -e frame.number -e dns.svcb.svcpriority -e dns.svcb.svcparam.key -e dns.svcb.svcparam.mandatory.key -e dns.svcb.svcparam.alpn.length -e dns.svcb.svcparam.port >$(D)/svcb.reference
	timeout 10 $(INSPECT) $(SRC)/svcb.pcap --tsv dns.svcb.priority,dns.svcb.param.key,dns.svcb.mandatory.key,dns.svcb.alpn.length,dns.svcb.port --where 'dns.svcb && frame.status=ok && ipv4.checksum_valid=true' >$(D)/svcb.actual
	tail -n +2 $(D)/svcb.actual | diff -u $(D)/svcb.reference -
	test "$$(wc -l <$(D)/svcb.reference)" = 3
	timeout 10 $(TSHARK) -n -r $(SRC)/svcb.pcap -Y 'dns.svcb.targetname == "edge.fixture.test" && dns.svcb.svcparam.alpn == "h3" && dns.svcb.svcparam.ipv4hint.ip == 192.0.2.2 && dns.svcb.svcparam.ipv6hint.ip == 2001:db8::/32' -T fields -e frame.number >$(D)/service.reference
	timeout 10 $(INSPECT) $(SRC)/svcb.pcap --tree --where 'dns.svcb.target=EDGE.fixture.test && dns.svcb.alpn=h3 && dns.svcb.ipv4_hint=192.0.2.2 && dns.svcb.ipv6_hint=2001:db8::/32' >$(D)/service.jsonl
	jq -r .packet $(D)/service.jsonl | diff -u $(D)/service.reference -
	jq -es 'length==1 and .[0].layers[-1].name=="dns.svcb" and .[0].layers[-1].offset==74 and .[0].layers[-1].parent==.[0].layers[-2].id and .[0].layers[-2].name=="dns.answer"' $(D)/service.jsonl
	! grep -E 'fixture|edge|h[23]' $(D)/service.jsonl
	timeout 10 $(INSPECT) $(SRC)/svcb.pcap --where 'dns.svcb.priority=0 && dns.svcb.target=svc.fixture.test && !dns.svcb.alpn' | jq -es 'map(.packet)==[2]'
	timeout 10 $(INSPECT) $(SRC)/svcb.pcap --where 'dns.svcb.alpn=dot && dns.svcb.port=853 && dns.svcb.target=.' | jq -es 'map(.packet)==[3]'
	timeout 10 $(TSHARK) -n -r $(SRC)/icmp-quotes.pcap -o tcp.relative_sequence_numbers:FALSE -T fields -e frame.number -e udp.srcport -e udp.dstport -e udp.length -e tcp.srcport -e tcp.dstport -e tcp.seq -e icmpv6.echo.sequence_number >$(D)/quotes.reference
	timeout 10 $(INSPECT) $(SRC)/icmp-quotes.pcap --tsv icmp.quote.udp.src_port,icmp.quote.udp.dst_port,icmp.quote.udp.length,icmp.quote.tcp.src_port,icmp.quote.tcp.dst_port,icmp.quote.tcp.seq,icmp.quote.echo.sequence --where 'icmp.quote && !tcp && !udp && icmp.checksum_status=2 && frame.status=ok' >$(D)/quotes.actual
	tail -n +2 $(D)/quotes.actual | diff -u $(D)/quotes.reference -
	test "$$(wc -l <$(D)/quotes.reference)" = 4
	timeout 10 $(TSHARK) -n -r $(SRC)/icmp-quotes.pcap -Y '(ip.dst==198.51.100.0/24 && tcp.dstport==443) || (ipv6.dst==2001:db8::53 && udp.dstport==443) || icmpv6.echo.identifier==0x1234' -T fields -e frame.number >$(D)/quoted-addresses.reference
	timeout 10 $(INSPECT) $(SRC)/icmp-quotes.pcap --where '(icmp.quote.ipv4.dst=198.51.100.0/24 && icmp.quote.tcp.dst_port=443) || (icmp.quote.ipv6.dst=2001:db8::53 && icmp.quote.udp.dst_port=443) || icmp.quote.echo.identifier=0x1234' | jq -r .packet | diff -u $(D)/quoted-addresses.reference -
	test "$$(wc -l <$(D)/quoted-addresses.reference)" = 3
	timeout 10 $(INSPECT) $(SRC)/icmp-quotes.pcap --conversations | jq -es 'length==1 and .[0].conversations==0 and .[0].skipped_packets==4'
	timeout 10 $(TSHARK) -n -r $(D)/mixed.pcap -Y '(udp.port in {53,67..70} or tcp.port in {80,443,51200..51300}) and not frame.number in {1..2,10}' -T fields -e frame.number -e udp.srcport -e tcp.srcport >$(D)/membership.reference
	timeout 10 $(INSPECT) $(D)/mixed.pcap --tsv udp.src_port,tcp.src_port --where '(udp.port in {53,67..70} or tcp.port in {80,443,51200..51300}) and not frame.number in {1..2,10}' >$(D)/membership.actual
	tail -n +2 $(D)/membership.actual | diff -u $(D)/membership.reference -
	test "$$(wc -l <$(D)/membership.reference)" = 3
	timeout 10 $(TSHARK) -n -r $(D)/mixed.pcap -Y 'frame.number in {1,3..8} and (ip.src in {192.0.2.0/24,198.51.100.0/24} or ipv6.src in {2001:db8::/32,::1})' -T fields -e frame.number >$(D)/prefixes.reference
	timeout 10 $(INSPECT) $(D)/mixed.pcap --where 'frame.number in {1,3..8} and (ipv4.src in {192.0.2.0/24,198.51.100.0/24} or ipv6.src in {2001:db8::/32,::1})' | jq -r .packet | diff -u $(D)/prefixes.reference -
	test "$$(wc -l <$(D)/prefixes.reference)" = 6
	timeout 10 $(INSPECT) $(D)/mixed.pcap --where 'vlan.tci in {26000..41000}' >$(D)/vlan-between
	test ! -s $(D)/vlan-between
	timeout 10 $(TSHARK) -n -r tools/inspect/fixtures/application.pcap -Y 'tcp.stream==1' -T fields -e frame.number -e tcp.stream -e frame.len -e frame.cap_len -e tcp.srcport -e tcp.dstport >$(D)/flow-columns.reference
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --tsv tcp.stream,frame.length,frame.captured,tcp.src_port,tcp.dst_port --where 'tcp.stream=1' >$(D)/flow-columns.actual
	tail -n +2 $(D)/flow-columns.actual | diff -u $(D)/flow-columns.reference -
	test "$$(wc -l <$(D)/flow-columns.reference)" = 6
	jq -r '.[0] | [..|objects|select(has("dns.resp.ttl_raw"))|.["dns.resp.ttl_raw"]] | [1,length,(map(.[1])|join(",")),(map(.[2])|join(",")),.[1][1]] | @tsv' $(D)/dns-answers.pcap.raw >$(D)/ttl-spans.reference
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --tsv 'dns.answer.ttl@count,dns.answer.ttl@offset,dns.answer.ttl@length,dns.answer.ttl[1]@offset' --where 'frame.number=1' >$(D)/ttl-spans.actual
	tail -n +2 $(D)/ttl-spans.actual | diff -u $(D)/ttl-spans.reference -
	printf 'packet\tdns.answer.ttl[0]\tdns.answer.ttl[2]\tdns.answer.ttl[3]\n1\t120\t600\t\n2\t\t\t\n' >$(D)/ttl-indices
	timeout 10 $(INSPECT) $(D)/dns-answers.pcap --tsv 'dns.answer.ttl[0],dns.answer.ttl[2],dns.answer.ttl[3]' | cmp - $(D)/ttl-indices
	jq -es 'all(.[]; (.tsv|type)=="boolean") and all(.[]|select(.id or .name=="flow.first" or .name=="frame.time_ticks"); .tsv)' $(D)/filter-catalog
	timeout 10 $(INSPECT) tools/inspect/fixtures/section-selection.pcapng --tsv frame.section,frame.interface,frame.offset,frame.time_ticks,frame.resolution,frame.status >$(D)/section-columns
	printf 'packet\tframe.section\tframe.interface\tframe.offset\tframe.time_ticks\tframe.resolution\tframe.status\n1\t0\t0\t60\t\t\tshort\n2\t1\t0\t200\t66051\t138\tshort\n' | cmp - $(D)/section-columns

include tests/differential/quic.mk
compare: quic

.PHONY: quic-flight
compare: quic-flight
quic-flight:
	$(MAKE) -s -f tests/differential/quic-flight.mk check

include tests/differential/clock.mk
compare: clocks

include tests/differential/events.mk
include tests/differential/timeline.mk
include tests/differential/application-flows.mk
include tests/differential/resp/check.mk
include tests/differential/git/check.mk
include tests/differential/latency.mk
.PHONY: event-fields
compare: event-fields
event-fields:
	$(MAKE) -s -f tests/differential/event-fields.mk check
include tests/differential/tcp-analysis.mk
include tests/differential/tcp-links.mk
include tests/differential/tcp-idle.mk
include tests/differential/tcp-coverage.mk
include tests/differential/event-intervals.mk
include tests/differential/measures.mk
include tests/differential/fractional.mk
.PHONY: sse-events
compare: sse-events
sse-events:
	$(MAKE) -s -f tests/differential/sse-peer.mk offline
	$(MAKE) -s -f tests/differential/sse-data.mk offline
.PHONY: proxy-events
compare: proxy-events
proxy-events:
	$(MAKE) -s -f tests/differential/proxy-peer.mk offline
include tests/differential/joins.mk
include tests/differential/headers.mk
include tests/differential/mask.mk
include tests/differential/alignment.mk
include tests/differential/clocks.mk
compare: tls-events

include tests/differential/http2-objects.mk
compare: http2-objects

.PHONY: mqtt-exchanges
compare: mqtt-exchanges
mqtt-exchanges:
	$(MAKE) -s -f tests/differential/mqtt-exchanges.mk check

.PHONY: mqtt-pairs
compare: mqtt-pairs
mqtt-pairs:
	$(MAKE) -s -f tests/differential/mqtt-pairs.mk check

.PHONY: tls-time
compare: tls-time
tls-time:
	$(MAKE) -s -f tests/differential/tls-time.mk offline

.PHONY: tls-controls
compare: tls-controls
tls-controls:
	$(MAKE) -s -f tests/differential/tls-controls.mk offline

.PHONY: tls-certificates
compare: tls-certificates
tls-certificates:
	$(MAKE) -s -f tests/differential/certificate-peer.mk offline

.PHONY: mqtt5-events
compare: mqtt5-events
mqtt5-events:
	$(MAKE) -s -f tests/differential/mqtt5-peer.mk offline

.PHONY: mqtt-messages
compare: mqtt-messages
mqtt-messages:
	$(MAKE) -s -f tests/differential/mqtt-peer.mk offline

.PHONY: websocket-messages
compare: websocket-messages
websocket-messages:
	$(MAKE) -s -f tests/differential/ws-peer.mk offline

include tests/differential/metadata.mk
include tests/differential/names.mk
include tests/differential/event-capture.mk
include tests/differential/flow-capture.mk
include tests/differential/exchange-capture.mk
include tests/differential/dns-exchanges.mk

.PHONY: dns-fallback
compare: dns-fallback
dns-fallback:
	$(MAKE) -s -f tests/differential/dns-fallback/Makefile check

include tests/differential/udp-exchanges.mk
compare: names
compare: metadata

include tests/differential/query.mk
include tests/differential/payloads.mk

.PHONY: tcp-windows
compare: tcp-windows
tcp-windows:
	mkdir -p $(D)
	for sample in window stalled; do \
	  gzip -dc $(SRC)/$$sample.pcap.gz >$(D)/$$sample.pcap; \
	  timeout 10 $(TSHARK) -n -r $(D)/$$sample.pcap -T fields -e frame.number -e tcp.window_size_value -e tcp.window_size_scalefactor -e tcp.window_size -e tcp.analysis.bytes_in_flight -e tcp.analysis.window_full -e tcp.analysis.zero_window -e tcp.analysis.zero_window_probe -e tcp.analysis.window_update >$(D)/$$sample.tsv; \
	  timeout 10 $(INSPECT) $(D)/$$sample.pcap --follow 1 --sequence >$(D)/$$sample.jsonl; \
	  jq -r 'select(.kind=="tcp_sequence") | [.packet,.window,.window_factor,.effective_window,.bytes_in_flight, (.window_full,.zero_window,.zero_window_probe,.window_update | if . then 1 else null end)] | @tsv' $(D)/$$sample.jsonl | diff -u $(D)/$$sample.tsv -; \
	done
	jq -es 'length==23 and .[2].window_factor==1024 and .[14].bytes_in_flight==2048 and .[14].window_full' $(D)/window.jsonl
	jq -es 'length==170 and .[68].bytes_in_flight==2048 and .[69].zero_window and .[71].zero_window and .[73].window_update' $(D)/stalled.jsonl

include tests/differential/mdns.mk
include tests/differential/edns.mk
include tests/differential/turn.mk
include tests/differential/turn-events.mk
compare: mdns
include tests/differential/expert.mk
include tests/differential/routed/compare.mk
