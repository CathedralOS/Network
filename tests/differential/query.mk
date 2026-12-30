.PHONY: occurrences
compare: occurrences
OCCURRENCES = tests/differential/dns-answers.pcap
occurrences:
	mkdir -p $(D)
	for term in 'count(dns.resp.ttl)==0' 'count(dns.resp.ttl)>2' 'min(dns.resp.ttl)==120 && max(dns.resp.ttl)==600' 'all dns.resp.ttl>100' 'all dns.resp.ttl>200' 'any dns.resp.ttl<300'; do \
	  timeout 10 $(TSHARK) -n -r $(OCCURRENCES) -Y "$$term" -T fields -e frame.number -e dns.resp.ttl >$(D)/occurrences.reference; \
	  query=$$(echo "$$term" | sed 's/dns\.resp\.ttl/dns.answer.ttl/g'); \
	  timeout 10 $(INSPECT) $(OCCURRENCES) --tsv dns.answer.ttl --where "$$query" | tail -n+2 | diff -u $(D)/occurrences.reference -; \
	done
	timeout 10 $(INSPECT) $(OCCURRENCES) --tsv 'dns.answer.ttl[1],dns.answer.ttl[1]@offset,dns.answer.ttl[1]@length,dns.answer.ttl@count' --where 'dns.answer.ttl[1] in {300..500} && dns.answer.ttl[1]@offset=96 && dns.answer.ttl[1]@length=4 && dns.answer.ttl@count=3' | tail -n+2 | cmp - <(printf '1\t300\t96\t4\t3\n')
	timeout 10 $(INSPECT) tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id,dns.answer.ttl --where 'count(dns.answer.ttl)==1 && count(tcp.src_port)==1 && dns.qtype[0]@offset=26' | tail -n+2 | cmp - <(printf '6\t45057\t300\n')
	timeout 10 $(INSPECT) --filters | jq -es 'all(.[]|select(.id); .indexed==true and .quantifiers==["any","all"] and .attributes==["offset","length","count"] and .functions[0]=="count") and all(.[]|select(has("id")|not);has("indexed")|not)'
	for expr in 'count(unknown)=0' 'all dns.id in {1,2}' 'dns.id[0]@count=0' 'dns.id[-1]' 'min(dns.qname)=1'; do \
	  rc=0;timeout 10 $(INSPECT) $(OCCURRENCES) --where "$$expr" >$(D)/occurrence-bad 2>/dev/null || rc=$$?;test $$rc = 2 && test ! -s $(D)/occurrence-bad || exit 1; \
	done

.PHONY: values
compare: values
values:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(OCCURRENCES) -Y dns.resp.ttl -T fields -e dns.resp.ttl | tr ',' '\n' | sort | uniq -c | awk '{print $$2 "\t" $$1}' >$(D)/field-values.reference
	timeout 10 $(INSPECT) $(OCCURRENCES) --values dns.answer.ttl >$(D)/field-values.jsonl
	jq -r 'select(.kind=="field_value")|[.value,.occurrences]|@tsv' $(D)/field-values.jsonl | sort | diff -u $(D)/field-values.reference -
	jq -es 'length==4 and .[0].value=="120" and .[1].value=="300" and .[2].value=="600" and .[-1].kind=="field_summary" and .[-1].rows==2 and .[-1].missing==1 and .[-1].occurrences==3' $(D)/field-values.jsonl
	timeout 10 $(INSPECT) $(OCCURRENCES) --values 'dns.answer.ttl[1]@offset' --where 'min(dns.answer.ttl)<200' | jq -es 'length==2 and .[0].value=="96" and .[0].field=="dns.answer.ttl[1]@offset" and .[1].rows==1'
	ulimit -s 6144 && timeout 10 $(INSPECT) tests/differential/tcp-dns.pcap --decode dns 53 --values dns.qclass | jq -es 'length==3 and .[0].value=="1" and .[0].rows==4 and .[0].packets==3 and .[0].first_packet==4 and .[0].last_packet==6 and .[2].kind=="dns_tcp_summary" and .[2].messages==4'
	ulimit -s 6144 && timeout 10 $(INSPECT) $(MQTT_INPUT) --decode mqtt 19883 --values mqtt.qos --where 'mqtt.topic="local/data"' | jq -es 'length==5 and [.[0:3][].value]==["0","1","2"] and all(.[0:3][]; .occurrences==2) and .[3].rows==6 and .[4].controls==23'
	ulimit -s 6144 && timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --values http.request.method | jq -es 'length==3 and .[0].symbol=="GET" and .[0].occurrences==2 and .[1].missing==2'
	timeout 10 $(INSPECT) $(OCCURRENCES) --values frame.status --where 'frame.number>9' | jq -es 'length==1 and .[0].rows==0 and .[0].retained==0'
	{ head -c24 $(WS_INPUT); for i in {1..26};do tail -c+25 $(WS_INPUT);done; } >$(D)/many-values.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/many-values.pcap --values frame.number >$(D)/many-values.jsonl 2>/dev/null || rc=$$?; test $$rc = 4
	jq -es 'length==257 and .[0].value=="1" and .[255].value=="256" and .[-1].rows==260 and .[-1].omitted_occurrences==4' $(D)/many-values.jsonl
	for args in '--values' '--values dns.id,dns.qtype' '--values frame.time_epoch' '--values tls.record.length' '--decode mqtt 19883 --values mqtt.topic' '--decode http 80 --values mqtt.qos';do \
	  rc=0; timeout 10 $(INSPECT) $(MQTT_INPUT) $$args >$(D)/values-bad 2>/dev/null || rc=$$?;test $$rc = 2 && test ! -s $(D)/values-bad || exit 1; \
	done

.PHONY: contains
compare: contains
contains:
	mkdir -p $(D)
	for item in \
	  'tools/inspect/fixtures/objects.pcap|tcp.payload contains "GET "' \
	  'tools/inspect/fixtures/objects.pcap|tcp contains 94:c0 && !(tcp.payload contains 94:c0)' \
	  'tools/inspect/fixtures/objects.pcap|frame contains "Host:"' \
	  'tests/replay/dns.pcap|udp.payload contains 65:78' \
	  'tests/replay/dns.pcap|udp contains 00:35' \
	  'tests/replay/dns.pcap|dns contains "example"' \
	  'tests/replay/dns.pcap|ip contains c0:00:02' \
	  'tests/differential/ipv6-options.pcap|ipv6 contains 20:01:0d:b8'; do \
	  capture=$${item%%|*}; term=$${item#*|}; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y "$$term" -T fields -e frame.number >$(D)/contains.reference; \
	  test -s $(D)/contains.reference; \
	  query=$$(printf '%s' "$$term" | sed 's/^ip /ipv4 /'); \
	  timeout 10 $(INSPECT) "$$capture" --tsv frame.length --where "$$query" | tail -n+2 | cut -f1 | diff -u $(D)/contains.reference -; \
	done
	# The DNS message crosses TCP segment boundaries. Payload searches stay packet-local.
	for scope in dns tcp.payload; do \
	  term="$$scope contains b0:01:81:80:00:01:00:01"; \
	  timeout 10 $(TSHARK) -n -r tests/differential/tcp-dns.pcap -Y "$$term" -T fields -e frame.number >$(D)/contains.reference; \
	  timeout 10 $(INSPECT) tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id --where "$$term" | tail -n+2 | cut -f1 | diff -u $(D)/contains.reference -; \
	done
	timeout 10 $(INSPECT) --filters | jq -es '[.[]|select(.infix=="contains")] | length==8 and all(.[]; .max_bytes==64 and (.bare or .tsv or .values|not))'

.PHONY: field-comparisons
compare: field-comparisons
field-comparisons:
	mkdir -p $(D)
	for term in 'frame.len == frame.cap_len' 'ip.src != ip.dst' 'udp.srcport < udp.dstport' \
	    'dns.resp.ttl > frame.len' 'count(dns.resp.ttl)>count(dns.qry.type)' \
	    'all dns.resp.ttl>=min(dns.resp.ttl)' 'all dns.resp.ttl>=dns.resp.ttl' \
	    'max(dns.resp.ttl)>min(dns.resp.ttl)'; do \
	  timeout 10 $(TSHARK) -n -r $(OCCURRENCES) -Y "$$term" -T fields -e frame.number >$(D)/field-comparisons.reference; \
	  query=$$(printf '%s' "$$term" | sed 's/frame\.len/frame.length/g; s/frame\.cap_len/frame.captured/g; s/ip\./ipv4./g; s/udp\.srcport/udp.src_port/g; s/udp\.dstport/udp.dst_port/g; s/dns\.resp\.ttl/dns.answer.ttl/g; s/dns\.qry\.type/dns.qtype/g'); \
	  timeout 10 $(INSPECT) $(OCCURRENCES) --tsv frame.length --where "$$query" | tail -n+2 | cut -f1 | diff -u $(D)/field-comparisons.reference -; \
	done
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y 'frame.len >= tls.record.length' -T fields -e frame.number >$(D)/tls-lengths.reference
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tls.record.length --where 'frame.length>=tls.record.length' | tail -n+2 | cut -f1 | uniq | diff -u $(D)/tls-lengths.reference -
	timeout 10 $(INSPECT) tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id --where 'dns.id>tcp.src_port && frame.number>flow.first' | tail -n+2 | cmp - <(printf '5\t45058\n6\t45057\n')
	timeout 10 $(INSPECT) --filters | jq -es 'all(.[]|select(.type=="unsigned");.field_operators==["=","==","!=","<","<=",">",">="]) and all(.[]|select(.type=="ipv6");.field_operators==["=","==","!="]) and all(.[]|select(.sensitive);has("field_operators")|not)'
	for term in 'ipv4.src == ipv6.dst' 'dns.id == dns.unknown' 'udp.src_port == frame.truncated' 'frame.length>=tls.record.length' 'udp.src_port==http.host' 'frame.status<frame.status';do \
	  rc=0;timeout 10 $(INSPECT) $(OCCURRENCES) --where "$$term" >$(D)/bad-comparison 2>/dev/null || rc=$$?;test $$rc = 2 && test ! -s $(D)/bad-comparison || exit 1; \
	done

.PHONY: value-capacity
compare: value-capacity
value-capacity: values
	ulimit -s 6144 && timeout 10 $(INSPECT) $(D)/many-values.pcap --values frame.number --capacity 260 >$(D)/all-values.jsonl
	jq -es 'length==261 and .[0].value=="1" and .[259].value=="260" and .[-1].retained==260 and .[-1].omitted_occurrences==0' $(D)/all-values.jsonl
	rc=0; timeout 10 $(INSPECT) $(D)/many-values.pcap --values frame.number --capacity 256 >$(D)/expanded-limit.jsonl 2>/dev/null || rc=$$?; test $$rc = 4
	cmp $(D)/many-values.jsonl $(D)/expanded-limit.jsonl
	for args in '$(OCCURRENCES) --values dns.answer.ttl' '$(TLS_INPUT) --decode tls 38443 --values tls.record.length' \
	    '$(HTTP_INPUT) --decode http 38080 --values http.request.method' '$(H2_INPUT) --decode http2 38082 --values http2.streamid' \
	    '$(MQTT_INPUT) --decode mqtt 19883 --values mqtt.qos' '$(TCP_DNS_INPUT) --decode dns 53 --values dns.qclass' \
	    '$(WS_INPUT) --decode websocket 80 --values websocket.opcode'; do \
	  ulimit -s 6144; \
	  timeout 10 $(INSPECT) $$args --where 'frame.number>=1' >$(D)/capacity.compact; \
	  timeout 10 $(INSPECT) $$args --capacity 8191 --where 'frame.number>=1' | cmp - $(D)/capacity.compact; \
	done
	for args in '--values dns.id --capacity' '--values dns.id --capacity 0' '--values dns.id --capacity -1' \
	    '--values dns.id --capacity 1048577' '--values dns.id --capacity 18446744073709551616' \
	    '--values dns.id --capacity 1 extra' '--values dns.id --capacity 1 --capacity 2' \
	    '--tsv dns.id --capacity 1' '--decode dns 53 --capacity 1' '--decode mqtt 19883 --tsv mqtt.qos --capacity 1';do \
	  rc=0;timeout 10 $(INSPECT) $(MQTT_INPUT) $$args >$(D)/capacity-bad 2>/dev/null || rc=$$?;test $$rc = 2 && test ! -s $(D)/capacity-bad || exit 1; \
	done
	rc=0; (ulimit -v 32768 && timeout 10 $(INSPECT) $(OCCURRENCES) --values dns.id --capacity 1048576) >$(D)/capacity-bad 2>$(D)/capacity-refused || rc=$$?; test $$rc = 4 && test ! -s $(D)/capacity-bad
	grep -Fq 'cannot allocate value index' $(D)/capacity-refused
