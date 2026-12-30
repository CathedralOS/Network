.PHONY: tls-events
TLS_INPUT = tools/inspect/fixtures/hello.pcap
tls-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y 'tls.handshake.type in {1,2}' -T fields -E occurrence=f -e frame.number -e tcp.stream -e tls.handshake.type -e tls.handshake.length -e tls.record.length >$(D)/event-hellos.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tcp.stream,tls.handshake.type,tls.handshake.length,tls.record.length --where 'tcp.port=38443 && tls.handshake.type in {1,2}' >$(D)/event-hellos.tsv
	test "$$(wc -l <$(D)/event-hellos.reference)" = 4
	tail -n+2 $(D)/event-hellos.tsv | diff -u $(D)/event-hellos.reference -
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y tls.record.length -T fields -e frame.number -e tls.record.length | awk -F '\t' '{n=split($$2,v,","); for(i=1;i<=n;i++) print $$1 "\t" v[i]}' >$(D)/event-records.reference
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tls.record.length | tail -n+2 | diff -u $(D)/event-records.reference -
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --where 'tls.handshake.offered_tls13=true && tls.handshake.alpn_h2 && !flow.reverse=true' | jq -es 'length==2 and .[0].packet==4 and .[0]["tls.handshake.server_name_length"]==12 and .[1].kind=="tls_summary" and .[1].selected==1 and .[1].records==23 and .[1].hellos==4 and .[1].fin==4'
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv flow.first,tls.handshake.selected_version,tls.handshake.ciphersuite --where 'flow.reverse=true && tls.handshake.type=2' | tail -n+2 | cmp - <(printf '6\t1\t772\t4866\n19\t14\t\t49196\n')
	timeout 10 $(EDITCAP) $(TLS_INPUT) $(D)/event-gap.pcapng 4
	timeout 10 $(INSPECT) $(D)/event-gap.pcapng --decode tls 38443 | jq -es '.[-1].gap==1 and .[-1].fin==3 and .[-1].hellos==3'
	timeout 10 $(EDITCAP) $(TLS_INPUT) $(D)/event-mid.pcapng 1
	timeout 10 $(INSPECT) $(D)/event-mid.pcapng --decode tls 38443 | jq -es '.[-1].midstream==1 and .[-1].fin==3'
	timeout 10 $(EDITCAP) -s 110 $(TLS_INPUT) $(D)/event-cut.pcapng
	timeout 10 $(INSPECT) $(D)/event-cut.pcapng --decode tls 38443 | jq -es 'length==1 and .[0].truncated==4 and .[0].records==0'
	timeout 10 $(INSPECT) --filters | jq -es -f tests/differential/tls-fields.jq
	for args in '--where tls.record.length' '--tsv tls.handshake.type' '--decode tls 0' '--decode tls 65536' '--decode tls 443 --tsv' '--decode unknown 443' '--decode tls 443 --tsv tls.record.length@offset' '--decode tls 443 --where tls.unknown'; do \
	  rc=0; timeout 10 $(INSPECT) $(TLS_INPUT) $$args >$(D)/event-bad 2>/dev/null || rc=$$?; test "$$rc" = 2 && test ! -s $(D)/event-bad || exit 1; \
	done

include tests/differential/midstream.mk

.PHONY: reordered-payload
compare: reordered-payload
reordered-payload:
	$(MAKE) -s -f tests/differential/reorder.mk check

.PHONY: reordered-timeline
compare: reordered-timeline
reordered-timeline: reordered-payload
	$(MAKE) -s -f tests/differential/reorder-timeline.mk check

.PHONY: repeated-payload
compare: repeated-payload
repeated-payload:
	$(MAKE) -s -f tests/differential/retransmissions.mk check

.PHONY: http-events
compare: http-events
HTTP_INPUT = tools/inspect/fixtures/objects.pcap
http-events:
	mkdir -p $(D)
	{ cat $(HTTP_INPUT); tail -c+25 $(HTTP_INPUT); } >$(D)/http-reuse.pcap
	timeout 10 $(TSHARK) -n -r $(D)/http-reuse.pcap -d tcp.port==38080,http -Y 'http.request.method=="GET" || http.response.code==200' -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http.request_in -e http.content_length -e http.time >$(D)/http-events.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --tsv tcp.stream,http.request.method,http.response.code,http.request_in,http.content_length,http.time --where 'http.request.method=="GET" || http.response.code==200' >$(D)/http-events.tsv
	test "$$(wc -l <$(D)/http-events.reference)" = 8
	tail -n+2 $(D)/http-events.tsv | diff -u $(D)/http-events.reference -
	timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --where 'tcp.stream=1 && http.response.request_method in {GET,POST} && http.chunked=true' | jq -es 'length==2 and .[0].packet==27 and .[0]["http.request_in"]==24 and .[0]["http.body_length"]==8198 and .[0]["http.request_number"]==2 and .[0]["http.start_packet"]==26 and .[1].kind=="http_summary" and .[1].conversations==2 and .[1].selected==1 and .[1].pending==0 and .[1].fin==4'
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --decode http 80 | jq -es 'length==3 and .[0]["http.start_packet"]==4 and .[0]["http.request.method"]=="GET" and .[1]["http.response.code"]==101 and .[1]["http.tunnel"]==1 and .[1]["http.request_in"]==5 and .[2].handoff==2'
	timeout 10 $(INSPECT) tests/cathedral_http/exchange.pcap --decode http 18181 --where 'http.response.code in {200..299}' | jq -es 'length==2 and .[0]["http.request_in"]==16 and .[0]["http.body_length"]==8 and .[1].overlap==0 and .[1].duplicate_segments==1 and .[1].verified_repeat_bytes==65'
	timeout 10 $(INSPECT) --filters | jq -es 'any(.scope=="http" and .name=="http.request_in") and all(.[]|select(.scope=="http"); .tsv==true)'
	timeout 10 $(INSPECT) --filters | jq -es 'any(.name=="http.time" and .type=="duration_seconds" and .values==false) and any(.name=="http.time_ticks" and .values==true)'
	timeout 10 $(TSHARK) -n -r $(D)/http-reuse.pcap -d tcp.port==38080,http -Y 'tcp.stream==1 && http.time>=0.046' -T fields -e frame.number -e http.request_in -e http.time >$(D)/http-time.reference
	test "$$(wc -l <$(D)/http-time.reference)" = 1
	timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --tsv http.request_in,http.time --where 'tcp.stream=1 && http.time>=0.046' | tail -n+2 | diff -u $(D)/http-time.reference -
	timeout 10 $(INSPECT) $(D)/http-reuse.pcap --follow 17 --large --decode http --tsv http.request_in,http.time --where 'tcp.stream=1 && http.time in {0.046..0.046356}' | tail -n+2 | diff -u $(D)/http-time.reference -
	timeout 10 $(INSPECT) $(D)/http-reuse.pcap --decode http 38080 --values http.time_ticks | jq -es '.[0].value=="45339" and .[1].value=="46356" and .[0].occurrences==2 and .[1].occurrences==2 and .[2].missing==4'
	# Copy the capture time of packet 4 to packet 6. A true zero delay is present.
	cp $(HTTP_INPUT) $(D)/http-clock.pcap
	dd if=$(HTTP_INPUT) bs=1 skip=286 count=8 status=none | dd of=$(D)/http-clock.pcap bs=1 seek=534 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/http-clock.pcap --decode http 38080 --where 'http.time=0' | jq -es 'length==2 and .[0].packet==6 and .[0]["http.time"]=="0.000000000" and .[0]["http.time_ticks"]==0'
	# A reply timestamp earlier than the request keeps the packet link only.
	dd if=$(HTTP_INPUT) bs=1 skip=24 count=8 status=none | dd of=$(D)/http-clock.pcap bs=1 seek=534 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/http-clock.pcap --follow 1 --large --decode http --where 'http.response && !http.time' | jq -es 'length==2 and .[0].packet==6 and .[0]["http.request_in"]==4 and (.[0]|has("http.time_ticks")|not)'
	for args in '--decode http 38080 --values http.time' '--decode tls 38080 --where http.time' '--where http.request.method=GET' '--decode tls 443 --tsv http.response.code' '--decode http 80 --where tls.record.length' '--decode http 80 --where http.request.method=get'; do \
	  rc=0; timeout 10 $(INSPECT) $(HTTP_INPUT) $$args >$(D)/http-bad 2>/dev/null || rc=$$?; test "$$rc" = 2 && test ! -s $(D)/http-bad || exit 1; \
	done

.PHONY: http-request-fields
compare: http-request-fields
http-request-fields:
	$(MAKE) -s -f tests/differential/http-requests.mk check

.PHONY: event-strings
compare: event-strings
event-strings:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y 'tls.handshake.extensions_server_name contains "xture."' -T fields -e frame.number >$(D)/search-tls
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tcp.stream --where 'tls.handshake.extensions_server_name contains "xTuRe."' | tail -n+2 | cut -f1 | diff -u $(D)/search-tls -
	test "$$(wc -l <$(D)/search-tls)" = 2
	# TShark also attaches this URI to a response. Compare the request frames only.
	timeout 10 $(TSHARK) -n -r $(HTTP_INPUT) -d tcp.port==38080,http -Y 'http.request && http.request.uri contains "art"' -T fields -e frame.number >$(D)/search-http
	timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --tsv tcp.stream --where 'http.request.uri.path endswith "art" and http.host startswith "127."' | tail -n+2 | cut -f1 | diff -u $(D)/search-http -
	test "$$(cat $(D)/search-http)" = 8
	timeout 10 $(TSHARK) -n -r $(MQTT_INPUT) -d tcp.port==19883,mqtt -Y 'mqtt.topic contains "data"' -T fields -e frame.number >$(D)/search-mqtt
	timeout 10 $(INSPECT) $(MQTT_INPUT) --decode mqtt 19883 --tsv tcp.stream --where 'mqtt.topic contains "/data" && mqtt.topic startswith "local/"' | tail -n+2 | cut -f1 | diff -u $(D)/search-mqtt -
	test "$$(wc -l <$(D)/search-mqtt)" = 6
	timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --tsv http2.streamid --where 'http2.headers.path endswith "b" && http2.headers.authority contains ":380"' | tail -n+2 | cmp - <(printf '6\t15\n')
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y tls.handshake.extensions_server_name -T fields -e frame.number -e tcp.stream -e tls.handshake.extensions_server_name >$(D)/sni.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tcp.stream,tls.handshake.extensions_server_name --where 'tls.handshake.extensions_server_name=="FIXTURE.test"' | tail -n+2 | diff -u $(D)/sni.reference -
	test "$$(wc -l <$(D)/sni.reference)" = 2
	timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --where tls.handshake.extensions_server_name | jq -es 'length==3 and .[-1].selected==2 and all(.[];has("tls.handshake.extensions_server_name")|not)'
	timeout 10 $(TSHARK) -n -r $(HTTP_INPUT) -d tcp.port==38080,http -Y http.request -T fields -e frame.number -e http.host -e http.request.uri >$(D)/paths.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --tsv http.host,http.request.uri.path --where 'http.host=="127.0.0.1:38080" && http.request.uri.path' | tail -n+2 | diff -u $(D)/paths.reference -
	test "$$(wc -l <$(D)/paths.reference)" = 2
	timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --where 'http.request.uri.path=/intro' | jq -es 'length==2 and .[0].packet==4 and (.[0]|has("http.host")|not) and (.[0]|has("http.request.uri.path")|not)'
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --decode http 80 --tsv http.host,http.request.uri.path,http.response.code | tail -n+2 | cmp - <(printf '5\texample.test\t/chat\t\n6\t\t\t101\n')
	timeout 10 $(INSPECT) --filters | jq -es -f tests/differential/event-text.jq

.PHONY: http2-request-fields
compare: http2-request-fields
http2-request-fields:
	$(MAKE) -s -f tests/differential/http2-requests.mk check

.PHONY: http2-transfer-fields
compare: http2-transfer-fields
http2-transfer-fields:
	$(MAKE) -s -f tests/differential/http2-transfers.mk check

.PHONY: http2-capture
compare: http2-capture
http2-capture:
	$(MAKE) -s -f tests/differential/http2-capture.mk check

.PHONY: mixed-web
compare: mixed-web
mixed-web:
	$(MAKE) -s -f tests/differential/web-mixed.mk check
	$(MAKE) -s -f tests/differential/stream-expert.mk check
	$(MAKE) -s -f tests/differential/websocket2/Makefile replay

.PHONY: http2-events
compare: http2-events
http2-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(H2_INPUT) -d tcp.port==38082,http2 -Y http2.type -T fields -e frame.number -e http2.streamid -e http2.type -e http2.length | awk -F '\t' 'BEGIN{OFS="\t"} {n=split($$2,s,",");split($$3,t,",");split($$4,l,",");for(i=1;i<=n;i++) print $$1,s[i],t[i],l[i]}' >$(D)/frames.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --tsv http2.streamid,http2.type,http2.length | tail -n+2 | diff -u $(D)/frames.reference -
	test "$$(wc -l <$(D)/frames.reference)" = 16
	timeout 10 $(TSHARK) -n -r $(H2_INPUT) -d tcp.port==38082,http2 -Y http2.headers.method -T fields -e frame.number -e http2.headers.method -e http2.headers.authority -e http2.headers.path | awk -F '\t' 'BEGIN{OFS="\t"} {n=split($$2,m,",");split($$3,h,",");split($$4,p,",");for(i=1;i<=n;i++) print $$1,m[i],h[i],p[i]}' >$(D)/headers.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --tsv http2.headers.method,http2.headers.authority,http2.headers.path --where 'http2.headers.method=="GET"' | tail -n+2 | diff -u $(D)/headers.reference -
	test "$$(wc -l <$(D)/headers.reference)" = 2
	timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --where 'http2.headers.path=/b && http2.headers.authority=127.0.0.1:38082 && http2.hpack.table_size>100' | jq -es 'length==2 and .[0]["http2.streamid"]==15 and .[0].packet==6 and (.[0]|has("http2.headers.path")|not) and (.[0]|has("http2.headers.authority")|not) and .[1].header_blocks==4 and .[1].frames==16 and .[1].fin==2'
	timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --tsv http2.streamid,http2.headers.status,http2.headers.content_length --where 'http2.headers.status in {200..299} && flow.reverse=true' | tail -n+2 | cmp - <(printf '10\t13\t200\t5\n10\t15\t200\t7\n')
	timeout 10 $(INSPECT) $(H2_INPUT) --decode http2 38082 --tsv http2.streamid,http2.data.length --where 'http2.flags.end_stream=true && http2.type=0' | tail -n+2 | cmp - <(printf '10\t13\t5\n10\t15\t7\n')
	cp $(H2_INPUT) $(D)/bad-index.pcap
	printf '\200' | dd of=$(D)/bad-index.pcap bs=1 seek=1183 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/bad-index.pcap --decode http2 38082 --where 'http2.hpack.status==2 || http2.data.length' | jq -es 'length==4 and .[0]["http2.streamid"]==15 and .[0]["http2.hpack.status"]==2 and .[1]["http2.data.length"]==5 and .[2]["http2.data.length"]==7 and .[3].header_errors==1 and .[3].frames==16'

.PHONY: tcp-dns-events
compare: tcp-dns-events
TCP_DNS_INPUT = tests/differential/tcp-dns.pcap
tcp-dns-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(TCP_DNS_INPUT) -Y dns -T fields -e frame.number -e tcp.stream -e dns.length -e dns.qry.type -e dns.response_to -e dns.time | awk -F '\t' 'BEGIN{OFS="\t"} {count=split($$3,lengths,",");split($$4,types,",");for(message=1;message<=count;message++) print $$1,$$2,lengths[message],types[message],$$5,$$6}' >$(D)/tcp-dns-events.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --tsv tcp.stream,dns.tcp.length,dns.qtype,dns.response_to,dns.time --where 'tcp.port=53 && dns && dns.tcp.status=ok' | tail -n+2 | diff -u $(D)/tcp-dns-events.reference -
	ulimit -s 4096 && timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --follow 1 --large --decode dns --tsv tcp.stream,dns.tcp.length,dns.qtype,dns.response_to,dns.time | tail -n+2 | diff -u $(D)/tcp-dns-events.reference -
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --where 'dns.time in {1.5..2}' | jq -es 'length==2 and .[0].packet==6 and .[0]["dns.time"]=="2.000000000" and .[0]["dns.time_ticks"]==2000000'
	test "$$(wc -l <$(D)/tcp-dns-events.reference)" = 4
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --where 'dns.qname=EXAMPLE.test && flow.reverse=true && dns.response_to=4' | jq -es 'length==2 and .[0].packet==6 and .[0]["dns.id"]==45057 and .[0]["dns.tcp.start_packet"]==5 and .[0]["dns.tcp.offset"]==32 and .[0]["dns.tcp.correlation"]==2 and .[1].kind=="dns_tcp_summary" and .[1].messages==4 and .[1].queries==2 and .[1].matched==2 and .[1].selected==1 and .[1].fin==2 and (tostring|contains("example.test")|not)'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --tsv dns.id,dns.id@offset,dns.qtype@offset,dns.tcp.start_packet,dns.tcp.number,dns.tcp.offset --where 'dns.qname_suffix=test && tcp.dst_port=53' | tail -n+2 | cmp - <(printf '4\t45057\t0\t26\t3\t1\t0\n4\t45058\t0\t26\t4\t2\t32\n')
	timeout 10 $(EDITCAP) $(TCP_DNS_INPUT) $(D)/tcp-dns-gap.pcapng 3
	timeout 10 $(INSPECT) $(D)/tcp-dns-gap.pcapng --decode dns 53 | jq -es 'length==3 and .[2].gap==1 and .[2].unmatched==2 and all(.[];has("dns.response_to") or has("dns.time") or has("dns.time_ticks")|not)'
	cp $(TCP_DNS_INPUT) $(D)/tcp-dns-bad.pcap
	printf '\013' | dd of=$(D)/tcp-dns-bad.pcap bs=1 seek=249 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/tcp-dns-bad.pcap --decode dns 53 | jq -es 'length==3 and .[2].invalid==1 and .[2].unmatched==2'
	# Duplicate both name and transaction. The two candidates complete in packet 4.
	dd if=$(TCP_DNS_INPUT) of=$(D)/tcp-dns-bad.pcap bs=1 skip=249 seek=249 count=31 conv=notrunc status=none
	dd if=$(TCP_DNS_INPUT) of=$(D)/tcp-dns-bad.pcap bs=1 skip=249 seek=281 count=31 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/tcp-dns-bad.pcap --decode dns 53 --where 'dns.tcp.matches>1' | jq -es 'length==2 and .[0]["dns.tcp.correlation"]==3 and (.[0]|has("dns.response_to") or has("dns.time") or has("dns.time_ticks")|not) and .[1].ambiguous==1 and .[1].matched==0'

.PHONY: mqtt-events
compare: mqtt-events
MQTT_INPUT = tests/differential/mqtt.pcap
MQTT_FIELDS = tcp.stream mqtt.msgtype mqtt.len mqtt.msgid mqtt.qos mqtt.topic_len mqtt.clientid_len mqtt.sub.qos mqtt.suback.qos mqtt.conack.val mqtt.kalive mqtt.ver mqtt.topic
mqtt-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(MQTT_INPUT) -d tcp.port==19883,mqtt -Y mqtt -T fields -e frame.number $(addprefix -e ,$(MQTT_FIELDS)) >$(D)/mqtt-events.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(MQTT_INPUT) --decode mqtt 19883 --tsv "$$(echo $(MQTT_FIELDS) | tr ' ' ',')" | tail -n+2 | diff -u $(D)/mqtt-events.reference -
	test "$$(wc -l <$(D)/mqtt-events.reference)" = 23
	timeout 10 $(INSPECT) $(MQTT_INPUT) --decode mqtt 19883 --where 'mqtt.topic="local/data" && mqtt.qos=2 && mqtt.retain=false && mqtt.client=true' | jq -es 'length==2 and .[0].packet==16 and .[0]["mqtt.msgid"]==2 and .[0]["mqtt.msg_length"]==3 and (.[0]|has("mqtt.topic")|not) and .[1].kind=="mqtt_summary" and .[1].controls==23 and .[1].publishes==6 and .[1].selected==1 and .[1].fin==2'
	timeout 10 $(INSPECT) $(MQTT_INPUT) --decode mqtt 19883 | jq -es 'length==24 and ([.[]|select(.kind=="mqtt_control")|.["mqtt.msgtype"]]|unique)==[range(1;15)] and (tostring|contains("local/")|not) and (tostring|contains("Omega")|not)'
	cp $(MQTT_INPUT) $(D)/mqtt-level5.pcap
	printf '\005' | dd of=$(D)/mqtt-level5.pcap bs=1 seek=376 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/mqtt-level5.pcap --decode mqtt 19883 | jq -es 'length==1 and .[0].unsupported==1 and .[0].unpaired==1 and .[0].controls==0'
	timeout 10 $(EDITCAP) $(MQTT_INPUT) $(D)/mqtt-lost.pcapng 12
	timeout 10 $(INSPECT) $(D)/mqtt-lost.pcapng --decode mqtt 19883 --where 'mqtt.msgtype=3 && mqtt.client=true' | jq -es 'length==2 and .[0].packet==10 and .[1].gap==1 and .[1].fin==1'

.PHONY: websocket-events
compare: websocket-events
WS_INPUT = tests/differential/closed-ws.pcap
websocket-events:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(WS_INPUT) -Y websocket -T fields -e frame.number -e tcp.stream -e websocket.opcode -e websocket.payload_length -e websocket.fin -e websocket.mask | awk -F '\t' 'BEGIN{OFS="\t"} {n=split($$3,v,",");split($$4,p,",");split($$5,f,",");split($$6,m,",");for(i=1;i<=n;i++) print $$1,$$2,v[i],p[i],(f[i]=="True"),(m[i]=="True")}' >$(D)/ws-events.reference
	ulimit -s 6144 && timeout 10 $(INSPECT) $(WS_INPUT) --decode websocket 80 --tsv tcp.stream,websocket.opcode,websocket.payload_length,websocket.fin,websocket.mask | tail -n+2 | diff -u $(D)/ws-events.reference -
	test "$$(wc -l <$(D)/ws-events.reference)" = 3
	timeout 10 $(INSPECT) $(WS_INPUT) --decode websocket 80 --where 'websocket.message.opcode=1 && websocket.mask=true && tcp.dst_port=80' | jq -es 'length==2 and .[0].packet==7 and .[0]["websocket.request_in"]==5 and .[0]["websocket.response_in"]==6 and .[0]["websocket.offset"]==155 and .[0]["websocket.message.length"]==5 and .[1].upgrades==1 and .[1].frames==3 and .[1].messages==2 and .[1].controls==1 and .[1].selected==1 and .[1].fin==2 and (tostring|contains("Hello")|not)'
	cp $(WS_INPUT) $(D)/ws-mask.pcap
	printf '\005' | dd of=$(D)/ws-mask.pcap bs=1 seek=701 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/ws-mask.pcap --decode websocket 80 | jq -es 'length==3 and .[2].invalid==1 and .[2].fin==1 and all(.[];.packet!=7)'
	cp $(WS_INPUT) $(D)/ws-split.pcap
	printf '\001\001A\200\001B' | dd of=$(D)/ws-split.pcap bs=1 seek=767 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/ws-split.pcap --decode websocket 80 --tsv websocket.opcode,websocket.message.opcode,websocket.message.offset,websocket.message.complete,websocket.message.length --where 'flow.reverse=true' | tail -n+2 | cmp - <(printf '8\t1\t1\t0\t0\t\n8\t0\t1\t1\t1\t2\n')
	cp $(WS_INPUT) $(D)/ws-close.pcap
	printf '\210\002\003\350' | dd of=$(D)/ws-close.pcap bs=1 seek=769 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -r $(D)/ws-close.pcap -Y websocket.payload.close.status_code -T fields -e frame.number -e websocket.payload.close.status_code >$(D)/ws-close.reference
	timeout 10 $(INSPECT) $(D)/ws-close.pcap --decode websocket 80 --tsv websocket.payload.close.status_code --where 'websocket.opcode=8' | tail -n+2 | diff -u $(D)/ws-close.reference -
	test "$$(wc -l <$(D)/ws-close.reference)" = 1
	timeout 10 $(EDITCAP) $(WS_INPUT) $(D)/ws-gap.pcapng 4
	timeout 10 $(INSPECT) $(D)/ws-gap.pcapng --decode websocket 80 | jq -es 'length==1 and .[0].gap==1 and .[0].unpaired==1 and .[0].upgrades==0'

.PHONY: replay-events
compare: replay-events
REPLAY = timeout 15 $(INSPECT) $(D)/replay-http2.pcap --follow 1 --large --decode http2
replay-events:
	mkdir -p $(D)
	# Cathedral's response is retransmitted. Emit exactly one response
	# using the first original packet that supplied these bytes.
	timeout 10 $(TSHARK) -n -r tests/cathedral_http/exchange.pcap -d tcp.port==18181,http -Y http -T fields -e frame.number -e http.request.method -e http.response.code -e http.request_in -e http.content_length -e http.time >$(D)/cathedral-events.reference
	test "$$(wc -l <$(D)/cathedral-events.reference)" = 2
	ulimit -s 4096; timeout 10 $(INSPECT) tests/cathedral_http/exchange.pcap --follow 13 --large --decode http --tsv http.request.method,http.response.code,http.request_in,http.content_length,http.time | tail -n+2 | diff -u $(D)/cathedral-events.reference -
	timeout 10 $(INSPECT) $(HTTP_INPUT) --follow 1 --large --decode http --tsv http.host,http.request.uri.path --where 'http.request.uri.path=/part' | tail -n+2 | cmp - <(printf '8\t127.0.0.1:38080\t/part\n')
	rc=0; timeout 10 $(INSPECT) $(H2_INPUT) --follow 1 --large --decode http --tsv http.request.method >$(D)/refused 2>/dev/null || rc=$$?; test "$$rc" = 10 && test ! -s $(D)/refused
	# Compare complete ordered captures byte-for-byte with live-order dispatch.
	ulimit -s 6144; for profile in "$(H2_INPUT) http2 38082" "$(TCP_DNS_INPUT) dns 53" "$(MQTT_INPUT) mqtt 19883" "$(WS_INPUT) websocket 80" "$(HTTP_INPUT) http 38080"; do \
	  read -r path protocol port <<< "$$profile"; \
	  timeout 10 $(INSPECT) "$$path" --decode "$$protocol" "$$port" >$(D)/ordered.jsonl; \
	  timeout 10 $(INSPECT) "$$path" --follow 1 --large --decode "$$protocol" | cmp - $(D)/ordered.jsonl; \
	done
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y 'tcp.stream==1 && tls.handshake.type in {1,2}' -T fields -E occurrence=f -e frame.number -e tcp.stream -e tls.handshake.type >$(D)/replay-hellos.reference
	timeout 10 $(INSPECT) $(TLS_INPUT) --follow 14 --large --decode tls --tsv tcp.stream,tls.handshake.type --where 'flow.first=14 && tcp.stream=1 && tls.handshake.type in {1,2}' | tail -n+2 | diff -u $(D)/replay-hellos.reference -
	# Extract DATA lengths from each coalesced peer response on stream 1.
	gzip -dc tests/differential/http2-peer.pcap.gz >$(D)/replay-http2.pcap
	timeout 15 $(TSHARK) -n -r $(D)/replay-http2.pcap -d tcp.port==38082,http2 -Y 'tcp.stream==0 && http2.type==0' -T fields -e frame.number -e tcp.stream -e http2.streamid -e http2.type -e http2.length | \
	  awk -F '\t' '{count=split($$3,stream,",");split($$4,type,",");split($$5,size,",");for(frame=1;frame<=count;frame++)if(stream[frame]==1&&type[frame]==0)print $$1"\t"$$2"\t"stream[frame]"\t"size[frame]}' >$(D)/replay-data.reference
	test "$$(wc -l <$(D)/replay-data.reference)" = 321
	ulimit -s 6144; $(REPLAY) --tsv tcp.stream,http2.streamid,http2.data.length --where 'flow.first=1 && flow.reverse=true && http2.streamid=1 && http2.type=0' | tail -n+2 | diff -u $(D)/replay-data.reference -
	$(REPLAY) --values http2.streamid --capacity 4096 --where 'http2.type=0' | jq -es '.[0].rows==321 and .[1].rows==81 and .[2].rows==402 and .[2].packets==322 and .[3].fin==2'
	timeout 10 $(EDITCAP) -F pcapng $(D)/replay-http2.pcap $(D)/replay-gap.pcapng 970
	rc=0; timeout 10 $(INSPECT) $(D)/replay-gap.pcapng --follow 1 --large --decode http2 --tsv http2.streamid >$(D)/refused 2>/dev/null || rc=$$?; test "$$rc" = 9 && test ! -s $(D)/refused
	for options in '--tsv tls.record.length' '--where mqtt.topic' '--values http2.streamid --capacity 0' '--tsv' '--decode'; do \
	  rc=0; $(REPLAY) $$options >$(D)/refused 2>/dev/null || rc=$$?; test "$$rc" = 2 && test ! -s $(D)/refused; \
	done
	rc=0; timeout 10 $(INSPECT) <(cat $(TLS_INPUT)) --follow 1 --large --decode tls >$(D)/refused 2>/dev/null || rc=$$?; test "$$rc" = 3 && test ! -s $(D)/refused
