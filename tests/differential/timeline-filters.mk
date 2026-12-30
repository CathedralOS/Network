# Match application rows across several services without exporting
# their text. Prerequisites include the independent peer comparisons.
.PHONY: timeline-filters
compare: timeline-filters
timeline-filters: timeline timeline-tunnels mixed-web http-request-fields reordered-payload
	timeout 12 $(TSHARK) -n -r $(TIMELINE)/combined -d tcp.port==18184,http -d tcp.port==38443,tls \
	  -Y 'dns.id || http.request.method=="GET" || (tcp.port==38443 && tls.handshake.type==1)' -T fields -e frame.number >$(TIMELINE)/mixed-filter-reference
	test "$$(wc -l <$(TIMELINE)/mixed-filter-reference)" = 10
	ulimit -s 3072; timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184,tls:38443 --where 'dns.id || web.request.method=GET || tls.handshake.type=1' \
	  <$(TIMELINE)/combined | jq -r 'select(.packet)|.packet' | diff -u $(TIMELINE)/mixed-filter-reference -
	timeout 12 $(TSHARK) -n -r $(TIMELINE)/tunnels -d tcp.port==19883,mqtt -d tcp.port==30660,http -o http.desegment_body:FALSE -d tcp.port==30954,http \
	  -Y 'mqtt.topic || http.response.code>=400 || websocket.opcode==1' -T fields -e frame.number >$(TIMELINE)/tunnel-filter-reference
	test "$$(wc -l <$(TIMELINE)/tunnel-filter-reference)" = 13
	timeout 10 $(INSPECT) $(TIMELINE)/tunnels --timeline mqtt:19883,proxy:30660,websocket:30954 --where 'mqtt.topic || proxy.response.code>=400 || websocket.opcode=1' >$(TIMELINE)/tunnel-filtered
	jq -r 'select(.packet)|.packet' $(TIMELINE)/tunnel-filtered | diff -u $(TIMELINE)/tunnel-filter-reference -
	jq -es '.[-1].selected==13 and (tostring|test("local/|127[.]0|cookie|authorization";"i")|not)' $(TIMELINE)/tunnel-filtered

	# A nonstandard UDP port uses the explicitly selected DNS decoder.
	timeout 10 $(TEXT2PCAP) -q -4 192.0.2.3,192.0.2.53 -u 60001,15353 $(SRC)/edns.hex $(TIMELINE)/edns
	timeout 10 $(EDITCAP) -r $(TIMELINE)/edns $(TIMELINE)/edns-valid 1-3
	timeout 10 $(TSHARK) -n -r $(TIMELINE)/edns-valid -d udp.port==15353,dns -Y 'dns.id==33' -T fields -e frame.number >$(TIMELINE)/edns-expected
	test "$$(wc -l <$(TIMELINE)/edns-expected)" = 2
	timeout 10 $(INSPECT) $(TIMELINE)/edns-valid --timeline dns:15353 --where 'dns.tcp.length || dns.id=33' | \
	  jq -r 'select(.packet)|.packet' | diff -u $(TIMELINE)/edns-expected -

	# Mix two extension identifiers and an older TLS mask. A simple
	# bitwise OR of these profiles would collide with an extension ID.
	timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline git:19418,resp:16379,tls:38443 --where 'git.command || resp.type || tls.handshake.type' >$(TIMELINE)/extension-filtered
	jq -Sc 'select(."git.command" or ."resp.type" or ."tls.handshake.type")' $(TIMELINE)/combined.events >$(TIMELINE)/extension-expected
	jq -Sc 'select(.packet)' $(TIMELINE)/extension-filtered | diff -u $(TIMELINE)/extension-expected -
	jq -es 'length==30 and .[-1].selected==29' $(TIMELINE)/extension-filtered
	timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline quic:18853,resp:16379 --where 'quic.long.version && !resp.type' | jq -es 'length==81 and all(.[:-1][]; .service=="quic")'

	# A control can share a packet with an application message. Each
	# row sees its own fields. Statistics count only matching controls.
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --stats --where resp.type | \
	  jq -es '.[0].observed_packets==4 and .[0].packets==2 and .[0].events==2 and .[0].tcp_controls==0 and .[-1].controls==4'
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --interval 1 --where '!resp.type' | \
	  jq -es '([.[:-1][].application_events]|add)==0 and ([.[:-1][].tcp_controls]|add)==4 and .[-1].selected==4'
	timeout 10 $(INSPECT) $(D)/reorder/reordered-4 --timeline web:18184,dns:53 --reorder --where 'dns.id || web.request' | \
	  jq -es '[.[:-1][].packet]==[10,11,17,19,31,50,59,69] and .[4].reorder_source==30'
	timeout 10 $(INSPECT) $(D)/reorder/dns --timeline dns:53,web:80 --stats --reorder --where 'dns.tcp.length && frame.number=4' | \
	  jq -es '.[0].events==2 and .[0].packets==1 and .[-1].selected==2'

	# A borrowed HTTP authority or path must never masquerade as TLS
	# SNI or MQTT topic. Repeat with a linked response predicate.
	timeout 10 $(INSPECT) $(D)/web-profile/mixed --timeline web:38080,web:38084,mqtt:1883,tls:443 --where 'mqtt.topic || tls.handshake.extensions_server_name' | \
	  jq -es 'length==1 and .[0].selected==0'
	timeout 10 $(INSPECT) $(D)/web-profile/mixed --timeline web:38080,web:38084 --where 'web.response.request_path==/part || web.response.request_path==/replace' | \
	  jq -es '[.[:-1][].packet]==[11,48] and .[-1].request_text_limits==0 and (tostring|test("127[.]|fixture|/part|/replace|secret")|not)'
	# A request missing from the bounded history is unknown even for a negated predicate.
	rc=0; timeout 10 $(INSPECT) $(D)/http-request-fields/overflow --timeline web:38080,mqtt:1883 --where 'web.response && !web.response.request_path' \
	  >$(TIMELINE)/filter-limit 2>/dev/null || rc=$$?; test $$rc = 4
	jq -es 'length==1 and .[0].selected==0 and .[0].request_text_limits==1 and .[0].omitted_responses==1' $(TIMELINE)/filter-limit
	@for expression in 'mqtt.topic' 'git.command || resp.type' 'web.transfer_time' 'tcp.analysis.retransmission'; do \
	  result=0; timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline git:19418,web:18184 --where "$$expression" >$(TIMELINE)/filter-refusal 2>/dev/null || result=$$?; \
	  test "$$result" = 2 && test ! -s $(TIMELINE)/filter-refusal; \
	done
