# Preserve the original packet identity when several decoders contribute
# to a table. The same mixed predicate is checked in timeline-filters.
.PHONY: timeline-table
compare: timeline-table
timeline-table: timeline-filters service-intervals
	ulimit -s 3072; for family in 4 6; do \
	  input=$(D)/reorder/reordered-$$family; \
	  timeout 10 $(TSHARK) -n -r "$$input" -o tcp.reassemble_out_of_order:TRUE -d tcp.port==18184,http \
	    -Y 'dns || http.request.method || http.response.code' -T fields -e frame.number -e tcp.stream -e udp.stream -e dns.id -e http.request.method -e http.response.code -e http.request_in >$(TIMELINE)/table-expected; \
	  test "$$(wc -l <$(TIMELINE)/table-expected)" = 12; \
	  timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184 --tsv tcp.stream,udp.stream,dns.id,web.request.method,web.response.status,web.request_in \
	    --reorder --where 'dns.id || web.request || web.response' <"$$input" >$(TIMELINE)/table; \
	  head -1 $(TIMELINE)/table | cmp - <(printf 'packet\tkind\tservice\tport\tfrom_client\treorder_source\ttcp.stream\tudp.stream\tdns.id\tweb.request.method\tweb.response.status\tweb.request_in\n'); \
	  tail -n+2 $(TIMELINE)/table | cut -f1,7- | awk 'BEGIN {FS=OFS="\t"} $$4!="" {$$4=sprintf("0x%04x",$$4)} {print}' | diff -u $(TIMELINE)/table-expected -; \
	  awk -F '\t' 'NR>1 && $$6!="" {if ($$6+1!=$$1 || $$2!="web_message" || $$5!=1) exit 1; released++} END {if(released!=1) exit 1}' $(TIMELINE)/table; \
	done
	# A FIN with payload has two rows. The second has no application fields.
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --tsv tcp.flags,resp.type,resp.length | \
	  tail -n+2 | cut -f1,2,7- | cmp - <(printf '1\ttcp_control\t2\t\t\n2\ttcp_control\t18\t\t\n3\tresp\t25\t42\t14\n3\ttcp_control\t25\t\t\n4\tresp\t25\t43\t7\n4\ttcp_control\t25\t\t\n')
	# No borrowed text is copied into the wrong profile's cell.
	timeout 10 $(INSPECT) $(D)/web-profile/mixed --timeline web:38080,web:38084,mqtt:1883,tls:443 \
	  --tsv web.response.request_authority,web.response.request_path,mqtt.topic,tls.handshake.extensions_server_name --where web.response >$(TIMELINE)/linked-text
	tail -n+2 $(TIMELINE)/linked-text | cut -f1,7- | diff -u <(awk 'BEGIN {FS=OFS="\t"} $$6!="" {print $$1,$$8,$$9,"",""}' $(D)/web-profile/reference) -
	timeout 10 $(INSPECT) $(TIMELINE)/tunnels --timeline mqtt:19883,proxy:30660,websocket:30954 --tsv mqtt.topic,proxy.response.code,websocket.opcode \
	  --where 'mqtt.topic || proxy.response.code>=400 || websocket.opcode=1' | tail -n+2 | cut -f1,7- >$(TIMELINE)/topics
	timeout 10 $(TSHARK) -n -r $(TIMELINE)/tunnels -d tcp.port==19883,mqtt -d tcp.port==30660,http -o http.desegment_body:FALSE -d tcp.port==30954,http \
	  -Y 'mqtt.topic || http.response.code>=400 || websocket.opcode==1' -T fields -e frame.number -e mqtt.topic -e http.response.code -e websocket.opcode | diff -u $(TIMELINE)/topics -
	# Extension columns stay independent. The delivery frame supplies
	# the explicit packet payload column even for reordered messages.
	timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline git:19418,resp:16379,tls:38443 --tsv git.command,resp.type,tls.handshake.type \
	  --where 'git.command || resp.type || tls.handshake.type' | tail -n+2 | cut -f1,7- | \
	  diff -u <(jq -r 'select(.packet)|[.packet,."git.command",."resp.type",."tls.handshake.type"]|@tsv' $(TIMELINE)/extension-filtered) -
	timeout 10 $(INSPECT) $(D)/reorder/reordered-4 --timeline web:18184 --tsv tcp.payload --reorder --where 'web.request && tcp.stream=1' | \
	  tail -n+2 | cut -f1,7 | diff -u <(timeout 10 $(TSHARK) -n -r $(D)/reorder/reordered-4 -Y 'frame.number==31' -T fields -e frame.number -e tcp.payload) -
	# Rows may precede a failure. Keep the TSV stream free of JSON diagnostics.
	result=0; LC_ALL=C awk -v mode=disputed -f $(SRC)/stream-records.awk -f $(SRC)/reorder.awk | \
	  timeout 10 $(INSPECT) /dev/stdin --timeline web:38080 --tsv web.request.method --reorder --where web.request >$(TIMELINE)/table-failure 2>/dev/null || result=$$?; \
	  test $$result = 9; test "$$(wc -l <$(TIMELINE)/table-failure)" = 1
	@for options in '--tsv' '--tsv mqtt.topic' '--tsv resp.type,git.number' '--tsv resp.type --stats' '--interval 1 --tsv resp.type'; do \
	  result=0; timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 $$options >$(TIMELINE)/table-refusal 2>/dev/null || result=$$?; \
	  test "$$result" = 2 && test ! -s $(TIMELINE)/table-refusal; \
	done
	# The same bounded writer handles many successive service events.
	ulimit -s 3072; timeout 15 $(INSPECT) $(TIMELINE)/live --timeline dns:53,web:18184,resp:38080,git:19418 \
	  --tsv tcp.stream,dns.id,web.request.method,resp.type,git.command --where 'git.command || resp.type || dns.id || web.request.method' | \
	  awk -F '\t' 'NR>1 && (NF!=11 || $$3!="resp" || $$10!=42 || $$11!="") {exit 1} END {if(NR!=32769) exit 1}'
