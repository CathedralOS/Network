# Compare a live set spanning two decoder groups with TShark.
# Run active-decoder-scale explicitly for all sixteen groups.
.PHONY: active-decoders active-decoder-scale
compare: active-decoders
ACTIVE := $(D)/active-decoders
TIME ?= /usr/bin/time
ACTIVE_GENERATOR := LC_ALL=C awk -v reorder=1 -f $(SRC)/stream-records.awk -f $(SRC)/active-decoders.awk
ACTIVE_TSHARK := $(TSHARK) -n -o tcp.reassemble_out_of_order:TRUE -d tcp.port==38080,http \
  -Y 'http.request.method || http.response.code' -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http.request_in
ACTIVE_COLUMNS := --decode http 38080 --tsv tcp.stream,http.request.method,http.response.code,http.request_in --reorder
REQUEST_COLUMNS := --decode http 38080 --tsv tcp.stream,http.request_in,http.response.request_host,http.response.request_path --reorder
REQUEST_TSHARK := $(TSHARK) -n -o tcp.reassemble_out_of_order:TRUE -d tcp.port==38080,http -Y 'http.request.method || http.response.code' \
  -T fields -e frame.number -e tcp.stream -e http.request_in -e http.host -e http.request.uri
# Generated requests contain plain numeric paths without queries.
REQUEST_LINKS := awk -F '\t' 'BEGIN{OFS=FS} $$3==""{host[$$1]=$$4;path[$$1]=$$5;next} \
  !($$3 in host) || host[$$3]=="" || path[$$3]==""{exit 1} {print $$1,$$2,$$3,host[$$3],path[$$3]}'
ACTIVE_SERVICES := $(TUNNEL_PORTS),dns:53,resp:38080

active-decoders: timeline-tunnels timeline
	mkdir -p $(ACTIVE)
	$(ACTIVE_GENERATOR) -v connections=4097 >$(ACTIVE)/live
	timeout 30 $(ACTIVE_TSHARK) -r $(ACTIVE)/live >$(ACTIVE)/reference
	test "$$(wc -l <$(ACTIVE)/reference)" = 8194
	ulimit -s 3072; timeout 30 $(INSPECT) /dev/stdin $(ACTIVE_COLUMNS) --decoders 4097 <$(ACTIVE)/live | tail -n+2 | diff -u $(ACTIVE)/reference -
	timeout 20 $(INSPECT) $(ACTIVE)/live --timeline web:38080 --stats --reorder --decoders 4097 | \
	  jq -es '.[0].conversations==4097 and .[0].packets==20487 and .[0].events==24582 and .[1].decoder_capacity==4097 and .[1].selected==24582 and .[1].fin==8194 and .[1].reorder_held==2 and .[1].reorder_released==2 and .[1].exhausted==0'
	# Two senders with the same position in separate groups both wait
	# for a gap. The first pending source is in the second group.
	$(ACTIVE_GENERATOR) -v connections=4097 -v pending=1 >$(ACTIVE)/pending
	status=0; timeout 20 $(INSPECT) $(ACTIVE)/pending --decode http 38080 --reorder --decoders 4097 \
	  >$(ACTIVE)/gaps 2>/dev/null || status=$$?; test $$status = 9
	jq -e '.reorder_pending==2 and .reorder_first_pending==8195 and .reorder_peak==2' $(ACTIVE)/gaps
	timeout 10 $(TSHARK) -n -r $(ACTIVE)/live -Y 'tcp.stream==4096' -T fields -e frame.number >$(ACTIVE)/stream
	test "$$(wc -l <$(ACTIVE)/stream)" = 6
	timeout 10 $(EDITCAP) -F pcap -r $(ACTIVE)/live $(ACTIVE)/expected $$(cat $(ACTIVE)/stream)
	timeout 20 $(INSPECT) $(ACTIVE)/live --decode http 38080 --capture-flows --reorder --decoders 4097 \
	  --where 'tcp.stream=4096 && http.request.method=GET' | cmp - $(ACTIVE)/expected
	# A selected early conversation must not be published if another
	# eligible sender cannot acquire a decoder later.
	status=0; timeout 20 $(INSPECT) $(ACTIVE)/live --decode http 38080 --capture-flows --reorder --decoders 4096 --flows 4097 \
	  --where 'tcp.stream=0 && http.request.method=GET' >$(ACTIVE)/limited 2>/dev/null || status=$$?; test $$status = 4; test ! -s $(ACTIVE)/limited
	status=0; timeout 20 $(INSPECT) $(ACTIVE)/live --decode http 38080 --reorder --decoders 4096 --flows 4097 \
	  --where 'tcp.stream=4096' >$(ACTIVE)/omitted 2>/dev/null || status=$$?; test $$status = 4
	jq -e '.untracked==0 and .decoder_skipped_conversations==1 and .decoder_skipped_packets==6 and .selected==0 and .requests==4096' $(ACTIVE)/omitted
	# Force an address-space reservation failure before binary output.
	status=0; (ulimit -v 65536; timeout 10 $(INSPECT) $(ACTIVE)/live --timeline web:38080 --capture-flows --decoders 65536) \
	  >$(ACTIVE)/denied 2>/dev/null || status=$$?; test $$status = 4; test ! -s $(ACTIVE)/denied
	# Request URIs can be retained independently for every sender.
	timeout 20 $(INSPECT) $(ACTIVE)/live --decode web 38080 --reorder --decoders 4097 --where 'web.response.request_path=/4097' \
	  >$(ACTIVE)/history
	jq -es 'length==2 and .[0]."tcp.stream"==4096 and .[-1].request_text_limits==0 and .[-1].omitted_responses==0 and (tostring|test("/4097|example.invalid")|not)' $(ACTIVE)/history
	timeout 30 $(REQUEST_TSHARK) -r $(ACTIVE)/live | $(REQUEST_LINKS) >$(ACTIVE)/linked
	test "$$(wc -l <$(ACTIVE)/linked)" = 4097
	timeout 20 $(INSPECT) $(ACTIVE)/live $(REQUEST_COLUMNS) --decoders 4097 --where http.response | tail -n+2 | cmp - $(ACTIVE)/linked
	# Replay the same independent peers twice in different PCAPNG
	# sections, separated by SYNs. Group-local identities may repeat.
	timeout 10 $(EDITCAP) -F pcapng $(TIMELINE)/pressure $(ACTIVE)/extra
	timeout 10 $(EDITCAP) -F pcapng $(SRC)/tcp-dns.pcap $(ACTIVE)/dns
	cat $(ACTIVE)/dns $(TIMELINE)/tunnels $(ACTIVE)/extra $(TIMELINE)/tunnels $(ACTIVE)/dns >$(ACTIVE)/dual
	timeout 20 $(INSPECT) $(ACTIVE)/dual --timeline $(ACTIVE_SERVICES) --stats --reorder --decoders 8192 | \
	  jq -es 'map(select(.kind=="service_statistics")|.conversations)==[2,18,2,2,2,4097] and (.[-1]|.events==4531 and .selected==4531 and .dns_messages==8 and .mqtt_publishes==12 and .websocket_upgrades==2 and .websocket2_messages==8 and .proxy_tunnels==16 and .exhausted==0)'
	timeout 20 $(INSPECT) $(ACTIVE)/dual --timeline $(ACTIVE_SERVICES) --reorder --decoders 8192 --where dns.response_to | \
	  jq -es '[.[:-1][]|[."tcp.stream",."dns.response_to"]]==[[0,4],[0,4],[4122,4608],[4122,4608]] and .[-1].selected==4'
	for command in '--tcp --decoders 1' '--decode http 80 --decoders 65537' '--decode dns 53 --capture-exchanges --decoders 2' \
	    '--timeline dns:53 --decoders 0' '--timeline dns:53 --decoders 65 --flows 64' '--decode http 80 --flows 2 --decoders 2' \
	    '--follow 1 --large --decode dns --decoders 1' '--decode quic 443 --attempts --decoders 2'; do \
	  status=0; timeout 10 $(INSPECT) $(ACTIVE)/live $$command >$(ACTIVE)/bad 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(ACTIVE)/bad; \
	done

active-decoder-scale:
	mkdir -p $(ACTIVE)
	$(ACTIVE_GENERATOR) -v connections=65536 >$(ACTIVE)/max
	ulimit -s 3072; timeout 90 $(TIME) -f 'inspect %e s %M KiB' $(INSPECT) $(ACTIVE)/max $(ACTIVE_COLUMNS) --decoders 65536 | tail -n+2 >$(ACTIVE)/projection-max
	timeout 120 $(TIME) -f 'tshark %e s %M KiB' $(ACTIVE_TSHARK) -r $(ACTIVE)/max >$(ACTIVE)/reference-max
	test "$$(wc -l <$(ACTIVE)/reference-max)" = 131072
	cmp $(ACTIVE)/reference-max $(ACTIVE)/projection-max
	ulimit -s 3072; timeout 90 $(TIME) -f 'inspect linked %e s %M KiB' $(INSPECT) $(ACTIVE)/max $(REQUEST_COLUMNS) \
	  --decoders 65536 --where http.response | tail -n+2 >$(ACTIVE)/linked-max
	timeout 120 $(TIME) -f 'tshark linked %e s %M KiB' $(REQUEST_TSHARK) -r $(ACTIVE)/max | $(REQUEST_LINKS) >$(ACTIVE)/expected-max
	test "$$(wc -l <$(ACTIVE)/expected-max)" = 65536
	cmp $(ACTIVE)/expected-max $(ACTIVE)/linked-max
