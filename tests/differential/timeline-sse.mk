# Nginx, MQTT and HTTP/1.1 in one pipe. The sse-events prerequisites
# verify both bodies against TShark's independent HTTP object export.
.PHONY: timeline-sse
compare: timeline-sse
EVENT_SERVICES := sse:18181,mqtt:19883,web:38080
timeline-sse: sse-events
	mkdir -p $(TIMELINE)
	gzip -dc $(SRC)/sse-peer.pcap.gz >$(TIMELINE)/sse-peer.pcap
	gzip -dc $(SRC)/sse-data.pcap.gz >$(TIMELINE)/sse-data.pcap
	for input in $(TIMELINE)/sse-peer.pcap $(SRC)/mqtt.pcap $(TIMELINE)/sse-data.pcap tools/inspect/fixtures/objects.pcap; do \
	  timeout 10 $(EDITCAP) -F pcapng "$$input" $(TIMELINE)/event-source; cat $(TIMELINE)/event-source; \
	done >$(TIMELINE)/event-streams
	ulimit -s 3072; timeout 10 $(INSPECT) /dev/stdin --timeline $(EVENT_SERVICES) --reorder <$(TIMELINE)/event-streams | \
	  jq -es 'length==58 and .[-1].events==57 and .[-1].controls==24 and .[-1].mqtt_publishes==6 and .[-1].sse_requests==4 and .[-1].sse_streams==3 and .[-1].sse_ended==3 and .[-1].sse_stop_204==1 and .[-1].sse_discarded_tails==2 and .[-1].sse_events==6 and .[-1].sse_data_bytes==8226 and (tostring|test("progress|resumed|local/|/intro|across|second|forgotten")|not)'
	timeout 10 $(INSPECT) $(TIMELINE)/event-streams --timeline $(EVENT_SERVICES) --tsv sse.event,sse.id,sse.data_length,mqtt.topic,web.request.path \
	  --where 'sse.id || mqtt.topic || web.request.path' >$(TIMELINE)/event-columns
	awk -F '\t' 'NR>1 && (NF!=11 || ($$3!="sse" && $$7 $$8 $$9!="") || ($$3!="mqtt" && $$10!="") || ($$3!="web" && $$11!="")) {exit 1} END {if(NR!=17) exit 1}' $(TIMELINE)/event-columns
	awk -F '\t' '$$3=="sse" {print $$7 "\t" $$8 "\t" $$9}' $(TIMELINE)/event-columns | \
	  cmp - <(printf 'progress\tfirst\t7\nmessage\tsecond\t10\ncomplete\tfinal\t7\nstart\tacross\t10\nmessage\tacross\t8192\nmessage\tacross\t0\n')
	timeout 10 $(INSPECT) $(TIMELINE)/event-streams --timeline $(EVENT_SERVICES) --interval 0.125 --where 'sse.number || mqtt.topic || web.request.path' | \
	  jq -es '([.[:-1][]|select(.service=="sse")|.application_events]|add)==6 and ([.[:-1][]|select(.service=="sse")|.packets]|add)==5 and .[-1].selected==16 and .[-1].interval_packets==15'
	result=0; timeout 10 $(INSPECT) $(TIMELINE)/event-streams --timeline sse:18181,web:18181 >$(TIMELINE)/sse-bad 2>/dev/null || result=$$?; \
	  test $$result = 2; test ! -s $(TIMELINE)/sse-bad
