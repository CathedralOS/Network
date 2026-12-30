# Compare every selected control, DNS and HTTP event in both guest
# recordings. Fields and timestamps identify their original packets.
.PHONY: timeline
compare: timeline
TIMELINE := $(D)/timeline
timeline:
	mkdir -p $(TIMELINE)
	ulimit -s 4096; for family in 4 6; do \
	  gzip -dc examples/resources/dns/resources-$$family.pcap.gz >$(TIMELINE)/guest.pcap; \
	  timeout 10 $(TSHARK) -n -r $(TIMELINE)/guest.pcap -d tcp.port==18184,http \
	    -Y 'dns || tcp.flags.syn==1 || tcp.flags.fin==1 || tcp.flags.reset==1 || http.request.method || http.response.code' \
	    -T fields -e frame.number -e frame.time_epoch -e udp.stream -e tcp.stream -e dns.id -e http.request.method -e http.response.code \
	    >$(TIMELINE)/guest.reference; \
	  test "$$(wc -l <$(TIMELINE)/guest.reference)" = 24; \
	  timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184 <$(TIMELINE)/guest.pcap >$(TIMELINE)/guest.jsonl; \
	  jq -r 'select(.packet) | [.packet,."frame.time_epoch",."udp.stream",."tcp.stream",."dns.id",."web.request.method",."web.response.status"] | @tsv' \
	    $(TIMELINE)/guest.jsonl | awk 'BEGIN {FS=OFS="\t"} $$5!="" {$$5=sprintf("0x%04x",$$5)} {print}' | diff -u $(TIMELINE)/guest.reference -; \
	  jq -es 'length==25 and .[-1].kind=="timeline_summary" and .[-1].events==24 and .[-1].selected==24 and .[-1].controls==12 and .[-1].conversations==4 and .[-1].fin==6 and .[-1].duplicate_segments>0 and .[5]."dns.response_to"==.[4].packet' $(TIMELINE)/guest.jsonl; \
	  timeout 10 $(INSPECT) $(TIMELINE)/guest.pcap --timeline dns:53,web:18184 --where 'tcp.stream=1 && frame.number>90' | \
	    jq -es 'any(.[]; ."web.response.status"==200 and ."web.request_in"<90) and .[-1].events==24 and .[-1].selected==(length-1)'; \
	done
	# Reuse the existing isolated peer captures. Give each source its
	# own section and preserve capture-wide packet and stream ranks.
	gzip -dc $(SRC)/resp/redis.pcap.gz >$(TIMELINE)/redis
	gzip -dc $(SRC)/git/v2.pcap.gz >$(TIMELINE)/git
	gzip -dc $(SRC)/quic-flight.pcap.gz >$(TIMELINE)/quic
	for input in $(TIMELINE)/redis $(TIMELINE)/git tools/inspect/fixtures/hello.pcap tools/inspect/fixtures/http2.pcap $(TIMELINE)/quic $(TIMELINE)/guest.pcap; do \
	  timeout 10 $(EDITCAP) -F pcapng "$$input" $(TIMELINE)/section; cat $(TIMELINE)/section; \
	done >$(TIMELINE)/combined
	ulimit -s 4096; timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline dns:53,web:18184,web:38082,tls:38443,quic:18853,git:19418,resp:16379 >$(TIMELINE)/combined.events
	jq -es '([.[:-1][].packet] | .==sort) and (.[0:-1] | group_by(.kind) | map({key:.[0].kind, value:length}) | from_entries)=={"dns_datagram":2,"dns_message":2,"git":60,"quic_long":80,"resp":22,"tcp_control":40,"tls_record":23,"web_message":12} and .[-1].selected==241 and .[-1].events==241 and .[-1].time_reversals==0 and (tostring|test("fixture|PONG|/part|secret=|refs/")|not)' $(TIMELINE)/combined.events
	timeout 10 $(TSHARK) -n -r $(TIMELINE)/combined -T fields -e frame.number -e frame.time_epoch >$(TIMELINE)/combined.clock
	jq -r 'select(.packet)|[.packet,."frame.time_epoch"]|@tsv' $(TIMELINE)/combined.events | awk 'NR==FNR{time[$$1]=$$2;next} !($$1 in time)||"t"$$2!="t"time[$$1]{exit 1}' $(TIMELINE)/combined.clock -
	LC_ALL=C awk -f $(SRC)/stream-records.awk -f $(SRC)/timeline.awk >$(TIMELINE)/controls
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 | jq -es 'map(.packet)==[1,2,3,3,4,4,null] and .[1].time_reversed==1 and .[2].kind=="resp" and .[3].kind=="tcp_control" and .[4].kind=="resp" and .[-1].time_reversals==1 and .[-1].fin==2'
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080,git:51001 | jq -es 'length==1 and .[0].ambiguous_ports==4 and .[0].events==0'
	# A Simple Packet Block has no timestamp. Preserve that absence.
	timeout 10 $(EDITCAP) -F pcapng tests/replay/dns.pcap $(TIMELINE)/converted
	timeout 10 $(INSPECT) $(TIMELINE)/converted --capture-headers >$(TIMELINE)/clean
	{ head -c72 $(TIMELINE)/clean; printf '\003\0\0\0\130\0\0\0\110\0\0\0'; dd if=tests/replay/dns.pcap bs=1 skip=40 count=72 status=none; printf '\130\0\0\0'; } >$(TIMELINE)/untimed
	timeout 10 $(INSPECT) $(TIMELINE)/untimed --timeline dns:53 --where '!frame.time_epoch' | jq -es 'length==2 and (.[0]|has("frame.time_epoch")) and .[0]."frame.time_epoch"==null and .[-1].untimed_packets==1'
	# Repeated UDP tuples on different interfaces and sections retain
	# distinct global stream numbers. These datagrams are not DNS.
	timeout 10 $(INSPECT) tools/segments/fixtures/clocks.pcapng --timeline dns:58322 | jq -es '[.[:-1][]|[.section,.interface,."udp.stream"]]==[[0,1,0],[0,0,1],[0,1,0],[1,0,2]] and .[-1].dns_datagram_errors==4 and .[-1].time_reversals==0'
	LC_ALL=C awk -v pressure=1 -f $(SRC)/stream-records.awk -f $(SRC)/timeline.awk >$(TIMELINE)/pressure
	rc=0; timeout 15 $(INSPECT) $(TIMELINE)/pressure --timeline resp:38080 --where frame.number=4097 >$(TIMELINE)/busy 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==1 and .[0].events==4096 and .[0].untracked==1 and .[0].exhausted==1' $(TIMELINE)/busy
	@for options in 'dns:53,tls:53' 'quic:1,quic:1' 'git:-1' 'web:080' 'tls:443,' 'web:1 --where tls.record.length' 'resp:16379 --tsv git.command' 'bogus:2'; do \
	  rc=0; timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline $$options >$(TIMELINE)/refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2 && test ! -s $(TIMELINE)/refused; \
	done

# Join a guest MQTT 5 session and an MQTT 3.1.1 session on separate
# ports. Both levels use the same decoder and independent connection state.
.PHONY: timeline-mqtt
compare: timeline-mqtt
timeline-mqtt:
	mkdir -p $(TIMELINE)
	ulimit -s 4096; for family in 4 6; do \
	  gzip -dc examples/streams/mqtt/exchange-$$family.pcap.gz >$(TIMELINE)/mqtt-guest; \
	  for input in $(SRC)/mqtt.pcap $(TIMELINE)/mqtt-guest; do \
	    timeout 10 $(EDITCAP) -F pcapng "$$input" $(TIMELINE)/mqtt-section; cat $(TIMELINE)/mqtt-section; \
	  done >$(TIMELINE)/mqtt-pair; \
	  timeout 10 $(TSHARK) -n -r $(TIMELINE)/mqtt-pair -d tcp.port==1883,mqtt -d tcp.port==19883,mqtt -Y mqtt.msgtype \
	    -T fields -e frame.number -e tcp.stream -e mqtt.msgtype -e mqtt.len >$(TIMELINE)/mqtt-reference; \
	  timeout 10 $(INSPECT) $(TIMELINE)/mqtt-pair --timeline dns:53,mqtt5:1883,mqtt:19883 >$(TIMELINE)/mqtt-events; \
	  jq -r 'select(."mqtt.msgtype")|[.packet,."tcp.stream",."mqtt.msgtype",."mqtt.len"]|@tsv' $(TIMELINE)/mqtt-events | diff -u $(TIMELINE)/mqtt-reference -; \
	  jq -es '([.[]|select(.kind=="mqtt_control")]|length)==23 and ([.[]|select(.kind=="mqtt5_control")]|length)==22 and all(.[]|select(."mqtt.msgtype"); .from_client==."mqtt.client") and any(.[]; ."mqtt.complete"==1 and ."mqtt.request_in") and .[-1].mqtt_connects==3 and .[-1].mqtt_publishes==8 and .[-1].reset==2 and .[-1].dns_datagrams==2 and .[-1].unsupported==0 and (tostring|test("fixture|Omega|local/|sample")|not)' $(TIMELINE)/mqtt-events; \
	done
	timeout 10 $(INSPECT) $(TIMELINE)/mqtt-pair --timeline mqtt:1883,mqtt5:19883 | jq -es 'all(.[:-1][]; .kind=="tcp_control") and .[-1].unsupported==3 and .[-1].unpaired==3'
	# Preserve alias resolution, property metadata and reply links.
	gzip -dc $(SRC)/mqtt5-peer.pcap.gz >$(TIMELINE)/mqtt5-peer
	timeout 10 $(INSPECT) $(TIMELINE)/mqtt5-peer --decode mqtt5 19883 | jq -Sc 'select(.kind=="mqtt5_control")' >$(TIMELINE)/mqtt5-reference
	test "$$(wc -l <$(TIMELINE)/mqtt5-reference)" = 21
	timeout 10 $(INSPECT) $(TIMELINE)/mqtt5-peer --timeline mqtt5:19883 | jq -Sc 'select(.kind=="mqtt5_control")|del(.section,.interface,."frame.time_epoch",.service,.port,.from_client,.time_reversed)' | diff -u $(TIMELINE)/mqtt5-reference -
	@for options in 'mqtt:1883,mqtt5:1883' 'mqtt:1883 --where mqtt.topic_alias_limited'; do \
	  rc=0; timeout 10 $(INSPECT) $(TIMELINE)/mqtt-pair --timeline $$options >$(TIMELINE)/mqtt-refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2 && test ! -s $(TIMELINE)/mqtt-refused; \
	done

include tests/differential/service-statistics.mk
include tests/differential/service-intervals.mk
include tests/differential/timeline-tunnels.mk
include tests/differential/timeline-filters.mk
include tests/differential/timeline-table.mk
include tests/differential/timeline-sse.mk
include tests/differential/timeline-flows.mk
include tests/differential/active-decoders.mk
include tests/differential/application-fragments.mk
include tests/differential/large-datagrams.mk
include tests/differential/fragment-flows.mk
include tests/differential/timeline-window.mk
include tests/differential/timeline-window-flows.mk
