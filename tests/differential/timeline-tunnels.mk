# Four independent peer sessions in separate PCAPNG sections. Keep one
# capture-wide numbering for every packet and stream.
.PHONY: timeline-tunnels
compare: timeline-tunnels
TUNNEL_PORTS := mqtt:19883,proxy:30660,websocket:30954,websocket2:38086
timeline-tunnels:
	mkdir -p $(TIMELINE)
	gzip -dc $(SRC)/proxy-peer.pcap.gz >$(TIMELINE)/proxy-peer.pcap
	gzip -dc $(SRC)/ws-peer.pcap.gz >$(TIMELINE)/ws-peer.pcap
	gzip -dc $(SRC)/websocket2/peer.pcap.gz >$(TIMELINE)/websocket2.pcap
	for input in $(SRC)/mqtt.pcap $(TIMELINE)/proxy-peer.pcap $(TIMELINE)/ws-peer.pcap $(TIMELINE)/websocket2.pcap; do \
	  timeout 10 $(EDITCAP) -F pcapng "$$input" $(TIMELINE)/tunnel-section; cat $(TIMELINE)/tunnel-section; \
	done >$(TIMELINE)/tunnels
	ulimit -s 3072; timeout 10 $(INSPECT) /dev/stdin --timeline $(TUNNEL_PORTS) <$(TIMELINE)/tunnels >$(TIMELINE)/tunnel-events
	jq -es '.[-1].events==length-1 and .[-1].selected==209 and .[-1].controls==46 and .[-1].mqtt_connects==1 and .[-1].mqtt_publishes==6 and .[-1].proxy_requests==9 and .[-1].proxy_responses==9 and .[-1].proxy_tunnels==8 and .[-1].websocket_upgrades==1 and .[-1].websocket_messages==4 and .[-1].websocket_controls==4 and .[-1].websocket2_offers==3 and .[-1].websocket2_established==2 and .[-1].websocket2_rejected==1 and .[-1].websocket2_messages==4 and .[-1].websocket2_controls==6 and (tostring|test("fixture|hello world|/first|/refused|127[.]0[.]0|cookie|authorization";"i")|not)' $(TIMELINE)/tunnel-events
	# Check the CONNECT transaction and each upgraded frame against TShark.
	timeout 12 $(TSHARK) -n -r $(TIMELINE)/tunnels -d tcp.port==30660,http -o http.desegment_body:FALSE -Y 'tcp.port==30660 && http.response' \
	  -T fields -e frame.number -e tcp.stream -e http.request_in -e http.response.code >$(TIMELINE)/tunnel-proxy
	jq -r 'select(.kind=="proxy_response")|[.packet,."tcp.stream",."proxy.request_in",."proxy.response.code"]|@tsv' $(TIMELINE)/tunnel-events | diff -u $(TIMELINE)/tunnel-proxy -
	timeout 12 $(TSHARK) -n -r $(TIMELINE)/tunnels -d tcp.port==30954,http -Y 'tcp.port==30954 && websocket' \
	  -T fields -e frame.number -e tcp.stream -e websocket.opcode -e websocket.payload_length | \
	  awk -F '\t' 'BEGIN {OFS="\t"} {frames=split($$3,opcode,","); if (split($$4,size,",")!=frames) exit 1; for (frame=1;frame<=frames;frame++) print $$1,$$2,opcode[frame],size[frame]}' >$(TIMELINE)/tunnel-upgrades
	jq -r 'select(.kind=="websocket_frame")|[.packet,."tcp.stream",."websocket.opcode",."websocket.payload_length"]|@tsv' $(TIMELINE)/tunnel-events | diff -u $(TIMELINE)/tunnel-upgrades -
	# Each standalone decoder has an independent TShark comparison,
	# including DATA extraction and WebSocket decoding by HTTP/2 stream.
	for binding in proxy:30660 websocket:30954 websocket2:38086; do \
	  service="$${binding%:*}"; port="$${binding#*:}"; \
	  timeout 10 $(INSPECT) $(TIMELINE)/tunnels --decode "$$service" "$$port" | jq -Sc 'select(.packet)' >$(TIMELINE)/tunnel-profile; \
	  jq -Sc --arg service "$$service" 'select(.service==$$service and .kind!="tcp_control")|del(.section,.interface,."frame.time_epoch",.service,.port,.from_client,.time_reversed)' $(TIMELINE)/tunnel-events | diff -u $(TIMELINE)/tunnel-profile -; \
	done
	timeout 10 $(INSPECT) $(TIMELINE)/tunnels --timeline $(TUNNEL_PORTS) --stats | \
	  jq -es '([.[:-1][].events]|add)==.[-1].selected and ([.[:-1][].tcp_controls]|add)==46 and .[1].events-.[1].tcp_controls==112 and .[2].events-.[2].tcp_controls==9 and .[3].events-.[3].tcp_controls==19'
	timeout 10 $(INSPECT) $(TIMELINE)/tunnels --timeline $(TUNNEL_PORTS) --interval 0.125 --where "tcp.stream=11" | \
	  jq -es 'all(.[:-1][]; .service=="websocket2") and ([.[:-1][].application_events]|add)==19 and ([.[:-1][].events]|add)==.[-1].selected and .[-1].events==209 and .[-1].websocket2_frames==11 and .[-1].websocket_frames==9'
	# A malformed or reset HTTP/2 stream does not imply a TCP reset.
	for scenario in mask reset pressure; do \
	  LC_ALL=C awk -v scenario="$$scenario" -f $(SRC)/stream-records.awk -f $(SRC)/websocket2/cases.awk >$(TIMELINE)/tunnel-case; \
	  result=0; timeout 10 $(INSPECT) $(TIMELINE)/tunnel-case --timeline websocket2:38080 >$(TIMELINE)/tunnel-$$scenario 2>/dev/null || result=$$?; \
	  if test "$$scenario" = pressure; then test $$result = 4; else test $$result = 0; fi; \
	done
	jq -es '.[-2].kind=="websocket2_invalid" and .[-1].websocket2_invalid==1 and .[-1].websocket2_frames==0 and .[-1].invalid==0' $(TIMELINE)/tunnel-mask
	jq -es '.[-2]."websocket2.reset_code"==8 and .[-1].websocket2_resets==1 and .[-1].reset==0' $(TIMELINE)/tunnel-reset
	jq -es '.[-1].websocket2_offers==128 and .[-1].websocket2_limits==1 and .[-1].events==length-1 and .[-1].exhausted==1' $(TIMELINE)/tunnel-pressure
