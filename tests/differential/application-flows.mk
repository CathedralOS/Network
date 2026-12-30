# 4,097 SYNs for an unrelated port, then a complete independent MQTT
# connection. The last TCP rank is outside the application decoder array.
.PHONY: application-flows
compare: application-flows
APPLICATION_FLOWS := $(D)/application-flows
application-flows: timeline
	mkdir -p $(APPLICATION_FLOWS)
	for input in $(TIMELINE)/pressure $(SRC)/mqtt.pcap; do \
	  timeout 10 $(EDITCAP) -F pcapng "$$input" $(APPLICATION_FLOWS)/section; cat $(APPLICATION_FLOWS)/section; \
	done >$(APPLICATION_FLOWS)/combined
	timeout 10 $(TSHARK) -n -r $(APPLICATION_FLOWS)/combined -d tcp.port==19883,mqtt -Y mqtt.msgtype -T fields -e frame.number -e tcp.stream -e mqtt.msgtype -e mqtt.len >$(APPLICATION_FLOWS)/reference
	test "$$(wc -l <$(APPLICATION_FLOWS)/reference)" = 23
	ulimit -s 4096; timeout 10 $(INSPECT) /dev/stdin --decode mqtt 19883 --tsv tcp.stream,mqtt.msgtype,mqtt.len --flows 4098 --where 'tcp.stream=4097 && flow.first=4098' <$(APPLICATION_FLOWS)/combined | tail -n+2 | diff -u $(APPLICATION_FLOWS)/reference -
	timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --decode mqtt 19883 --flows 4098 | jq -es 'length==24 and .[0].packet==4101 and .[-1].conversations==1 and .[-1].controls==23 and .[-1].completed_exchanges==8 and .[-1].flow_capacity==4098 and .[-1].untracked==0 and .[-1].decoder_skipped_packets==0'
	timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --timeline mqtt:19883 --stats --flows 4098 | jq -es 'length==2 and .[0].conversations==1 and .[0].packets==35 and .[0].first_packet==4098 and .[0].events==27 and .[1].exhausted==0'
	timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --decode mqtt 19883 --capture-flows --reorder --flows 4098 \
	  --where 'mqtt.msgtype=3 && tcp.stream=4097' | cmp - <(timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --capture --where 'frame.number>=4098')
	# A full global listing cannot assign ranks to the final flow.
	rc=0; timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --decode mqtt 19883 --interval 1 --flows 4097 >$(APPLICATION_FLOWS)/listing 2>/dev/null || rc=$$?; test $$rc = 4
	tail -1 $(APPLICATION_FLOWS)/listing | jq -e '.untracked==35 and .decoder_skipped_packets==0 and .controls==0'
	rc=0; timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --decode mqtt 19883 --capture-flows --reorder --flows 4097 \
	  >$(APPLICATION_FLOWS)/exhausted 2>/dev/null || rc=$$?; test $$rc = 4; test ! -s $(APPLICATION_FLOWS)/exhausted
	# A full decoder table still tracks global ranks without admitting
	# the last two connections. Never deliver skipped replies to a peer.
	rc=0; timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --timeline mqtt:19883,resp:38080 --stats --flows 4098 >$(APPLICATION_FLOWS)/decoders 2>/dev/null || rc=$$?; test $$rc = 4
	jq -es '.[0].packets==0 and .[1].packets==4096 and .[-1].untracked==0 and .[-1].decoder_capacity==4096 and .[-1].decoder_skipped_conversations==2 and .[-1].decoder_skipped_packets==36 and .[-1].exhausted==1' $(APPLICATION_FLOWS)/decoders
	for options in '--timeline mqtt:19883 --flows 0' '--decode http 80 --flows 1048577' '--decode mqtt 19883 --capture-exchanges --flows 4098' '--decode web 80 --object --flows 4098 --where frame.number=1' '--dns --fallback --flows 2'; do \
	  rc=0; timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined $$options >$(APPLICATION_FLOWS)/refused 2>/dev/null || rc=$$?; \
	  test $$rc = 2 && test ! -s $(APPLICATION_FLOWS)/refused; \
	done
