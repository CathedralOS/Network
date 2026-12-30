.PHONY: turn-events
compare: turn-events
turn-events:
	mkdir -p $(D)
	gzip -dc tests/turn/channels.pcap.gz >$(D)/channels.pcap
	timeout 10 $(TSHARK) -n -2 -r $(D)/channels.pcap -d udp.port==30635,stun -Y stun.response-to -T fields \
	  -e frame.number -e stun.response-to -e stun.time | awk -F '\t' '{printf "%s\t%s\t%.0f\n", $$1,$$2,$$3*1000000}' >$(D)/turn-delay.reference
	timeout 10 $(INSPECT) /dev/stdin --turn 30635 <$(D)/channels.pcap >$(D)/turn.rows
	test "$$(wc -l <$(D)/turn.rows)" = 80
	jq -r 'select(.status=="matched" and .resolution==6) | [.packet,.request,.delay_ticks] | @tsv' $(D)/turn.rows >$(D)/turn-delay.actual
	test "$$(wc -l <$(D)/turn-delay.reference)" = 28
	diff -u $(D)/turn-delay.reference $(D)/turn-delay.actual
	jq -es 'length==80 and (map(select(.status=="linked")) | length==16 and all(.channel==16385 and .peer_port==30637 and .request==(.packet - (if .from_server then 3 else 2 end)) and .response==(.request+1))) and (map(select(.error_code==401)) | length==4)' $(D)/turn.rows
	timeout 10 $(INSPECT) $(D)/channels.pcap --turn 30635 --where 'udp.stream=2 && frame.number=54' | jq -es 'length==1 and .[0].request==51 and .[0].response==52 and .[0].data_bytes==5'
	timeout 10 $(INSPECT) $(D)/channels.pcap --capture --where 'frame.number=54' >$(D)/orphan
	timeout 10 $(INSPECT) $(D)/orphan --turn 30635 | jq -es 'length==1 and .[0].status=="unknown_channel" and (.[]|has("request")|not)'
	timeout 10 $(EDITCAP) -F pcapng $(D)/channels.pcap $(D)/channels.pcapng
	cat $(D)/channels.pcapng $(D)/channels.pcapng | timeout 10 $(INSPECT) /dev/stdin --turn 30635 --where 'frame.number=94' | jq -es 'length==1 and .[0].flow_first==81 and .[0].request==91 and .[0].response==92'
	rc=0; timeout 10 $(INSPECT) $(D)/channels.pcap --turn 65536 >/dev/null 2>/dev/null || rc=$$?; test $$rc = 2
	LC_ALL=C awk -f $(SRC)/turn-pressure.awk >$(D)/turn-pressure.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/turn-pressure.pcap --turn 3478 >$(D)/turn-pressure.rows 2>$(D)/turn-pressure.err || rc=$$?; test $$rc = 4
	jq -es 'length>4096 and length<=8193 and .[-1].status=="limit" and all(.[:-1][]; .status=="pending")' $(D)/turn-pressure.rows
	rc=0; timeout 10 $(INSPECT) $(D)/turn-pressure.pcap --turn 3478 --where 'frame.number=1' >$(D)/turn-hidden.rows 2>/dev/null || rc=$$?; test $$rc = 4
	test "$$(wc -l <$(D)/turn-hidden.rows)" = 1
