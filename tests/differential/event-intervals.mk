# A completed PDU shares its packet's clock and byte counts with sibling PDUs.
# CONNECT completes at the header terminator. Leave the 403 body out of the HTTP reference.
.PHONY: event-intervals
compare: event-intervals
event-intervals: tcp-windows handshake-latency
	ulimit -s 6144; for sample in stalled proxy mqtt publish dns http; do \
	  decode=; case "$$sample" in \
	    stalled) capture=$(D)/stalled.pcap; profile='--tcp'; filter=tcp; instances=frame.number ;; \
	    proxy) capture=$(D)/opening-proxy.pcap; profile='--decode proxy 30660'; decode='-d tcp.port==30660,http -o http.desegment_body:FALSE'; filter=http.response; instances=http.response.code ;; \
	    mqtt|publish) capture=$(MQTT_INPUT); profile='--decode mqtt 19883'; decode='-d tcp.port==19883,mqtt'; filter=mqtt; instances=mqtt.msgtype; \
	      if [[ "$$sample" == publish ]]; then filter='mqtt.msgtype==3'; fi ;; \
	    dns) capture=$(TCP_DNS_INPUT); profile='--decode dns 53'; filter=dns; instances=dns.id ;; \
	    http) capture=$(HTTP_INPUT); profile='--decode http 38080'; decode='-d tcp.port==38080,http'; filter=http.response; instances=http.response.code ;; \
	  esac; \
	  target=$(D)/interval-$$sample; selection=; case "$$sample" in \
	    proxy) selection='--where proxy.response' ;; \
	    http) selection='--where http.response' ;; \
	    publish) selection='--where mqtt.msgtype=3' ;; \
	  esac; \
	  timeout 10 $(TSHARK) -n -r "$$capture" $$decode -Y "$$filter" -T fields -e frame.time_relative -e frame.cap_len -e frame.len -e "$$instances" | \
	    awk -F '\t' 'BEGIN{OFS=FS} {bucket=int($$1); events[bucket]+=split($$4,items,","); packets[bucket]++; captured[bucket]+=$$2; original[bucket]+=$$3} END{for(bucket in events) print bucket,events[bucket],packets[bucket],captured[bucket],original[bucket]}' | sort -nk1 >"$$target.reference"; \
	  test -s "$$target.reference"; \
	  timeout 10 $(INSPECT) "$$capture" $$profile --interval 1 $$selection >"$$target.jsonl"; \
	  jq -r 'select(.kind=="event_interval")|[.index,.events,.packets,.captured,.original]|@tsv' "$$target.jsonl" | diff -u "$$target.reference" -; \
	  jq -es '.[-2].kind=="event_interval_summary" and .[-2].events==.[-1].selected and .[-2].events==(map(.events)[:-2]|add) and .[-2].packets==(map(.packets)[:-2]|add) and all(.[:-2][]; .kind=="event_interval" and .late==false)' "$$target.jsonl"; \
	done
	# Two questions in frame 4. Selecting only one still counts all 103 packet bytes.
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --interval 2 --where dns.id=45057 | jq -es 'length==4 and .[0].index=="1" and .[0].events==1 and .[0].captured=="103" and .[1].index=="2" and .[2].events==2 and .[2].packets==2'
	ulimit -s 3072; timeout 10 $(INSPECT) $(D)/opening-backward.pcap --tcp --interval 1 --flows 9 | jq -es 'length==4 and .[0].index=="-1" and .[0].late and .[1].events==2 and .[2].events==3 and .[2].late_events==1'
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --interval 1 --where frame.number=0 | jq -es 'length==2 and .[0].events==0 and .[0].scanned==169 and .[1].selected==0'
	if timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --interval 1 --flows 1 >$(D)/interval-limited.jsonl 2>$(D)/interval-limited.err; then exit 1; else test $$? = 4; fi
	jq -es '.[-2].events==3 and .[-2].scanned==19 and .[-1].untracked==9' $(D)/interval-limited.jsonl
	timeout 10 $(EDITCAP) -r -F pcapng $(HTTP_INPUT) $(D)/interval-single.pcapng 1
	for section in {1..65}; do cat $(D)/interval-single.pcapng; done >$(D)/interval-clocks.pcapng
	if timeout 10 $(INSPECT) $(D)/interval-clocks.pcapng --tcp --interval 1 >$(D)/interval-clocks.jsonl 2>$(D)/interval-clocks.err; then exit 1; else test $$? = 4; fi
	jq -es 'length==66 and .[-2].events==65 and .[-2].omitted_events==1 and .[-1].untracked==0 and all(.[:-2][]; .events==1 and .index=="0")' $(D)/interval-clocks.jsonl
	for arguments in '--tcp --interval 0' '--tcp --intervalx 1' '--decode dns 53 --interval 1 --flows 1048577' '--decode http 80 --interval 18446744073709551616' '--tcp --interval 1 --latency' '--decode mqtt 19883 --interval 1 --tsv mqtt.msgtype' '--follow 1 --large --decode http --interval 1' '--tcp --interval 1 --where http.time'; do \
	  if timeout 10 $(INSPECT) $(HTTP_INPUT) $$arguments >$(D)/interval-bad.out 2>$(D)/interval-bad.err; then exit 1; else test $$? = 2; fi; \
	  test ! -s $(D)/interval-bad.out; \
	done
