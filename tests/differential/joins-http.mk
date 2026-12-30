.PHONY: http-joins
compare: http-joins
http-joins:
	mkdir -p $(D)
	awk -f $(SRC)/joins-packets.awk -f $(SRC)/joins-http.awk >$(D)/joins-http.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/joins-http.dump $(D)/joins-http.pcap
	ulimit -s 6144; rc=0; timeout 10 $(INSPECT) $(D)/joins-http.pcap --joins --http 8080 >$(D)/joins-http.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -esf $(SRC)/joins-http.jq $(D)/joins-http.jsonl
	timeout 10 $(INSPECT) $(D)/joins-http.pcap --joins --http 8080 --latency --where 'tcp.stream<=4' | \
	  jq -es 'map(.samples)==[4,4,5,5,5,4,null] and .[4].field=="http.time" and .[4].p99.high=="0.003000000"'
	# Recover the first final response head, not the end of its body.
	gzip -dc $(SRC)/proxy-peer.pcap.gz >$(D)/joins-proxy.pcap
	@compare_http() { \
	  timeout 10 $(TSHARK) -nr "$$1" -o http.desegment_body:FALSE -Y "$$3" -Tfields \
	    -e tcp.stream -e frame.number -e http.request.method -e http.response.code -e http.time -e http.request_in | \
	    awk -F '\t' 'BEGIN {OFS="\t"} $$3!="" {method[$$2]=$$3} $$4~/^(101|[2-5][0-9][0-9])$$/ && !done[$$1]++ {print $$1,$$6,method[$$6],$$2,$$4,int($$5*1000000+.5)}' >$(D)/joins-http.reference; \
	  test -s $(D)/joins-http.reference; \
	  timeout 10 $(INSPECT) "$$1" --joins --http "$$2" --where "tcp.stream<$$4" >$(D)/joins-http.actual; \
	  jq -r 'select(.http and .time.resolution==6) | [.stream,.http.client_packet,.http.method,.http.server_packet,.http.code,.http.response_ticks] | @tsv' \
	    $(D)/joins-http.actual | diff -u $(D)/joins-http.reference -; \
	}; \
	compare_http $(D)/joins-http.pcap 8080 'tcp.stream<5 and (http.request or http.response)' 5; \
	compare_http $(D)/joins-proxy.pcap 30660 'http.request or http.response' 9; \
	jq -es '.[0].http.code==403 and .[0].http.status=="response" and all(.[1:9][]; .http.status=="connect")' $(D)/joins-http.actual; \
	for family in 4 6; do \
	  compare_http "examples/resources/resources-$$family.pcap" 18184 'http.request or http.response' 2; \
	  jq -es 'all(.[:2][]; .http.host=="agrees" and .http.query_to_response_ticks!=null)' $(D)/joins-http.actual; \
	done
	# Only the packet containing HTTP headers can carry coalesced body data.
	timeout 10 $(EDITCAP) -F pcap -r $(D)/joins-http.pcap $(D)/joins-http-kept.pcap 25-32 34 36
	ulimit -s 6144; timeout 10 $(INSPECT) $(D)/joins-http.pcap --joins --http 8080 --capture --where 'tcp.stream=2' | cmp - $(D)/joins-http-kept.pcap
	timeout 10 $(INSPECT) $(D)/joins-http-kept.pcap --joins --http 8080 | jq -es '.[0].http.doh_headers=="both" and .[0].http.response_ticks=="3000"'
	@for flow in 5 6 7 8 9; do \
	  expected=9; if test "$$flow" = 9; then expected=4; fi; \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-http.pcap --joins --http 8080 --capture --where "tcp.stream in {0,$$flow}" >$(D)/http-refused 2>/dev/null || rc=$$?; \
	  test "$$rc" = "$$expected"; test ! -s $(D)/http-refused; \
	done
	awk -v pressure=1 -f $(SRC)/joins-packets.awk -f $(SRC)/joins-http.awk >$(D)/http-busy.dump
	timeout 10 $(TEXT2PCAP) -q -F pcap -l 101 -t '%H:%M:%S.%f' $(D)/http-busy.dump $(D)/http-busy.pcap
	rc=0; timeout 10 $(INSPECT) $(D)/http-busy.pcap --joins --http 8080 >$(D)/http-busy.jsonl 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es 'length==66 and .[64].http.status=="limit" and .[-1].http_limited==1 and all(.[:64][]; .http.status=="partial")' $(D)/http-busy.jsonl
	@for args in '--http' '--http 0' '--http 65536' '--http 443 --protobuf' '--http 80 --tls 443' '--http 80 --capture --latency'; do \
	  rc=0; timeout 10 $(INSPECT) $(D)/joins-http.pcap --joins $$args >/dev/null 2>&1 || rc=$$?; test "$$rc" = 2; \
	done
