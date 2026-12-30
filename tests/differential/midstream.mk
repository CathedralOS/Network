# Drop the handshake from known traces. The first data-bearing frame
# in each direction is a candidate, never a byte-pattern search.
.PHONY: midstream
compare: midstream
MID := $(D)/midstream
MID_INSPECT := timeout 10 $(INSPECT)
MID_HTTP := --decode http 38080
MID_TLS := --decode tls 38443
MID_DNS := --decode dns 53
midstream:
	mkdir -p $(MID)
	timeout 10 $(EDITCAP) -r -F pcap $(HTTP_INPUT) $(MID)/http 3-16
	timeout 10 $(EDITCAP) -r -F pcap $(HTTP_INPUT) $(MID)/half 1 3-16
	timeout 10 $(EDITCAP) -r -F pcap $(HTTP_INPUT) $(MID)/response 5-16
	timeout 10 $(EDITCAP) -r -F pcap $(TCP_DNS_INPUT) $(MID)/dns 3-9
	timeout 10 $(EDITCAP) -r -F pcap $(TLS_INPUT) $(MID)/tls 3-13
	timeout 10 $(TSHARK) -n -r $(MID)/http -d tcp.port==38080,http -Y http -T fields \
	  -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http.request_in >$(MID)/http.ref
	test "$$(wc -l <$(MID)/http.ref)" = 4
	ulimit -s 3072; $(MID_INSPECT) /dev/stdin $(MID_HTTP) --tsv tcp.stream,http.request.method,http.response.code,http.request_in \
	  --midstream <$(MID)/http >$(MID)/http.tsv
	head -1 $(MID)/http.tsv | cut -f1-4 | cmp - <(printf 'packet\tmidstream_start\tmidstream_peer_start\treorder_source\n')
	tail -n+2 $(MID)/http.tsv | cut -f1,5- | diff -u $(MID)/http.ref -
	tail -n+2 $(MID)/http.tsv | cut -f2-4 | cmp - <(printf '2\t\t\n4\t2\t\n2\t4\t\n4\t2\t\n')
	$(MID_INSPECT) $(MID)/http $(MID_HTTP) | jq -es 'length==1 and .[0].midstream==2 and .[0].midstream_origins==null'
	$(MID_INSPECT) $(HTTP_INPUT) $(MID_HTTP) --midstream | jq -es 'length==5 and all(.[];.midstream_start==null) and .[-1].midstream_origins==0'
	$(MID_INSPECT) $(MID)/half $(MID_HTTP) --midstream | jq -es '.[0].midstream_start==null and .[1].midstream_start==5 and .[2].midstream_peer_start==5 and .[-1].midstream_origins==1'
	result=0; $(MID_INSPECT) $(MID)/response $(MID_HTTP) --midstream >$(MID)/unpaired 2>/dev/null || result=$$?; test $$result = 9
	jq -es '.[-1].responses==0 and .[-1].unpaired==1' $(MID)/unpaired
	timeout 10 $(TSHARK) -n -r $(MID)/dns -Y dns -T fields -e frame.number -e tcp.stream -e dns.qry.type -e dns.response_to -e dns.id | \
	  awk -F '\t' 'BEGIN{OFS=FS} {count=split($$3,types,",");split($$5,ids,","); for(message=1;message<=count;message++) print $$1,$$2,types[message],$$4,ids[message]}' >$(MID)/dns.ref
	test "$$(wc -l <$(MID)/dns.ref)" = 4
	ulimit -s 3072; $(MID_INSPECT) $(MID)/dns $(MID_DNS) --tsv tcp.stream,dns.qtype,dns.response_to,dns.id --midstream >$(MID)/dns.tsv
	tail -n+2 $(MID)/dns.tsv | awk -F '\t' 'BEGIN{OFS=FS} {print $$1,$$5,$$6,$$7,sprintf("0x%04x",$$8)}' | diff -u $(MID)/dns.ref -
	$(MID_INSPECT) $(MID)/dns $(MID_DNS) --midstream | jq -es '.[0].midstream_start==1 and .[0].packet==2 and .[1].midstream_start==1 and .[2].midstream_peer_start==1 and .[-1].matched==2'
	timeout 10 $(TSHARK) -n -r $(MID)/tls -d tcp.port==38443,tls -Y tls.record.length -T fields -e frame.number -e tls.record.length | \
	  awk -F '\t' '{count=split($$2,sizes,","); for(record=1;record<=count;record++) print $$1 "\t" sizes[record]}' >$(MID)/tls.ref
	test "$$(wc -l <$(MID)/tls.ref)" = 11
	ulimit -s 3072; $(MID_INSPECT) $(MID)/tls $(MID_TLS) --tsv tls.record.length --midstream | tail -n+2 | cut -f1,5 | diff -u $(MID)/tls.ref -
	$(MID_INSPECT) $(MID)/tls $(MID_TLS) --midstream | jq -es '.[-1].records==11 and .[-1].hellos==0 and .[-1].certificate_lists==0 and .[-1].visible_alerts==0 and all(.[:-1][];.midstream_start>0 and ."tls.handshake.type"==null)'
	ulimit -s 3072; for scenario in aligned disputed missing conflict earlier bad-http bad-dns alert no-ack partial many; do \
	  input=$(MID)/$$scenario; \
	  LC_ALL=C awk -f $(SRC)/stream-records.awk -f $(SRC)/midstream.awk -v scenario="$$scenario" >"$$input"; \
	  protocol=http; case $$scenario in alert) protocol=tls;; bad-dns) protocol=dns;; esac; \
	  result=0; $(MID_INSPECT) "$$input" --decode "$$protocol" 38080 --midstream --reorder --decoders 4097 >"$$input.rows" 2>/dev/null || result=$$?; \
	  case $$scenario in aligned|alert|many) test $$result = 0;; *) test $$result = 9;; esac; \
	done
	jq -es 'length==3 and .[0].packet==4 and .[0].reorder_source==3 and .[0].midstream_start==2 and .[1].midstream_peer_start==2 and .[-1].duplicate_segments==1' $(MID)/aligned.rows
	! grep -Fq 'secret' $(MID)/aligned.rows
	$(MID_INSPECT) $(MID)/aligned $(MID_HTTP) --tsv http.request.uri.path --midstream --reorder --where 'http.request' | tail -n+2 | cmp - <(printf '4\t2\t\t3\t/visible\n')
	jq -es '.[-1].reorder_first_conflict==4 and .[-1].reorder_disputed_source==3' $(MID)/disputed.rows
	jq -es '.[-1].reorder_first_pending==3' $(MID)/missing.rows
	jq -es '.[-1].conflicting_repeats==1' $(MID)/conflict.rows
	jq -es '.[-1].unverified_repeats==1' $(MID)/earlier.rows
	jq -es 'length==2 and all(.[];.invalid==1 and .selected==0)' $(MID)/bad-{http,dns}.rows
	jq -es '.[0]."tls.control.status"==2 and .[-1].visible_alerts==0' $(MID)/alert.rows
	jq -es '.[-1].midstream==1 and .[-1].midstream_origins==0' $(MID)/no-ack.rows
	jq -es '.[-1].partial==1 and .[-1].selected==0' $(MID)/partial.rows
	jq -es '.[4097].midstream_start==4098 and .[4097].midstream_peer_start==4097 and .[8193].midstream_peer_start==1 and .[-1].midstream_origins==8194' $(MID)/many.rows
	timeout 10 $(EDITCAP) -s 43 -F pcap $(MID)/partial $(MID)/short
	result=0; $(MID_INSPECT) $(MID)/short $(MID_HTTP) --midstream --where 'frame.number=99' >$(MID)/cut 2>/dev/null || result=$$?; test $$result = 9
	jq -es 'length==1 and .[0].truncated==1 and .[0].midstream_origins==0' $(MID)/cut
	for family in 4 6; do \
	  $(APP_RECORDS) -v family=$$family -v scenario=visible >$(MID)/fragmented-$$family; \
	  $(MID_INSPECT) $(MID)/fragmented-$$family $(MID_HTTP) --reassemble --midstream --reorder | \
	    jq -es '.[0].midstream_start==2 and .[0].ip_sources==[3,4] and .[1].midstream_start==6 and .[1].midstream_peer_start==2 and .[-1].ip_reassembled==3'; \
	done
	for options in '--decode http 38080 --capture' '--decode dns 53 --capture-flows' '--decode http 38080 --capture-exchanges' '--decode web 38080 --object' \
	  '--decode http 38080 --latency' '--decode mqtt 1883' '--decode http2 443' '--timeline web:38080' '--tcp' '--decode tls 38443 --midstream' '--decode tls 38443 --reorder'; do \
	  result=0; $(MID_INSPECT) $(MID)/http $$options --midstream >$(MID)/refused 2>/dev/null || result=$$?; test $$result = 2; test ! -s $(MID)/refused; \
	done
