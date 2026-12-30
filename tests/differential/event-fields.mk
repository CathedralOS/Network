# Mix first-generation and extended event IDs with wire and frame fields.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D ?= build/differential
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
TLS_INPUT := tools/inspect/fixtures/hello.pcap
.PHONY: check
check:
	mkdir -p $(D)/event-fields
	timeout 10 $(INSPECT) --filters | jq -es '
	  any(.name=="tls.record.split" and .type=="flag" and .tsv and .scope=="tls") and
	  any(.name=="http2.wire_length" and .type=="unsigned" and .values and .scope=="http2") and
	  any(.name=="http2.transfer_time" and .type=="duration_seconds" and (.values|not)) and
	  any(.name=="http2.transfer_time_ticks" and .values and .scope=="http2")
	'
	timeout 10 $(TSHARK) -n -r $(TLS_INPUT) -d tcp.port==38443,tls -Y tls.record.length -T fields -e frame.number -e tls.record.length |
	  awk -F '\t' 'BEGIN {OFS="\t"} {count=split($$2,sizes,",");for(record=1;record<=count;record++)print $$1,sizes[record],sizes[record]+5}' >$(D)/event-fields/tls
	ulimit -s 4096; timeout 10 $(INSPECT) $(TLS_INPUT) --decode tls 38443 --tsv tls.record.length,tls.record.wire_length --where 'tls.record.split=false && tls.record.length<tls.record.wire_length' |
	  tail -n+2 | diff -u $(D)/event-fields/tls -
	gzip -dc tests/differential/http2-peer.pcap.gz >$(D)/event-fields/peer
	timeout 15 $(TSHARK) -n -r $(D)/event-fields/peer -d tcp.port==38082,http2 -Y 'http2.headers.status || (http2.flags.end_stream==1 && tcp.srcport==38082)' \
	  -T fields -e frame.number -e frame.time_epoch -e http2.streamid -e http2.type -e http2.length -e http2.flags -e http2.headers.status |
	  awk -F '\t' 'BEGIN {OFS="\t"} {
	    split($$2,stamp,".")
	    if (!epoch) epoch=stamp[1]
	    now=(stamp[1]-epoch)*1000000+substr(stamp[2]"000000",1,6)
	    count=split($$3,streams,",");split($$4,types,",");split($$5,lengths,",");split($$6,flags,",")
	    for (frame=1; frame<=count; frame++) {
	      stream=streams[frame]
	      if (types[frame]==1 && $$7!="") { start[stream]=now; packet[stream]=$$1 }
	      if (types[frame]==0 && flags[frame]=="0x01") {
	        if (!(stream in start)) exit 1
	        elapsed=now-start[stream]
	        print $$1,stream,packet[stream],lengths[frame]+9,elapsed,sprintf("%.9f",elapsed/1000000)
	      }
	    }
	  }' >$(D)/event-fields/transfer
	test "$$(wc -l <$(D)/event-fields/transfer)" = 2
	ulimit -s 4096; timeout 10 $(INSPECT) $(D)/event-fields/peer --decode http2 38082 \
	  --tsv http2.streamid,http2.response_headers_in,http2.wire_length,http2.transfer_time_ticks,http2.transfer_time \
	  --where 'http2.transfer_time in {0.001..0.5} && http2.wire_length>http2.length' |
	  tail -n+2 | diff -u $(D)/event-fields/transfer -
	timeout 10 $(INSPECT) $(D)/event-fields/peer --decode http2 38082 --values http2.transfer_time_ticks |
	  jq -r 'select(.kind=="field_value") | [.first_packet,.value] | @tsv' | sort -n |
	  diff -u <(cut -f1,5 $(D)/event-fields/transfer) -
	timeout 10 $(INSPECT) $(D)/event-fields/peer --decode http2 38082 --interval 1 --sum http2.wire_length,http2.transfer_time_ticks --where http2.transfer_time |
	  jq -es '.[1].events==2 and (.[1].measures|map(.sum))==["1223","79044"]'
	gzip -dc tests/differential/http2-timing.pcap.gz >$(D)/event-fields/trailers
	timeout 10 $(INSPECT) $(D)/event-fields/trailers --decode http2 38082 --where 'http2.transfer_time=0' |
	  jq -es 'length==3 and all(.[:-1][]; .["http2.headers.trailer"]==1 and .["http2.transfer_time_ticks"]==0)'
	for args in '--where tls.record.split' '--values http2.transfer_time' '--tsv http2.wire_length@offset'; do
	  status=0; timeout 10 $(INSPECT) $(D)/event-fields/peer --decode http2 38082 $$args >$(D)/event-fields/rejected 2>/dev/null || status=$$?;
	  test "$$status" = 2 && test ! -s $(D)/event-fields/rejected || exit 1;
	done
