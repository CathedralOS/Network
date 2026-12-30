# Defragment IP, then close a TCP gap whose two segments were both split.
.PHONY: application-fragments
compare: application-fragments
APP_FRAG := $(D)/application-fragments
APP_RECORDS := LC_ALL=C awk -f $(SRC)/stream-records.awk -f $(SRC)/application-fragments.awk
APP_REFERENCE := timeout 10 $(TSHARK) -n -2 $(CHECKSUMS) -o ip.defragment:TRUE -o ipv6.defragment:TRUE \
  -o tcp.reassemble_out_of_order:TRUE -d tcp.port==38080,http
APP_SCAN := --timeline web:38080,dns:53
APP_REASSEMBLE := --reassemble --reorder
application-fragments:
	mkdir -p $(APP_FRAG)
	ulimit -s 3072; for family in 4 6; do \
	  trace=$(APP_FRAG)/mixed-$$family; \
	  $(APP_RECORDS) -v family=$$family >"$$trace"; \
	  $(APP_REFERENCE) -r "$$trace" -Y 'tcp.checksum.status==1 || udp.checksum.status==1' \
	    -T fields -e frame.number -e ip.fragment -e ipv6.fragment -e http.request.method -e http.response.code -e dns.qry.type >"$$trace.reference"; \
	  test "$$(wc -l <"$$trace.reference")" = 6; \
	  cut -f1 "$$trace.reference" | cmp - <(printf '1\n2\n5\n7\n8\n10\n'); \
	  $(APP_REFERENCE) -r "$$trace" -Y http -T fields -e frame.number -e tcp.stream -e http.request.method -e http.response.code -e http.request_in >"$$trace.http"; \
	  timeout 10 $(INSPECT) /dev/stdin --decode http 38080 --tsv tcp.stream,http.request.method,http.response.code,http.request_in \
	    $(APP_REASSEMBLE) --decoders 4097 --flows 8192 --where '!frame.offset && frame.link_type=101 && frame.length>45' <"$$trace" \
	    | tail -n+2 | diff -u "$$trace.http" -; \
	  timeout 10 $(INSPECT) "$$trace" --tcp --tsv tcp.stream --reassemble | tail -n+2 | cut -f1 | cmp - <(printf '1\n2\n5\n8\n10\n'); \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --tsv web.request.method,web.response.status,dns.qtype $(APP_REASSEMBLE) \
	    --where 'web.request || web.response || dns.id' | tail -n+2 | cut -f1,7-9 | diff -u <(tail -3 "$$trace.reference" | cut -f1,4-6) -; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) $(APP_REASSEMBLE) >"$$trace.rows"; \
	  jq -es 'length==6 and .[2].packet==7 and .[2].ip_sources==[3,7] and .[2]."dns.id"==4660 and .[3].packet==8 and .[3].reorder_source==5 and .[3].ip_sources==[6,8] and .[3].reorder_ip_sources==[4,5] and .[4].ip_sources==[9,10] and .[4].reorder_ip_sources==null and .[4]."web.request_in"==8 and .[-1].ip_fragments==8 and .[-1].ip_reassembled==4 and .[-1].reorder_released==1' "$$trace.rows"; \
	  jq -r 'select(.ip_sources)|[.packet,(.ip_sources|sort|join(","))],(select(.reorder_source)|[.reorder_source,(.reorder_ip_sources|sort|join(","))])|@tsv' "$$trace.rows" | sort -n >"$$trace.sources"; \
	  awk -F '\t' 'NR>2{split($$2 $$3,source,","); low=source[1]<source[2]?1:2; print $$1 "\t" source[low] "," source[3-low]}' "$$trace.reference" | diff -u "$$trace.sources" -; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --interval 1 $(APP_REASSEMBLE) | jq -es '.[-1].scanned==10 and .[-1].interval_packets==6 and .[-1].events==5'; \
	  timeout 10 $(INSPECT) "$$trace" --decode http 38080 $(APP_REASSEMBLE) --where 'frame contains "GET"' | jq -es 'length==2 and .[0].packet==8'; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) | jq -es '.[-1].ip_reassembled==null and .[-1].events==2'; \
	  $(APP_RECORDS) -v family=$$family -v scenario=tagged -v link_type=1 >"$$trace.vlan"; \
	  timeout 10 $(INSPECT) "$$trace.vlan" --timeline dns:53 --reassemble --where '!frame.offset && frame.link_type=101' | jq -es '.[0].ip_sources==[2,3] and .[1].ip_sources==[1,4] and .[-1].conversations==2'; \
	done
	ulimit -s 3072; for family in 4 6; do \
	  for scenario in pressure overlap missing; do \
	    trace=$(APP_FRAG)/$$scenario-$$family; \
	    $(APP_RECORDS) -v family=$$family -v scenario=$$scenario >"$$trace"; \
	    result=0; timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) $(APP_REASSEMBLE) >"$$trace.rows" 2>"$$trace.err" || result=$$?; \
	    case "$$scenario" in \
	      pressure) test $$result = 4; jq -es '.[0].ip_sources==[2,4] and .[-1].ip_limits==1 and .[-1].ip_first_limit==3 and .[-1].ip_pending==1 and .[-1].ip_first_gap==1' "$$trace.rows";; \
	      overlap) test $$result = 9; jq -es 'length==1 and .[0].ip_overlaps>0 and .[0].ip_first_rejected==2 and .[0].ip_reassembled==0' "$$trace.rows";; \
	      missing) test $$result = 9; jq -es '.[-1].ip_pending==1 and .[-1].ip_first_gap==6 and .[-1].reorder_pending==1 and .[-1].reorder_first_pending==5 and .[-1].events==3' "$$trace.rows";; \
	    esac; \
	  done; \
	done
	result=0; timeout 10 $(INSPECT) tools/inspect/fixtures/fragments.pcapng --timeline dns:53 --reassemble --where 'frame.number=99' \
	  >$(APP_FRAG)/sections 2>$(APP_FRAG)/error || result=$$?; test $$result = 9
	jq -es 'length==1 and .[0].ip_reassembled==3 and .[0].ip_duplicates==1 and .[0].ip_expired==1 and .[0].ip_pending==3 and .[0].ip_first_gap==2' $(APP_FRAG)/sections
	for request in '--decode http 38080 --capture' '--decode http 38080 --capture-exchanges' '--timeline web:38080 --capture-flows' '--tcp --protobuf' '--tcp --reassemble'; do \
	  result=0; timeout 10 $(INSPECT) $(APP_FRAG)/mixed-4 $$request --reassemble --where 'frame.number=8' >$(APP_FRAG)/refused 2>$(APP_FRAG)/error || result=$$?; \
	  test $$result = 2; test ! -s $(APP_FRAG)/refused; \
	done
