# Compare maximum IPv4 and IPv6 datagrams with TShark. Reverse arrival
# makes the final delivery position different from byte order.
.PHONY: large-datagrams
compare: large-datagrams
LARGE_IP := $(D)/large-datagrams
large-datagrams:
	mkdir -p $(LARGE_IP)
	ulimit -s 3072; for family in 4 6; do \
	  trace=$(LARGE_IP)/maximum-$$family; \
	  $(APP_RECORDS) -v family=$$family -v scenario=large >"$$trace"; \
	  $(APP_REFERENCE) -r "$$trace" -Y 'dns || http' -T fields -e frame.number -e ip.fragment -e ipv6.fragment \
	    -e ip.reassembled.length -e ipv6.reassembled.length -e udp.checksum.status -e tcp.checksum.status \
	    -e udp.length -e dns.qry.type -e http.request.method -e http.content_length -e dns.opt.code >"$$trace.reference"; \
	  test "$$(wc -l <"$$trace.reference")" = 2; \
	  cut -f1,6,7,12 "$$trace.reference" | cmp - <(printf '64\t1\t\t12\n73\t\t1\t\n'); \
	  timeout 10 $(INSPECT) "$$trace" --reassemble >"$$trace.packets"; \
	  jq -r 'select(.kind=="reassembled" and .status=="ok")|[.packet,.received]|@tsv' "$$trace.packets" \
	    | diff -u <(awk -F '\t' '{print $$1 "\t" $$4 $$5}' "$$trace.reference") -; \
	  jq -rs 'map(select(.kind=="fragment_source"))|group_by(.packet)[]|[.[0].packet,(sort_by(.offset)|map(.source)|join(","))]|@tsv' "$$trace.packets" \
	    | diff -u <(awk -F '\t' '{print $$1 "\t" $$2 $$3}' "$$trace.reference") -; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --tsv udp.length,dns.qtype,web.request.method --reassemble --where 'dns.id || web.request' \
	    | tail -n+2 | cut -f1,7-9 | diff -u <(cut -f1,8-10 "$$trace.reference") -; \
	  timeout 10 $(INSPECT) "$$trace" --decode http 38080 --tsv http.request.method,http.content_length --reassemble \
	    | tail -n+2 | diff -u <(tail -1 "$$trace.reference" | cut -f1,10-11) -; \
	  maximum=65535; test "$$family" != 6 || maximum=65575; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --reassemble >"$$trace.events"; \
	  jq -es '.[0].ip_sources==[range(1;65)] and .[3].ip_sources==[range(67;74)] and .[-1].ip_fragments==71 and .[-1].ip_reassembled==2' "$$trace.events"; \
	  timeout 10 $(EDITCAP) -r -F pcap "$$trace" "$$trace.dns" 1-64; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows --reassemble --where "dns.id && frame.length=$$maximum" | cmp - "$$trace.dns"; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows --around 0.000009 --reassemble --where web.request | cmp - "$$trace"; \
	  $(APP_RECORDS) -v family=$$family -v scenario=spans >"$$trace.excess"; \
	  result=0; timeout 10 $(INSPECT) "$$trace.excess" $(APP_SCAN) --capture-flows --reassemble --where dns.id >"$$trace.refused" 2>/dev/null || result=$$?; \
	  test $$result = 4; test ! -s "$$trace.refused"; \
	done
