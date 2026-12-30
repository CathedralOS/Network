.PHONY: occurrences
compare: occurrences
OCCURRENCES = tests/differential/dns-answers.pcap
occurrences:
	mkdir -p $(D)
	for term in 'count(dns.resp.ttl)==0' 'count(dns.resp.ttl)>2' 'min(dns.resp.ttl)==120 && max(dns.resp.ttl)==600' 'all dns.resp.ttl>100' 'all dns.resp.ttl>200' 'any dns.resp.ttl<300'; do \
	  timeout 10 $(TSHARK) -n -r $(OCCURRENCES) -Y "$$term" -T fields -e frame.number -e dns.resp.ttl >$(D)/occurrences.reference; \
	  query=$$(echo "$$term" | sed 's/dns\.resp\.ttl/dns.answer.ttl/g'); \
	  timeout 10 $(INSPECT) $(OCCURRENCES) --tsv dns.answer.ttl --where "$$query" | tail -n+2 | diff -u $(D)/occurrences.reference -; \
	done
	timeout 10 $(INSPECT) $(OCCURRENCES) --tsv 'dns.answer.ttl[1],dns.answer.ttl[1]@offset,dns.answer.ttl[1]@length,dns.answer.ttl@count' --where 'dns.answer.ttl[1] in {300..500} && dns.answer.ttl[1]@offset=96 && dns.answer.ttl[1]@length=4 && dns.answer.ttl@count=3' | tail -n+2 | cmp - <(printf '1\t300\t96\t4\t3\n')
	timeout 10 $(INSPECT) tests/differential/tcp-dns.pcap --decode dns 53 --tsv dns.id,dns.answer.ttl --where 'count(dns.answer.ttl)==1 && count(tcp.src_port)==1 && dns.qtype[0]@offset=26' | tail -n+2 | cmp - <(printf '6\t45057\t300\n')
	timeout 10 $(INSPECT) --filters | jq -es 'all(.[]|select(.id); .indexed==true and .quantifiers==["any","all"] and .attributes==["offset","length","count"] and .functions[0]=="count") and all(.[]|select(has("id")|not);has("indexed")|not)'
	for expr in 'count(unknown)=0' 'all dns.id in {1,2}' 'dns.id[0]@count=0' 'dns.id[-1]' 'min(dns.qname)=1'; do \
	  rc=0;timeout 10 $(INSPECT) $(OCCURRENCES) --where "$$expr" >$(D)/occurrence-bad 2>/dev/null || rc=$$?;test $$rc = 2 && test ! -s $(D)/occurrence-bad || exit 1; \
	done
