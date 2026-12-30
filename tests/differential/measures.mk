# Compare numeric interval occurrences, including repeated fields.
.PHONY: interval-measures
compare: interval-measures
interval-measures: tcp-windows handshake-latency
	ulimit -s 3072; for sample in ttl tcp; do \
	  case "$$sample" in \
	    ttl) capture=$(SRC)/dns-answers.pcap; arguments=; field=dns.answer.ttl; reference=dns.resp.ttl ;; \
	    tcp) capture=$(D)/stalled.pcap; arguments=--tcp; field=tcp.payload_length; reference=tcp.len ;; \
	  esac; \
	  target=$(D)/measure-$$sample; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -q -z "io,stat,1,SUM($$reference)$$reference,COUNT($$reference)$$reference,MIN($$reference)$$reference,MAX($$reference)$$reference" | \
	    awk -F'|' 'BEGIN{OFS="\t"} $$2 ~ /<>/ {print int($$2),int($$3),int($$4),int($$5),int($$6)}' >"$$target.reference"; \
	  test -s "$$target.reference"; \
	  timeout 10 $(INSPECT) "$$capture" $$arguments --interval 1 --sum "$$field" | \
	    jq -r 'select(.index != null)|[.index,.measures[0].sum,.measures[0].count,.measures[0].minimum,.measures[0].maximum]|@tsv' | diff -u "$$target.reference" -; \
	done
	# Two rows, one with three TTL occurrences. A missing @count contributes zero.
	timeout 10 $(INSPECT) $(SRC)/dns-answers.pcap --interval 1 --sum 'dns.answer.ttl,dns.answer.ttl[1],dns.answer.ttl@count,frame.length' | jq -es 'length==2 and .[0].measures==.[1].measures and (.[0].measures | map(.sum)==["1020","300","3","206"] and map(.rows)==[1,1,2,2] and map(.count)==[3,1,2,2] and .[2].minimum=="0" and .[1].field=="dns.answer.ttl[1]")'
	# Share one clock for new, repeated and total transmitted payload.
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --interval 1 --sum tcp.analysis.new_bytes,tcp.analysis.repeated_bytes,tcp.payload_length --flows 1 --where tcp.stream=0 | \
	  jq -es 'length==4 and (.[0].measures|map(.sum))==["65536","1024","66560"] and (.[1].measures|map(.sum))==["94464","0","94464"] and (.[2].measures|map(.sum))==["160000","1024","161024"] and .[3].coverage_unknown==0'
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --interval 3 --sum flow.first --flows 8 | jq -es 'length==4 and .[-1].measures[0].sum=="9"'
	# Two queries complete on one packet. Projected packet fields count per event.
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --interval 2 --sum frame.length,dns.answer.ttl,dns.answer.ttl@count,tcp.payload_length | \
	  jq -es 'length==4 and .[0].original=="103" and .[0].measures[0].sum=="206" and .[0].measures[1].count==0 and (.[0].measures[1]|has("minimum")|not) and .[0].measures[2].minimum=="0" and .[1].measures[1].sum=="300" and .[-2].measures[3].sum=="206"'
	timeout 10 $(INSPECT) $(D)/opening-backward.pcap --tcp --interval 1 --sum frame.number | jq -es '.[0].late and .[0].measures[0].sum=="3" and .[1].measures[0].sum=="3" and .[2].measures[0].sum=="6"'
	timeout 10 $(INSPECT) tools/inspect/fixtures/fragments.pcapng --interval 5 --sum frame.length | jq -es 'length==7 and all(.[]; .measures[0].sum==.original)'
	# Two sections with high timestamp words set. Each clock fits, the sum does not.
	cp tools/inspect/fixtures/section-selection.pcapng $(D)/measure-clock.pcapng
	printf '\377\377\377\377' | dd of=$(D)/measure-clock.pcapng bs=1 seek=184 count=4 conv=notrunc status=none
	cat $(D)/measure-clock.pcapng $(D)/measure-clock.pcapng >$(D)/measure-overflow.pcapng
	if timeout 10 $(INSPECT) $(D)/measure-overflow.pcapng --interval 1 --sum frame.number,frame.time_ticks >$(D)/measure-overflow.jsonl 2>$(D)/measure-overflow.err; then exit 1; else test $$? = 4; fi
	jq -es 'length==5 and .[0].index==null and .[0].measures[1].count==0 and .[1].measures[1].sum=="18446744069414650371" and .[-1].saturated and .[-1].measures[0].sum=="10" and .[-1].measures[1].sum=="18446744073709551615" and .[-1].measures[1].saturated' $(D)/measure-overflow.jsonl
	for arguments in '--sum frame.length' '--interval 1 --sum' '--interval 1 --sum unknown' '--interval 1 --sum ipv4.src' '--interval 1 --sum frame.bytes' '--interval 1 --sum frame.number,frame.number' '--interval 1 --sum frame.number,dns.id,frame.captured,tcp.seq,tcp.window' '--interval 1 --sum tcp.analysis.new_bytes' '--decode http 80 --interval 1 --sum http.time' '--tcp --interval 1 --sum tcp.analysis.coverage_limit' '--tcp --interval 1 --sum http.body_length'; do \
	  if timeout 10 $(INSPECT) $(TCP_DNS_INPUT) $$arguments >$(D)/measure-bad.out 2>$(D)/measure-bad.err; then exit 1; else test $$? = 2; fi; \
	  test ! -s $(D)/measure-bad.out; \
	done
