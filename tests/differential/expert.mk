# Compare independent expert items and the packet facts underlying them.
.PHONY: expert
compare: expert
expert:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n $(CHECKSUMS) -r $(SRC)/mixed.pcap -Y '_ws.expert' -T fields -e frame.number -e ip.checksum.status -e udp.checksum.status -e tcp.checksum.status -e icmp.checksum.status | awk -F '\t' '{if ($$2=="0") print $$1,16; if ($$3=="0") print $$1,24; if ($$4=="0") print $$1,78; if ($$5=="0") print $$1,63}' >$(D)/expert.bad
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --expert >$(D)/expert.jsonl
	jq -r 'select(.kind=="expert" and .name=="checksum.mismatch") | "\(.packet) \(.field_id)"' $(D)/expert.jsonl | diff -u $(D)/expert.bad -
	jq -es '.[-1].findings==7 and .[-1].affected==6 and .[-1].warnings==5 and .[-1].notes==2 and .[-1].omitted==0 and ([.[]|select(.kind=="expert_count")|.count]|add)==7 and [.[]|select(.kind=="expert" and .packet==13)|[.offset,.length,.file_offset]]==[[14,20,"1515"],[40,2,"1541"]]' $(D)/expert.jsonl
	timeout 10 $(TSHARK) -n -r $(SRC)/icmp-quotes.pcap -T fields -E occurrence=f -e frame.number -e icmp.type -e icmp.code -e icmpv6.type | awk -F '\t' '{if (($$2==3 && $$3==4) || $$4==2) print $$1,11; if ($$2==11 || $$4==3) print $$1,10}' >$(D)/expert.icmp
	timeout 10 $(INSPECT) $(SRC)/icmp-quotes.pcap --expert | jq -r 'select(.kind=="expert") | "\(.packet) \(.code)"' | diff -u $(D)/expert.icmp -
	timeout 10 $(TSHARK) -n -r $(SRC)/dns-answers.pcap -Y 'dns.flags.rcode!=0' -T fields -e frame.number -e dns.flags.rcode >$(D)/expert.dns
	timeout 10 $(INSPECT) $(SRC)/dns-answers.pcap --expert --where 'dns.flags.response' | jq -r 'select(.kind=="expert" and .field=="dns.rcode") | [.packet,.value]|@tsv' | diff -u $(D)/expert.dns -
	timeout 10 $(EDITCAP) -s 80 $(SRC)/dns-answers.pcap $(D)/expert.cut.pcapng
	timeout 10 $(INSPECT) $(D)/expert.cut.pcapng --expert --where 'frame.truncated=true' | jq -es 'length==3 and .[0].name=="capture.truncated" and .[0].offset==80 and .[0].length==0 and .[-1].affected==1 and .[-1].packets==1'
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --expert --where 'frame.number>15' | jq -es 'length==1 and .[0].kind=="expert_summary" and .[0].packets==0'
	gzip -dc $(SRC)/stalled.pcap.gz | timeout 10 $(INSPECT) /dev/stdin --expert >$(D)/expert.stalled
	timeout 10 $(TSHARK) -n -r $(SRC)/stalled.pcap.gz -Y '_ws.expert && tcp.analysis.zero_window' -T fields -e frame.number >$(D)/expert.window
	jq 'select(.kind=="expert" and .name=="tcp.zero_window")|.packet' $(D)/expert.stalled | diff -u $(D)/expert.window -
	jq -es '.[-1].notes==169 and .[-1].warnings==2 and .[-1].errors==0 and .[-1].findings==171' $(D)/expert.stalled
	@if $(TSHARK) -G fields | grep -F 'tcp.checksum.partial' >/dev/null; then \
	  timeout 10 $(TSHARK) -n $(CHECKSUMS) -r $(SRC)/stalled.pcap.gz -Y 'tcp.checksum.partial && _ws.expert' -T fields -e frame.number >$(D)/expert.partial; \
	  jq 'select(.kind=="expert" and .name=="checksum.partial")|.packet' $(D)/expert.stalled | diff -u $(D)/expert.partial -; \
	fi
	timeout 10 $(INSPECT) --filters | jq -es 'map(select(.name|startswith("expert.")))|length==20 and all(.[]; .tsv and .values and .type=="unsigned" and (has("id")|not))'
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --tsv expert.count,expert.checksum --where 'expert.checksum>0 && expert.count=expert.warnings' | diff -u <(printf 'packet\texpert.count\texpert.checksum\n13\t2\t2\n14\t1\t1\n15\t1\t1\n') -
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --capture --where 'expert.warnings>0' | timeout 10 $(INSPECT) /dev/stdin --expert | jq -es '.[-1].packets==4 and .[-1].warnings==5 and .[-1].notes==0'
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --values expert.count | jq -es 'map(.rows)==[9,5,1,15] and .[-1].missing==0'
	timeout 10 $(INSPECT) $(SRC)/mixed.pcap --interval 3 --sum expert.checksum,expert.too_big | jq -es '[.[]|select(.kind=="interval")|.measures[0].sum|tonumber]|add==4'
	gzip -dc $(SRC)/stalled.pcap.gz | timeout 10 $(INSPECT) /dev/stdin --tsv expert.warnings,expert.notes --where 'expert.zero_window>0 && expert.partial=1 && expert.checksum=0' | cut -f1 | tail -n+2 | diff -u $(D)/expert.window -
