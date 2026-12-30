# Reuse the checked timeline recordings and pressure trace.
.PHONY: service-statistics
compare: service-statistics
service-statistics: timeline timeline-mqtt
	ulimit -s 4096; for family in 4 6; do \
	  gzip -dc examples/resources/dns/resources-$$family.pcap.gz >$(TIMELINE)/services; \
	  timeout 10 $(TSHARK) -n -r $(TIMELINE)/services -Y 'udp.port==53 || tcp.port==53 || tcp.port==18184' \
	    -T fields -e frame.number -e frame.time_epoch -e frame.len -e frame.cap_len -e tcp.srcport -e tcp.dstport -e tcp.stream \
	    -e udp.srcport -e udp.dstport -e udp.stream >$(TIMELINE)/frames; \
	  for cutoff in 0 40; do \
	    awk -v cutoff="$$cutoff" '$$1>cutoff' $(TIMELINE)/frames | awk -f $(SRC)/service-statistics.awk | sort -n >$(TIMELINE)/expected; \
	    timeout 10 $(INSPECT) /dev/stdin --timeline dns:53,web:18184,tls:443 --stats --where "frame.number>$$cutoff" <$(TIMELINE)/services >$(TIMELINE)/totals; \
	    jq -r 'select(.packets>0)|[.port,.conversations,.packets,.client_packets,.server_packets,.tcp_packets,.udp_packets,.captured_bytes,.original_bytes,.first_packet,.last_packet,.first_time,.last_time]|@tsv' \
	      $(TIMELINE)/totals | sort -n | diff -u $(TIMELINE)/expected -; \
	    jq -es 'length==4 and all(.[:-1][];.kind=="service_statistics") and (.[2]|.port==443 and .observed_packets==0 and .packets==0 and (has("first_packet")|not)) and .[-1].events==24 and .[-1].duplicate_segments>0 and .[-1].selected==([.[:-1][].events]|add) and .[0].observed_conversations==2 and .[0].observed_packets==12' $(TIMELINE)/totals; \
	  done; \
	  ack=$$(awk 'NR==5 {print $$1}' $(TIMELINE)/frames); \
	  timeout 10 $(INSPECT) $(TIMELINE)/services --timeline dns:53 --stats --where "frame.number=$$ack" | jq -es '.[0].conversations==1 and .[0].tcp_packets==1 and .[0].events==0 and .[-1].selected==0'; \
	  timeout 10 $(EDITCAP) -r -s 64 -F pcapng $(TIMELINE)/services $(TIMELINE)/short "$$(head -1 $(TIMELINE)/frames|cut -f1)"; \
	  timeout 10 $(INSPECT) $(TIMELINE)/short --timeline dns:53 --stats | jq -es '.[0].packets==1 and .[0].captured_bytes==64 and .[0].original_bytes>64 and .[-1].dns_datagram_errors==1'; \
	done
	ulimit -s 4096; timeout 10 $(INSPECT) $(TIMELINE)/combined --timeline dns:53,web:18184,web:38082,tls:38443,quic:18853,git:19418,resp:16379 --stats >$(TIMELINE)/all-stats
	jq -es --slurpfile rows $(TIMELINE)/combined.events '.[-1]==$$rows[-1] and length==8 and all(.[:-1][]; . as $$entry | [$$rows[]|select(.port==$$entry.port)] as $$events | ($$events|length)==$$entry.events and ([$$events[]|select(.kind=="tcp_control")]|length)==$$entry.tcp_controls)' $(TIMELINE)/all-stats
	timeout 10 $(INSPECT) $(TIMELINE)/mqtt-pair --timeline dns:53,mqtt5:1883,mqtt:19883 --stats | jq -es 'length==4 and .[1].events-.[1].tcp_controls==22 and .[2].events-.[2].tcp_controls==23'
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --stats | jq -es '.[0].events==6 and .[0].packets==4 and .[0].tcp_controls==4 and .[0].first_time>.[0].last_time and .[-1].time_reversals==1'
	timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080,git:51001 --stats | jq -es 'length==3 and .[0].packets==0 and .[1].observed_packets==0 and .[-1].ambiguous_ports==4'
	timeout 10 $(INSPECT) $(TIMELINE)/untimed --timeline dns:53 --stats | jq -es '.[0].first_packet==1 and (.[0]|has("first_time") and .first_time==null and has("last_time") and .last_time==null)'
	rc=0; timeout 10 $(INSPECT) $(TIMELINE)/pressure --timeline resp:38080 --stats --where 'frame.number>4090' >$(TIMELINE)/at-limit 2>/dev/null || rc=$$?; test "$$rc" = 4
	jq -es '.[0].observed_packets==4096 and .[0].conversations==6 and .[0].last_packet==4096 and .[-1].untracked==1 and .[-1].exhausted==1' $(TIMELINE)/at-limit
	@for options in '--stats --stats' '--stats --where tls.record.length' '--stats --capacity 32' '--statsX' '--stats --tsv frame.number'; do \
	  rc=0; timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 $$options >$(TIMELINE)/bad-stats 2>/dev/null || rc=$$?; \
	  test "$$rc" = 2 && test ! -s $(TIMELINE)/bad-stats; \
	done
