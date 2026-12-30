.PHONY: compare-routed
compare: compare-routed
ROUTE_FIXTURES := $(SRC)/routed
ROUTE_DIR := $(D)/routed
compare-routed:
	mkdir -p $(ROUTE_DIR)
	timeout 10 $(EDITCAP) -F pcapng $(ROUTE_FIXTURES)/right.pcap $(ROUTE_DIR)/subset 1 5 10
	for input in $(ROUTE_FIXTURES)/left.pcap $(ROUTE_DIR)/subset; do \
	  timeout 10 $(TSHARK) -n -r $$input -o ip.check_checksum:TRUE -Tfields \
	    -e frame.number -e ip.ttl -e ip.checksum.status -e ipv6.hlim -e ip.len -e ipv6.plen \
	    -e udp.srcport -e udp.dstport -e udp.payload -e frame.time_epoch >$(ROUTE_DIR)/$$(basename $$input).tsv; \
	done
	awk -F '\t' -f $(ROUTE_FIXTURES)/pairs.awk $(ROUTE_DIR)/left.pcap.tsv $(ROUTE_DIR)/subset.tsv >$(ROUTE_DIR)/reference
	test "$$(wc -l <$(ROUTE_DIR)/reference)" = 13
	ulimit -s 4096; timeout 10 $(INSPECT) /dev/stdin --compare $(ROUTE_DIR)/subset --routed --clocks <$(ROUTE_FIXTURES)/left.pcap >$(ROUTE_DIR)/pairs
	jq -rs '.[] as $$pair | select($$pair.kind=="routed_pair") | .[] | select(.kind=="clock_pair" and .packet==$$pair.packet) | [$$pair.before_packet,$$pair.after_packet,$$pair.ip_version,$$pair.length,$$pair.before_hops,$$pair.after_hops,.before_time,.after_time] | @tsv' $(ROUTE_DIR)/pairs | diff -u $(ROUTE_DIR)/reference -
	jq -es 'all(.[]; .version==1) and (.[-1] | .same==0 and .changed==13 and .routed==13 and .removed==3 and .added==0 and .earlier==7 and .later==6)' $(ROUTE_DIR)/pairs
	timeout 10 $(INSPECT) $(ROUTE_DIR)/subset --compare $(ROUTE_FIXTURES)/left.pcap --routed | jq -es '.[-1]|.added==3 and .routed==13 and .removed==0 and .changed==13'
	timeout 10 $(INSPECT) $(ROUTE_FIXTURES)/left.pcap --compare $(ROUTE_FIXTURES)/right.pcap --align --clocks | jq -es '.[-1]|.changed==16 and .same==0 and .earlier==0 and .later==0 and (has("routed")|not)'
	timeout 10 $(INSPECT) $(ROUTE_FIXTURES)/left.pcap --compare $(ROUTE_FIXTURES)/left.pcap --routed | jq -es 'length==1 and (.[0]|.same==16 and .routed==0 and .changed==0)'
	# Change one payload byte. It must have no routed pair or clock sample.
	cp $(ROUTE_FIXTURES)/right.pcap $(ROUTE_DIR)/changed
	printf 'x' | dd of=$(ROUTE_DIR)/changed bs=1 seek=82 conv=notrunc status=none
	timeout 10 $(INSPECT) $(ROUTE_FIXTURES)/left.pcap --compare $(ROUTE_DIR)/changed --routed --clocks | jq -es '(.[-1]|.changed==16 and .routed==15) and all(.[]|select(.kind=="clock_pair" or .kind=="routed_pair");.before_packet!=1)'
	rc=0; timeout 10 $(INSPECT) $(ROUTE_FIXTURES)/left.pcap --compare $(ROUTE_DIR)/changed --routed --align >/dev/null 2>&1 || rc=$$?; test $$rc = 2
