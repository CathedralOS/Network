.PHONY: capture-masked
compare: capture-masked
MASK_DIR := $(D)/masked
MASK_FIELDS := frame.time_epoch frame.len tcp.seq_raw tcp.ack_raw tcp.flags tcp.srcport tcp.dstport udp.srcport udp.dstport
capture-masked: capture-headers
	mkdir -p $(MASK_DIR)
	# Filter against original data before mapping. A selected reply is the first observed packet.
	timeout 10 $(INSPECT) $(HEADER_DIR)/annotated --capture-masked --where 'dns.answer.ttl && udp.stream=0' >$(MASK_DIR)/one
	timeout 10 $(TSHARK) -n -o ip.check_checksum:TRUE -r $(MASK_DIR)/one -T fields -e frame.cap_len -e eth.src -e eth.dst -e ip.src -e ip.dst -e ip.checksum.status -e ip.id -e udp.checksum -e udp.srcport -e dns.qry.name | \
	  cmp - <(printf '42\t00:00:00:00:00:00\t00:00:00:00:00:00\t198.18.0.1\t198.18.0.2\t1\t0x0000\t0x0000\t53\t\n')
	timeout 10 $(INSPECT) $(MASK_DIR)/one --metadata | jq -es 'map(.kind)==["section","interface"]'
	# PCAP and PCAPNG, repeated endpoints, both families, and input from a pipe.
	for format in pcap pcapng; do \
	  timeout 10 $(EDITCAP) -F $$format $(SRC)/joins.pcap $(MASK_DIR)/input; \
	  cat $(MASK_DIR)/input | timeout 10 $(INSPECT) /dev/stdin --capture-masked >$(MASK_DIR)/masked; \
	  timeout 10 $(TSHARK) -n -r $(MASK_DIR)/input -T fields $(addprefix -e ,$(MASK_FIELDS)) >$(MASK_DIR)/original; \
	  timeout 10 $(TSHARK) -n -r $(MASK_DIR)/masked -T fields $(addprefix -e ,$(MASK_FIELDS)) | diff -u $(MASK_DIR)/original -; \
	  timeout 10 $(TSHARK) -n -o ip.check_checksum:TRUE -r $(MASK_DIR)/masked -T fields -e ip.src -e ip.dst -e ipv6.src -e ipv6.dst -e ip.checksum.status -e udp.checksum -e tcp.checksum -e udp.payload -e tcp.payload | \
	    awk -F '\t' 'NF!=9 || $$8!="" || $$9!="" || $$6 $$7 != "0x0000" {exit 1} NR<=14 && ($$1 !~ /^198[.]18[.]0[.][1-5]$$/ || $$2 !~ /^198[.]18[.]0[.][1-5]$$/ || $$5!=1) {exit 1} NR>14 && ($$3 !~ /^2001:db8:ffff::[6-8]$$/ || $$4 !~ /^2001:db8:ffff::[6-8]$$/) {exit 1} END {if(NR!=19) exit 1}'; \
	  timeout 10 $(INSPECT) $(MASK_DIR)/masked --tsv tcp.src_port --where 'ipv6.src=2001:db8:ffff::6 && ipv6.dst=2001:db8:ffff::8 && tcp' | tail -n+2 | cmp - <(printf '17\t51008\n19\t51008\n'); \
	done
	rc=0; timeout 10 $(INSPECT) $(HEADER_DIR)/untimed --capture-masked >$(MASK_DIR)/untimed 2>/dev/null || rc=$$?; test $$rc = 5
	LC_ALL=C awk -f $(SRC)/mask-pressure.awk >$(MASK_DIR)/many
	rc=0; timeout 20 $(INSPECT) $(MASK_DIR)/many --capture-masked >$(MASK_DIR)/prefix 2>$(MASK_DIR)/limit || rc=$$?; test $$rc = 4
	grep -q 'resource limit' $(MASK_DIR)/limit
	test "$$(wc -c <$(MASK_DIR)/prefix)" = $$((24 + 65535 * 36))
	dd if=$(MASK_DIR)/prefix bs=1 skip=24 count=36 status=none | cmp - <(tail -c36 $(MASK_DIR)/prefix)
