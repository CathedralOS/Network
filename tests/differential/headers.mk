.PHONY: capture-headers
compare: capture-headers
HEADER_DIR := $(D)/headers
HEADER_FIELDS := frame.time_epoch frame.len ip.src ip.dst ipv6.src ipv6.dst udp.srcport udp.dstport tcp.srcport tcp.dstport tcp.seq_raw tcp.ack_raw tcp.flags
capture-headers: names
	mkdir -p $(HEADER_DIR)
	# Ethernet IPv4 UDP. The first two bytes of payload would fill
	# the padding of a 42-byte Enhanced Packet Block payload.
	timeout 10 $(EDITCAP) -s 42 -F pcap tests/replay/dns.pcap $(HEADER_DIR)/expected
	timeout 10 $(INSPECT) tests/replay/dns.pcap --capture-headers >$(HEADER_DIR)/dns.pcap
	tail -c+25 $(HEADER_DIR)/expected | cmp - <(tail -c+25 $(HEADER_DIR)/dns.pcap)
	test "$$(wc -c <$(HEADER_DIR)/dns.pcap)" = 140
	timeout 10 $(EDITCAP) --capture-comment 'hidden section' -a 1:'hidden packet' tests/replay/dns.pcap $(HEADER_DIR)/annotated
	cat $(HEADER_DIR)/annotated $(NRB)/block | timeout 10 $(INSPECT) /dev/stdin --capture-headers >$(HEADER_DIR)/clean.pcapng
	timeout 10 $(INSPECT) $(HEADER_DIR)/clean.pcapng --metadata | jq -es 'map(.kind)==["section","interface"]'
	test "$$(wc -c <$(HEADER_DIR)/clean.pcapng)" = 224
	od -An -tx1 -j142 -N2 $(HEADER_DIR)/clean.pcapng | grep -qx ' 00 00'
	od -An -tx1 -j218 -N2 $(HEADER_DIR)/clean.pcapng | grep -qx ' 00 00'
	timeout 10 $(EDITCAP) -F pcap $(HEADER_DIR)/clean.pcapng $(HEADER_DIR)/back
	tail -c+25 $(HEADER_DIR)/back | cmp - <(tail -c+25 $(HEADER_DIR)/expected)
	timeout 10 $(INSPECT) $(HEADER_DIR)/annotated --capture-headers --where dns.answer.ttl >$(HEADER_DIR)/selected
	timeout 10 $(TSHARK) -n -r $(HEADER_DIR)/selected -T fields -e frame.cap_len -e frame.len -e udp.srcport -e dns.id | cmp - <(printf '42\t88\t53\t\n')
	# Raw IPv4 and IPv6. Preserve timing and flow fields. Verify that
	# every packet has exactly the expected fixed header length.
	for format in pcap pcapng; do \
	  timeout 10 $(EDITCAP) -F $$format $(SRC)/joins.pcap $(HEADER_DIR)/input; \
	  timeout 10 $(INSPECT) $(HEADER_DIR)/input --capture-headers >$(HEADER_DIR)/output; \
	  timeout 10 $(TSHARK) -n -r $(HEADER_DIR)/input -T fields $(addprefix -e ,$(HEADER_FIELDS)) >$(HEADER_DIR)/before; \
	  timeout 10 $(TSHARK) -n -r $(HEADER_DIR)/output -T fields $(addprefix -e ,$(HEADER_FIELDS)) | diff -u $(HEADER_DIR)/before -; \
	  timeout 10 $(TSHARK) -n -r $(HEADER_DIR)/output -T fields -e frame.cap_len -e ip.version -e udp.srcport -e udp.payload -e tcp.payload | \
	    awk -F '\t' '$$1 != ($$2==4 ? 20 : 40) + ($$3=="" ? 20 : 8) || $$4!="" || $$5!="" { exit 1 } END { if(NR!=19) exit 1 }'; \
	  timeout 10 $(INSPECT) $(HEADER_DIR)/output --capture-headers | cmp - $(HEADER_DIR)/output; \
	done
	# Rebuild both endian sections and drop packet options and statistics.
	timeout 10 $(INSPECT) $(SRC)/metadata.pcapng --capture-headers >$(HEADER_DIR)/sections
	timeout 10 $(INSPECT) $(HEADER_DIR)/sections --metadata | jq -es 'map(.kind)==["section","interface","section","interface"]'
	timeout 10 $(TSHARK) -n -r $(SRC)/metadata.pcapng -T fields -e frame.time_epoch -e frame.len >$(HEADER_DIR)/clocks
	timeout 10 $(TSHARK) -n -r $(HEADER_DIR)/sections -T fields -e frame.time_epoch -e frame.len | diff -u $(HEADER_DIR)/clocks -
	# A simple packet cannot represent a shorter captured prefix without
	# changing the interface snap length or fabricating a timestamp.
	{ head -c72 $(HEADER_DIR)/clean.pcapng; printf '\003\0\0\0\130\0\0\0\110\0\0\0'; dd if=tests/replay/dns.pcap bs=1 skip=40 count=72 status=none; printf '\130\0\0\0'; } >$(HEADER_DIR)/untimed
	timeout 10 $(INSPECT) $(HEADER_DIR)/untimed --capture | cmp - $(HEADER_DIR)/untimed
	rc=0; timeout 10 $(INSPECT) $(HEADER_DIR)/untimed --capture-headers >$(HEADER_DIR)/partial 2>/dev/null || rc=$$?; test $$rc = 5
	head -c72 $(HEADER_DIR)/untimed | cmp - $(HEADER_DIR)/partial
	timeout 10 $(INSPECT) $(HEADER_DIR)/untimed --capture-headers --where 'frame.number=0' | cmp - $(HEADER_DIR)/partial
	rc=0; timeout 10 $(INSPECT) $(HEADER_DIR)/annotated --capture-headers --capture-names >$(HEADER_DIR)/refused 2>/dev/null || rc=$$?; test $$rc = 2 && test ! -s $(HEADER_DIR)/refused
