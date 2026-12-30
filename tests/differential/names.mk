.PHONY: names
NRB := $(D)/names
NRB_FIELDS := pcapng.records.record.data
names:
	mkdir -p $(NRB)
	$(EDITCAP) -F pcapng tests/replay/dns.pcap $(NRB)/base
	# Two IPv4 aliases and one IPv6 name. The block follows both packets.
	printf '\x04\0\0\0\x34\0\0\0\x01\0\x08\0\xc0\0\x02\x01a\0b\0\x02\0\x14\0\x20\x01\x0d\xb8\0\0\0\0\0\0\0\0\0\0\0\x01www\0\0\0\0\0\x34\0\0\0' >$(NRB)/block
	cat $(NRB)/base $(NRB)/block >$(NRB)/named
	timeout 10 $(TSHARK) -n -X 'read_format:MIME Files Format' -r $(NRB)/named -T fields \
	  -e $(NRB_FIELDS).ipv4 -e $(NRB_FIELDS).ipv6 -e $(NRB_FIELDS).name >$(NRB)/tshark
	printf '192.0.2.1\t2001:db8::1\ta,b,www\n' | diff -u - $(NRB)/tshark
	ulimit -s 4096 && timeout 10 $(INSPECT) /dev/stdin --names <$(NRB)/named >$(NRB)/bindings
	jq -es 'all(.[]; .section==0 and .kind=="name_resolution") and map(.address_hex)==["c0000201","c0000201","20010db8000000000000000000000001"] and map(.name_offset)==[16,18,40]' $(NRB)/bindings
	jq -sr 'map(.name)|join(",")' $(NRB)/bindings | diff -u <(cut -f3 $(NRB)/tshark) -
	# Default export omits all names. Explicit retention is section-wide.
	timeout 10 $(INSPECT) $(NRB)/named --capture >$(NRB)/plain
	cmp $(NRB)/base $(NRB)/plain
	timeout 10 $(INSPECT) $(NRB)/named --capture-names --where 'udp.src_port=53' >$(NRB)/subset
	timeout 10 $(TSHARK) -n -r $(NRB)/subset -T fields -e udp.srcport | diff -u <(echo 53) -
	timeout 10 $(INSPECT) $(NRB)/subset --names | jq -sr 'map(.name)|join(",")' | diff -u <(cut -f3 $(NRB)/tshark) -
	timeout 10 $(INSPECT) $(NRB)/named --capture-names --where 'tcp' >$(NRB)/empty
	timeout 10 $(INSPECT) $(NRB)/empty --names | jq -es 'length==3'
	# An invalid last alias makes the complete block unusable.
	cp $(NRB)/block $(NRB)/bad
	printf '!' | dd of=$(NRB)/bad bs=1 seek=43 conv=notrunc status=none
	cat $(NRB)/base $(NRB)/bad >$(NRB)/invalid
	code=0; timeout 10 $(INSPECT) $(NRB)/invalid --names >$(NRB)/partial 2>/dev/null || code=$$?; test $$code = 5 && test ! -s $(NRB)/partial
	code=0; timeout 10 $(INSPECT) $(NRB)/invalid --capture-names >$(NRB)/partial 2>/dev/null || code=$$?; test $$code = 5
	cmp $(NRB)/base $(NRB)/partial
	code=0; timeout 10 $(INSPECT) $(NRB)/named --names --where dns >/dev/null 2>&1 || code=$$?; test $$code = 2
	# The maximum supported name fits, including a separate terminator.
	for length in 2048 2049; do \
	  printf '\x04\0\0\0\x1c\x08\0\0\x01\0' >$(NRB)/long; \
	  if [[ $$length == 2048 ]]; then printf '\x05\x08'; else printf '\x06\x08'; fi >>$(NRB)/long; \
	  printf '\xc0\0\x02\x01%0*d' "$$length" 1 >>$(NRB)/long; \
	  head -c "$$((2052-length))" /dev/zero >>$(NRB)/long; \
	  printf '\0\0\0\0\x1c\x08\0\0' >>$(NRB)/long; \
	  cat $(NRB)/base $(NRB)/long >$(NRB)/input; \
	  code=0; timeout 10 $(INSPECT) $(NRB)/input --names >$(NRB)/rows 2>/dev/null || code=$$?; \
	  if [[ $$length == 2048 ]]; then test $$code = 0; jq -es 'length==1 and (.[0].name|length)==2048' $(NRB)/rows; \
	  else test $$code = 4; test ! -s $(NRB)/rows; fi; \
	done
