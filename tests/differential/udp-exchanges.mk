# Compare unicast DNS datagrams by their original frame numbers.
.PHONY: udp-exchanges
compare: udp-exchanges
UDP_PICK := $(D)/udp-exchanges
udp-exchanges: udp-latency mdns
	mkdir -p $(UDP_PICK)
	timeout 10 $(TSHARK) -n -2 -r $(SRC)/joins.pcap -Y 'dns.qry.name=="v6.example.test" && dns.flags.response==1' \
	  -T fields -e dns.response_to -e frame.number | tr '\t' '\n' >$(UDP_PICK)/ids
	printf '15\n16\n' | cmp - $(UDP_PICK)/ids
	timeout 10 $(EDITCAP) -F pcap -r $(SRC)/joins.pcap $(UDP_PICK)/reference $$(cat $(UDP_PICK)/ids)
	ulimit -s 3072; for predicate in 'frame.number=15' 'frame.number=16' 'dns.id=4' 'udp.stream=3 && flow.reverse=true' 'dns.qname=v6.example.test && flow.first=15'; do \
	  timeout 10 $(INSPECT) $(SRC)/joins.pcap --dns --capture-exchanges --flows 12 --where "$$predicate" | cmp - $(UDP_PICK)/reference; \
	done
	timeout 10 $(INSPECT) tests/replay/dns.pcap --dns --capture-exchanges | cmp - tests/replay/dns.pcap
	timeout 10 $(INSPECT) $(D)/dns-latency-clocks.pcapng --dns --capture-exchanges --where 'frame.number=4' | \
	  cmp - <(timeout 10 $(INSPECT) $(D)/dns-latency-clocks.pcapng --capture --where 'frame.number in {3,4}')
	for family in 4 6; do \
	  timeout 10 $(INSPECT) $(D)/mdns$$family.pcapng --dns --capture-exchanges | \
	    cmp - <(timeout 10 $(INSPECT) $(D)/mdns$$family.pcapng --capture --where 'frame.number=0'); \
	done
	# At exactly 30 seconds the first query expires. A repeated query
	# then owns its old slot. Only that second pair may be exported.
	timeout 10 $(EDITCAP) -t 30 -F pcap tests/replay/dns.pcap $(UDP_PICK)/later
	{ head -c112 tests/replay/dns.pcap; tail -c+25 $(UDP_PICK)/later; } >$(UDP_PICK)/expired
	timeout 10 $(INSPECT) $(UDP_PICK)/expired --dns --capture-exchanges --where 'frame.number=3' | cmp - $(UDP_PICK)/later
	for packet in 1 2; do timeout 10 $(EDITCAP) -F pcapng -r tests/replay/dns.pcap $(UDP_PICK)/section$$packet $$packet; done
	cat $(UDP_PICK)/section{1,2} >$(UDP_PICK)/separate
	for capture in $(UDP_PICK)/expired $(UDP_PICK)/separate $(SRC)/joins.pcap $(D)/dns-latency-tie.pcap; do \
	  status=0; timeout 10 $(INSPECT) "$$capture" --dns --capture-exchanges >$(UDP_PICK)/empty 2>/dev/null || status=$$?; \
	  test $$status = 19; test ! -s $(UDP_PICK)/empty; \
	done
	# Exhaust correlation history and the original flow budget separately.
	{ head -c24 tests/replay/dns.pcap; for packet in {1..17}; do tail -c+25 tests/replay/dns.pcap | head -c88; done; } >$(UDP_PICK)/overflow
	status=0; timeout 10 $(INSPECT) $(UDP_PICK)/overflow --dns --capture-exchanges >$(UDP_PICK)/empty 2>/dev/null || status=$$?; test $$status = 4; test ! -s $(UDP_PICK)/empty
	status=0; timeout 10 $(INSPECT) $(SRC)/joins.pcap --dns --capture-exchanges --flows 11 --where 'dns.id=1' >$(UDP_PICK)/empty 2>/dev/null || status=$$?; test $$status = 4; test ! -s $(UDP_PICK)/empty
	# Use the same slot repeatedly across a window boundary, then select
	# only the last response. Its different clock distinguishes the pair.
	tail -c+25 tests/replay/dns.pcap >$(UDP_PICK)/records
	for doubling in {1..13}; do cat $(UDP_PICK)/records $(UDP_PICK)/records >$(UDP_PICK)/twice; mv $(UDP_PICK)/twice $(UDP_PICK)/records; done
	{ head -c24 tests/replay/dns.pcap; cat $(UDP_PICK)/records; tail -c+25 $(UDP_PICK)/later; } >$(UDP_PICK)/many
	ulimit -s 3072; timeout 30 $(INSPECT) $(UDP_PICK)/many --dns --capture-exchanges --where 'frame.number=16386' | cmp - $(UDP_PICK)/later
	if cat tests/replay/dns.pcap | timeout 10 $(INSPECT) /dev/stdin --dns --capture-exchanges >$(UDP_PICK)/empty 2>/dev/null; then exit 1; else test $$? = 3; fi
	test ! -s $(UDP_PICK)/empty
	status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --dns --capture-exchanges >/dev/full 2>/dev/null || status=$$?; test $$status = 6
	for args in '--capture-exchanges --latency' '--capture-exchanges --where dns.time' '--capture-exchanges --flows 0' '--latency --capture-exchanges'; do \
	  status=0; timeout 10 $(INSPECT) tests/replay/dns.pcap --dns $$args >$(UDP_PICK)/empty 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(UDP_PICK)/empty; \
	done
