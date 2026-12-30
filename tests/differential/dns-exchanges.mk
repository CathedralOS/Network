# The two pipelined queries complete together in packet 4. The replies
# arrive in reverse order. Both one-byte and body splits must survive.
.PHONY: dns-exchanges
compare: dns-exchanges
DNS_PICK := $(D)/dns-exchanges
dns-exchanges: event-capture tcp-dns-events
	mkdir -p $(DNS_PICK)
	$(MAKE) -s -f tests/differential/dns-peer.mk offline
	timeout 10 $(EDITCAP) -F pcap -r $(TCP_DNS_INPUT) $(DNS_PICK)/first 3-6
	timeout 10 $(EDITCAP) -F pcap -r $(TCP_DNS_INPUT) $(DNS_PICK)/second 4-5
	ulimit -s 6144; for predicate in 'dns.qname=example.test' 'dns.tcp.number=1 && tcp.dst_port=53' 'dns.time=2' 'dns.id=45057' 'dns.response_to=4'; do \
	  timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture-exchanges --where "$$predicate" | cmp - $(DNS_PICK)/first; \
	done
	ulimit -s 6144; for predicate in 'dns.qname=nosucha.test' 'dns.qtype=28' 'dns.id=45058' 'tcp.src_port=53 && frame.number=5'; do \
	  timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture-exchanges --where "$$predicate" | cmp - $(DNS_PICK)/second; \
	done
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture-exchanges | cmp - $(DNS_PICK)/first
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture-exchanges --where 'dns.id=1' | cmp - <(head -c24 $(TCP_DNS_INPUT))
	timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --decode dns 53 --capture-exchanges --where 'dns.id=45058' | \
	  cmp - <(timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --capture --where 'frame.number in {8,9}')
	# A completed B response can still be exported when the A reply is
	# incomplete. Selecting the unresolved A request must suppress all output.
	timeout 10 $(EDITCAP) -F pcap -r $(TCP_DNS_INPUT) $(DNS_PICK)/short 1-5
	timeout 10 $(INSPECT) $(DNS_PICK)/short --decode dns 53 --capture-exchanges --where 'dns.id=45058' | cmp - $(DNS_PICK)/second
	for capture in $(DNS_PICK)/short $(D)/tcp-dns-bad.pcap $(D)/tcp-dns-gap.pcapng; do \
	  status=0; timeout 10 $(INSPECT) "$$capture" --decode dns 53 --capture-exchanges >$(DNS_PICK)/rejected 2>$(DNS_PICK)/diagnostic || status=$$?; \
	  test $$status = 19; test ! -s $(DNS_PICK)/rejected; grep -q 'ambiguous DNS exchange' $(DNS_PICK)/diagnostic; \
	done
