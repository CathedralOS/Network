TEXT2PCAP ?= text2pcap
MDNS_FIELDS := frame.number dns.qry.type dns.qry.class dns.qry.qu dns.resp.type dns.resp.class dns.resp.ttl dns.resp.cache_flush dns.srv.priority dns.srv.weight dns.srv.port dns.txt.length dns.a dns.aaaa

.PHONY: mdns mdns4 mdns6
mdns: mdns4 mdns6
mdns4: ADDRESS := -4 192.0.2.4,224.0.0.251
mdns6: ADDRESS := -6 2001:db8::4,ff02::fb
mdns4 mdns6:
	mkdir -p $(D)
	timeout 10 $(TEXT2PCAP) -q $(ADDRESS) -u 5353,5353 $(SRC)/mdns.hex $(D)/$@.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/$@.pcapng -T json $(addprefix -e ,$(MDNS_FIELDS)) >$(D)/$@.reference
	timeout 10 $(INSPECT) $(D)/$@.pcapng --tree >$(D)/$@.actual
	jq -es --slurpfile reference $(D)/$@.reference -f $(SRC)/mdns.jq $(D)/$@.actual
	timeout 10 $(INSPECT) $(D)/$@.pcapng --dns >$(D)/$@.correlation
	test ! -s $(D)/$@.correlation
	timeout 10 $(INSPECT) $(D)/$@.pcapng --where 'dns.srv.port == 8080 && mdns.cache_flush == true && dns.additional.a == 192.0.2.1 && !dns.answer.a' | jq -es 'map(.packet) == [2]'
	timeout 10 $(INSPECT) $(D)/$@.pcapng --where 'dns.authority.a == 192.0.2.2 && mdns.qu == true && !dns.answer.a' | jq -es 'map(.packet) == [3]'
	timeout 10 $(INSPECT) $(D)/$@.pcapng --where 'dns.qname == web._http._tcp.local && dns.qtype == 12' | jq -es 'map(.packet) == [1]'
