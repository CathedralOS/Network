EDNS_REFERENCE := frame.number dns.rr.udp_payload_size dns.resp.ext_rcode dns.resp.edns0_version dns.resp.z.do dns.opt.code dns.opt.len dns.opt.client.family dns.opt.client.netmask dns.opt.client.scope dns.opt.edns_tcp_keepalive.timeout dns.opt.ext_error.info_code
EDNS_FIELDS := dns.opt.udp_size,dns.opt.ext_rcode,dns.opt.version,dns.opt.do,dns.opt.code,dns.opt.length,dns.opt.client.family,dns.opt.client.source,dns.opt.client.scope,dns.opt.keepalive,dns.opt.error

.PHONY: edns edns4 edns6
compare: edns
edns: edns4 edns6
	$(MAKE) -s -f tests/differential/edns-peer.mk offline
edns4: ADDRESS := -4 192.0.2.3,192.0.2.53
edns6: ADDRESS := -6 2001:db8::3,2001:db8::53
edns4 edns6:
	mkdir -p $(D)
	timeout 10 $(TEXT2PCAP) -q $(ADDRESS) -u 60001,53 $(SRC)/edns.hex $(D)/$@.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/$@.pcapng -Y 'frame.number<=3' -T fields $(addprefix -e ,$(EDNS_REFERENCE)) | sed -e 's/\t0x0\([01]\)\t/\t\1\t/g' -e 's/\tTrue\t/\t1\t/g' -e 's/\tFalse\t/\t0\t/g' >$(D)/$@.reference
	timeout 10 $(INSPECT) $(D)/$@.pcapng --tsv $(EDNS_FIELDS) --where 'frame.number<=3' | tail -n+2 | diff -u $(D)/$@.reference -
	timeout 10 $(INSPECT) $(D)/$@.pcapng --tree --where 'dns.opt.do=true && dns.opt.code[1]==12 && dns.opt.padding.length=3' | jq -es 'map(.packet)==[1]'
	timeout 10 $(INSPECT) $(D)/$@.pcapng --where 'dns.opt.cookie.length=8' | jq -es 'map(.packet)==[3] and (tostring|contains("12345678")|not)'
	timeout 10 $(INSPECT) $(D)/$@.pcapng --tsv frame.status --where 'frame.number>3' | tail -n+2 | cut -f2 | cmp - <(printf 'invalid\ninvalid\nunsupported\ninvalid\ninvalid\nlimit\n')
