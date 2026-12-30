# Compare whole flows against TShark's original packet IDs. Build fixtures
# from known little-endian editcap output for the multi-interface checks.
.PHONY: flow-capture
compare: flow-capture
FLOW_PICK := $(D)/flow-capture
flow-capture: event-capture
	mkdir -p $(FLOW_PICK)
	ulimit -s 6144; for sample in dns http mqtt repeat ipv6; do \
	  decode=; case "$$sample" in \
	    dns) capture=$(TCP_DNS_INPUT); arguments='--decode dns 53'; predicate='dns.id=45057 && frame.number=4'; filter='dns.id==0xb001' ;; \
	    http) capture=$(HTTP_INPUT); arguments='--decode http 38080'; predicate='http.response'; decode='-d tcp.port==38080,http'; filter=http.response ;; \
	    mqtt) capture=$(MQTT_INPUT); arguments='--decode mqtt 19883'; predicate='mqtt.msgtype=3'; decode='-d tcp.port==19883,mqtt'; filter='mqtt.msgtype==3' ;; \
	    repeat) capture=$(D)/stalled.pcap; arguments='--tcp'; predicate='tcp.analysis.repeated_bytes>0'; filter=tcp.analysis.retransmission ;; \
	    ipv6) capture=$(SRC)/joins.pcap; arguments='--decode tcp 51008'; predicate='tcp.stream=7 && frame.number=18'; filter='tcp.stream==7 && frame.number==18' ;; \
	  esac; \
	  target=$(FLOW_PICK)/$$sample; \
	  stream=$$(timeout 10 $(TSHARK) -n -r "$$capture" $$decode -Y "$$filter" -T fields -e tcp.stream | sort -u); \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y "tcp.stream==$$stream" -T fields -e frame.number >"$$target.ids"; \
	  test -s "$$target.ids"; \
	  timeout 10 $(EDITCAP) -F pcap -r "$$capture" "$$target.reference" $$(cat "$$target.ids"); \
	  timeout 10 $(INSPECT) "$$capture" $$arguments --capture-flows --where "$$predicate" >"$$target.pcap"; \
	  cmp "$$target.reference" "$$target.pcap"; \
	done
	printf '17\n18\n19\n' | cmp - $(FLOW_PICK)/ipv6.ids
	timeout 10 $(INSPECT) $(SRC)/joins.pcap --decode tcp 51008 --capture-flows --flows 8 --where 'tcp.stream=7 && frame.number=18' | cmp - $(FLOW_PICK)/ipv6.reference
	# Reuse the same tuple. Shift the second connection so a wrong identity
	# cannot produce the expected bytes even if all TCP fields are identical.
	timeout 10 $(EDITCAP) -F pcap -t 20 $(HTTP_INPUT) $(FLOW_PICK)/later
	{ cat $(HTTP_INPUT); tail -c+25 $(FLOW_PICK)/later; } >$(FLOW_PICK)/reuse
	timeout 10 $(INSPECT) $(FLOW_PICK)/reuse --decode http 38080 --capture-flows --where 'tcp.stream=1 && flow.first=17 && frame.number=27 && http.chunked=true' | cmp - $(FLOW_PICK)/later
	timeout 10 $(INSPECT) $(FLOW_PICK)/reuse --decode http 38080 --capture-flows --where http.response | cmp - $(FLOW_PICK)/reuse
	timeout 10 $(INSPECT) $(FLOW_PICK)/reuse --decode http 38080 --capture-flows --where 'tcp.stream=0 && frame.number=27' | cmp - <(head -c24 $(FLOW_PICK)/reuse)
	timeout 10 $(INSPECT) $(FLOW_PICK)/reuse --decode http 38080 --capture-flows --reorder --flows 8192 \
	  --where 'tcp.stream=1 && flow.first=17 && frame.number=27 && http.chunked=true' | cmp - $(FLOW_PICK)/later
	timeout 10 $(EDITCAP) -r -F pcap $(SRC)/quic.pcap $(FLOW_PICK)/quic 8-14
	timeout 10 $(INSPECT) $(SRC)/quic.pcap --decode quic 443 --capture-flows --flows 8192 --where quic.connection.number=1 | cmp - $(FLOW_PICK)/quic
	# Preserve all sections, interfaces, comments and the selected raw records.
	timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --decode dns 53 --capture-flows --where 'dns.id=45057 && frame.number=8' >$(FLOW_PICK)/mixed
	timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --capture --where 'frame.number in {5..13}' | cmp - $(FLOW_PICK)/mixed
	timeout 10 $(INSPECT) $(FLOW_PICK)/mixed --names >$(FLOW_PICK)/bindings
	test ! -s $(FLOW_PICK)/bindings
	timeout 10 $(TSHARK) -n -r $(FLOW_PICK)/mixed -Y frame.comment -T fields -e frame.number -e frame.comment | cmp - <(printf '4\tcoalesced\n')
	# Duplicate one IDB then assign a second copy of every EPB to interface 1.
	dir=$(FLOW_PICK); source=$(EVENT_PICK)/dns.pcapng; \
	  section=$$(od -An -tu4 -j4 -N4 "$$source"); interface=$$(od -An -tu4 -j$$((section+4)) -N4 "$$source"); \
	  { head -c$$((section+interface)) "$$source"; dd if="$$source" bs=1 skip=$$((section)) count=$$((interface)) status=none; } >"$$dir/headers"; \
	  tail -c+$$((section+interface+1)) "$$source" >"$$dir/zero"; cp "$$dir/zero" "$$dir/one"; \
	  size=$$(stat -c%s "$$dir/one"); offset=0; while ((offset<size)); do \
	    test $$(od -An -tu4 -j$$offset -N4 "$$dir/one") = 6; \
	    length=$$(od -An -tu4 -j$$((offset+4)) -N4 "$$dir/one"); test "$$length" -ge 32; \
	    printf '\001' | dd of="$$dir/one" bs=1 seek=$$((offset+8)) conv=notrunc status=none; offset=$$((offset+length)); \
	  done; test "$$offset" = "$$size"; cat "$$dir/"{headers,zero,one} >"$$dir/interfaces"
	timeout 10 $(INSPECT) $(FLOW_PICK)/interfaces --decode dns 53 --capture-flows --where 'tcp.stream=1 && frame.number=13 && dns.id=45057' >$(FLOW_PICK)/selected
	cat $(FLOW_PICK)/{headers,one} | cmp - $(FLOW_PICK)/selected
	timeout 10 $(TSHARK) -n -r $(FLOW_PICK)/selected -T fields -e frame.number -e frame.interface_id | cmp - <(printf '%d\t1\n' {1..9})
	# Same tuple across many sections, including both sides of word boundaries.
	for section in {1..130}; do cat $(EVENT_PICK)/dns.pcapng; done >$(FLOW_PICK)/sections
	timeout 10 $(INSPECT) $(FLOW_PICK)/sections --tcp --capture-flows --flows 130 --where 'tcp.stream in {63,64,128}' >$(FLOW_PICK)/selected
	timeout 10 $(INSPECT) $(FLOW_PICK)/sections --capture --where 'tcp.stream in {63,64,128}' | cmp - $(FLOW_PICK)/selected
	if timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --capture-flows --flows 7 --where 'tcp.stream=0' >$(FLOW_PICK)/limited 2>/dev/null; then exit 1; else test $$? = 4; fi
	test ! -s $(FLOW_PICK)/limited
	if cat $(TCP_DNS_INPUT) | timeout 10 $(INSPECT) /dev/stdin --tcp --capture-flows >$(FLOW_PICK)/pipe 2>/dev/null; then exit 1; else test $$? = 3; fi
	test ! -s $(FLOW_PICK)/pipe
	if timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --tcp --capture-flows >/dev/full 2>/dev/null; then exit 1; else test $$? = 6; fi
	for arguments in '--follow 1 --large --decode dns --capture-flows' '--tcp --capture-flows --capture-names' '--tcp --capture-flows --tsv frame.number' '--decode dns 53 --capture-flows --flows 0' '--decode quic 443 --capture-flows --reorder' '--tcp --capture-flows --reorder'; do \
	  if timeout 10 $(INSPECT) $(TCP_DNS_INPUT) $$arguments >$(FLOW_PICK)/bad.out 2>/dev/null; then exit 1; else test $$? = 2; fi; \
	  test ! -s $(FLOW_PICK)/bad.out; \
	done
