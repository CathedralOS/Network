.PHONY: payloads
compare: payloads
payloads:
	# Byte fields retain their positions when the display catalog grows.
	timeout 10 $(INSPECT) tests/replay/dns.pcap --tsv frame.bytes,tcp.payload,udp.payload --where 'frame.number=0' | cmp - <(printf 'packet\tframe.bytes\ttcp.payload\tudp.payload\n')
	mkdir -p $(D)
	timeout 10 $(EDITCAP) -s 76 $(HTTP_INPUT) $(D)/payload-tcp.pcapng
	timeout 10 $(EDITCAP) -s 76 tests/replay/dns.pcap $(D)/payload-udp.pcapng
	for capture in tests/replay/dns.pcap $(SRC)/quic.pcap $(MQTT_INPUT) $(TCP_DNS_INPUT) $(HTTP_INPUT) tests/cathedral_http/exchange.pcap $(D)/payload-{tcp,udp}.pcapng; do \
	  timeout 10 $(TSHARK) -n -r "$$capture" -T fields -e frame.number -e frame.cap_len -e tcp.payload -e udp.payload -e frame.len >$(D)/payload.reference; \
	  timeout 10 $(INSPECT) "$$capture" --tsv frame.captured,tcp.payload,udp.payload,frame.length | tail -n+2 | cmp - $(D)/payload.reference; \
	  timeout 10 $(TSHARK) -n -r "$$capture" -Y 'tcp.payload || udp.payload' -T fields -e frame.number -e tcp.payload -e udp.payload >$(D)/payload-selected.reference; \
	  timeout 10 $(INSPECT) /dev/stdin --tsv tcp.payload,udp.payload --where 'tcp.payload || udp.payload' <"$$capture" | tail -n+2 | cmp - $(D)/payload-selected.reference; \
	done
	# Shorten the UDP declaration to two payload bytes. The rest of the frame stays visible only as raw capture evidence.
	cp tests/replay/dns.pcap $(D)/payload-padding.pcap
	printf '\000\012' | dd of=$(D)/payload-padding.pcap bs=1 seek=78 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/payload-padding.pcap --tsv frame.bytes,udp.payload --where frame.number=1 | tail -n+2 >$(D)/payload-padding.tsv
	dd if=$(D)/payload-padding.pcap bs=1 skip=40 count=72 status=none | od -An -v -tx1 | tr -d '\n ' >$(D)/payload-frame.hex
	printf '1\t%s\t1234\n' "$$(cat $(D)/payload-frame.hex)" | cmp - $(D)/payload-padding.tsv
	# Event projections use the original completion frame even for a reassembled message.
	timeout 10 $(TSHARK) -n -r $(TCP_DNS_INPUT) -Y 'dns.response_to' -T fields -e frame.number -e dns.response_to -e tcp.payload >$(D)/payload-dns.reference
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --tsv dns.response_to,tcp.payload --where dns.response_to | tail -n+2 | cmp - $(D)/payload-dns.reference
	timeout 10 $(TSHARK) -n -r $(HTTP_INPUT) -d tcp.port==38080,http -Y http.response -T fields -e frame.number -e http.request_in -e tcp.payload >$(D)/payload-http.reference
	timeout 10 $(INSPECT) $(HTTP_INPUT) --follow 1 --large --decode http --tsv http.request_in,tcp.payload --where http.response | tail -n+2 | cmp - $(D)/payload-http.reference
	timeout 10 $(INSPECT) --filters | jq -es '[.[]|select(.type=="bytes")]|length==3 and all(.[];.bare and .sensitive and .tsv and (.values|not) and .tsv_encoding=="hex")'
	timeout 10 $(INSPECT) tests/replay/dns.pcap --where udp.payload >$(D)/payload-selection.jsonl
	! grep -Fq '1234010000010000' $(D)/payload-selection.jsonl
	for args in 'tcp.payload' '--values udp.payload' '--where udp.payload=1234' '--tsv frame.bytes[1]' '--tsv tcp.payload@length'; do \
	  status=0; timeout 10 $(INSPECT) $(HTTP_INPUT) $$args >$(D)/payload-refused 2>/dev/null || status=$$?; \
	  test "$$status" = 2 && test ! -s $(D)/payload-refused || exit 1; \
	done
