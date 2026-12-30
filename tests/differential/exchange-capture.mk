# Ask TShark which request, response and reassembled TCP segments belong
# to /part. Compare those records byte for byte with exchange selection.
.PHONY: exchange-capture
compare: exchange-capture
EXCHANGE_PICK := $(D)/exchange-capture
exchange-capture: flow-capture
	mkdir -p $(EXCHANGE_PICK)
	timeout 10 $(TSHARK) -n -2 -r $(HTTP_INPUT) -d tcp.port==38080,http \
	  -Y 'http.request.uri=="/part" && http.response.code==200' -T fields \
	  -e http.request_in -e tcp.segment -e frame.number | tr ',\t' '\n' | sort -un >$(EXCHANGE_PICK)/ids
	printf '8\n10\n11\n' | cmp - $(EXCHANGE_PICK)/ids
	timeout 10 $(EDITCAP) -F pcap -r $(HTTP_INPUT) $(EXCHANGE_PICK)/expected $$(cat $(EXCHANGE_PICK)/ids)
	ulimit -s 6144; for predicate in 'http.request.uri.path=/part' 'http.chunked=true' 'http.request_in=8' 'http.request_number=2'; do \
	  timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --capture-exchanges --where "$$predicate" >$(EXCHANGE_PICK)/selected; \
	  cmp $(EXCHANGE_PICK)/expected $(EXCHANGE_PICK)/selected; \
	done
	@dir=$$(mktemp -d "$(EXCHANGE_PICK)/objects.XXXXXXXX"); \
	  timeout 10 $(TSHARK) -n -r $(EXCHANGE_PICK)/selected -d tcp.port==38080,http -q --export-objects http,"$$dir"; \
	  timeout 10 $(INSPECT) $(HTTP_INPUT) --follow 1 --object 2 | cmp - "$$dir/part"
	timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --capture-exchanges | cmp - <(timeout 10 $(INSPECT) $(HTTP_INPUT) --capture --where 'frame.number in {4,6,8,10,11}')
	timeout 10 $(INSPECT) $(HTTP_INPUT) --decode http 38080 --capture-exchanges --where 'http.response.code=404' | cmp - <(head -c24 $(HTTP_INPUT))
	# An HTTP upgrade includes its split request and handshake response,
	# leaving later WebSocket records and a different TCP stream out.
	timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --decode http 80 --capture-exchanges --where http.response.code=101 | \
	  cmp - <(timeout 10 $(INSPECT) tools/inspect/fixtures/application.pcap --capture --where 'frame.number in {4,5,6}')
	# The same request and tuple occur twice in separate connections.
	timeout 10 $(EDITCAP) -F pcapng -a 26:body $(FLOW_PICK)/reuse $(EXCHANGE_PICK)/twice
	timeout 10 $(INSPECT) $(EXCHANGE_PICK)/twice --decode http 38080 --capture-exchanges --where 'flow.first=17 && tcp.stream=1 && http.request.uri.path=/part' >$(EXCHANGE_PICK)/second
	timeout 10 $(INSPECT) $(EXCHANGE_PICK)/twice --capture --where 'frame.number in {24,26,27}' | cmp - $(EXCHANGE_PICK)/second
	timeout 10 $(TSHARK) -n -r $(EXCHANGE_PICK)/second -Y frame.comment -T fields -e frame.number -e frame.comment | cmp - <(printf '2\tbody\n')
	# Repeat enough HTTP connections to cross the read window. Select
	# both the earliest and the last split response by original stream ID.
	{ head -c24 $(HTTP_INPUT); for connection in {1..130}; do tail -c+25 $(HTTP_INPUT); done; } >$(EXCHANGE_PICK)/many
	test $$(stat -c%s $(EXCHANGE_PICK)/many) -gt 1048576
	{ cat $(EXCHANGE_PICK)/expected; tail -c+25 $(EXCHANGE_PICK)/expected; } >$(EXCHANGE_PICK)/bookends
	ulimit -s 6144; timeout 20 $(INSPECT) $(EXCHANGE_PICK)/many --decode http 38080 --capture-exchanges \
	  --where 'tcp.stream in {0,129} && http.request.uri.path=/part' | cmp - $(EXCHANGE_PICK)/bookends
	# Refuse selected requests lacking a complete matching final reply.
	timeout 10 $(EDITCAP) -F pcap -r $(HTTP_INPUT) $(EXCHANGE_PICK)/cut 1-10
	timeout 10 $(EDITCAP) -F pcap $(HTTP_INPUT) $(EXCHANGE_PICK)/gap 10
	for sample in cut gap; do \
	  if timeout 10 $(INSPECT) $(EXCHANGE_PICK)/$$sample --decode http 38080 --capture-exchanges --where http.request >$(EXCHANGE_PICK)/partial 2>/dev/null; then exit 1; else test $$? = 10; fi; \
	  test ! -s $(EXCHANGE_PICK)/partial; \
	  timeout 10 $(INSPECT) $(EXCHANGE_PICK)/$$sample --decode http 38080 --capture-exchanges --where http.request.uri.path=/intro | \
	    cmp - <(timeout 10 $(INSPECT) $(HTTP_INPUT) --capture --where 'frame.number in {4,6}'); \
	done
	for arguments in '--follow 1 --large --decode http --capture-exchanges' '--tcp --capture-exchanges --tsv tcp.stream' '--decode tls 443 --capture-exchanges' '--decode http 38080 --capture-exchanges --tsv http.request' '--decode http 38080 --capture-exchanges --where tls.record'; do \
	  if timeout 10 $(INSPECT) $(HTTP_INPUT) $$arguments >$(EXCHANGE_PICK)/bad 2>/dev/null; then exit 1; else test $$? = 2; fi; \
	  test ! -s $(EXCHANGE_PICK)/bad; \
	done
