.PHONY: http2-objects
H2_INPUT = tools/inspect/fixtures/http2.pcap
H2_INSPECT = timeout 10 $(INSPECT) $(H2_INPUT) --follow 1 --http2
http2-objects:
	mkdir -p $(D)
	timeout 10 $(TSHARK) -n -r $(H2_INPUT) -d tcp.port==38082,http2 -Y 'http2.data.data' -T fields -e http2.streamid -e http2.headers.status -e http2.headers.content_length | cmp - <(printf '0,13,15,13,15\t200,200\t5,7\n')
	ulimit -s 5632 && $(H2_INSPECT) --objects >$(D)/http2-catalog
	ulimit -s 3072 && timeout 10 $(INSPECT) $(H2_INPUT) --follow 1 --large --http2 --objects | cmp - $(D)/http2-catalog
	$(MAKE) -f tests/differential/http2-peer.mk INSPECT="$(INSPECT)" TSHARK="$(TSHARK)" EDITCAP="$(EDITCAP)" offline
	$(MAKE) -s -f tests/differential/http2-timing.mk offline
	$(MAKE) -s -f tests/differential/http2-upload.mk offline
	jq -es 'map([.kind,.number,.stream,.status,.length,.method,.parts])==[["http2_object",1,13,200,5,"GET",1],["http2_object",2,15,200,7,"GET",1]]' $(D)/http2-catalog
	@dir=$$(mktemp -d "$(D)/h2.XXXXXXXX"); \
	  timeout 10 $(TSHARK) -n -r $(H2_INPUT) -d tcp.port==38082,http2 -q --export-objects http,"$$dir"; \
	  ulimit -s 5632; \
	  $(H2_INSPECT) --object 1 | cmp - "$$dir/a"; \
	  $(H2_INSPECT) --object 2 | cmp - "$$dir/b"
	# Repeat one tuple across 1024 independent PCAPNG sections. Section
	# indices in inspect start at zero. TShark counts from one.
	timeout 10 $(EDITCAP) -F pcapng $(H2_INPUT) $(D)/sections.pcapng
	for i in {1..10}; do cat $(D)/sections.pcapng $(D)/sections.pcapng >$(D)/doubled; mv $(D)/doubled $(D)/sections.pcapng; done
	timeout 15 $(TSHARK) -n -r $(D)/sections.pcapng -Y 'frame.number==14323' -T fields -e frame.section_number -e tcp.srcport | cmp - <(printf '1024\t49632\n')
	ulimit -s 5632; \
	  timeout 10 $(INSPECT) $(D)/sections.pcapng --follow 14323 | jq -es '.[0]|.section==1023 and .a.port==49632 and .last==14336'; \
	  timeout 10 $(INSPECT) $(D)/sections.pcapng --follow 14323 --full --http2 | jq -es '.[0]|.first==14323 and .start_packet==14328'; \
	  timeout 10 $(INSPECT) $(D)/sections.pcapng --follow 14323 --http2 --object 2 | cmp - <(printf 'second!')
	# Packet 10 starts at 1008. Alter one stream-15 byte at a time in local copies.
	for item in 175:200 182:070 202:000; do \
	  IFS=: read -r offset byte <<< "$$item"; path=$(D)/h2-$$offset.pcap; cp $(H2_INPUT) "$$path"; \
	  printf '%b' "\\$$byte" | dd of="$$path" bs=1 seek=$$((1008+offset)) conv=notrunc status=none; \
	  for command in '--objects' '--object 1' '--object 2'; do \
	    rc=0; timeout 10 $(INSPECT) "$$path" --follow 1 --http2 $$command >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 10 && test ! -s $(D)/h2-refused || exit 1; \
	    rc=0; timeout 10 $(INSPECT) "$$path" --follow 1 --large --http2 $$command >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 10 && test ! -s $(D)/h2-refused || exit 1; \
	  done; \
	done
	timeout 10 $(TSHARK) -n -r $(D)/h2-175.pcap -d tcp.port==38082,http2 -Y 'http2.data.data' -T fields -e http2.headers.status | cmp - <(printf '200\n')
	timeout 10 $(TSHARK) -n -r $(D)/h2-182.pcap -d tcp.port==38082,http2 -Y 'http2.data.data' -T fields -e http2.headers.content_length -e http2.data.data | cmp - <(printf '5,8\t6669727374,7365636f6e6421\n')
	timeout 10 $(TSHARK) -n -r $(D)/h2-202.pcap -d tcp.port==38082,http2 -Y 'http2.data.data' -T fields -e http2.flags | cmp - <(printf '0x01,0x04,0x04,0x01,0x00\n')
	timeout 10 $(EDITCAP) $(H2_INPUT) $(D)/h2-open.pcapng 13
	rc=0; timeout 10 $(INSPECT) $(D)/h2-open.pcapng --follow 1 --http2 --object 1 >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 9 && test ! -s $(D)/h2-refused
	rc=0; timeout 10 $(INSPECT) $(D)/h2-open.pcapng --follow 1 --large --http2 --object 1 >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 9 && test ! -s $(D)/h2-refused
	rc=0; timeout 10 $(INSPECT) $(H2_INPUT) --follow 1 --large --http2 --object 3 >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 11 && test ! -s $(D)/h2-refused
	rc=0; $(H2_INSPECT) --object 3 >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 11 && test ! -s $(D)/h2-refused
	for command in '--objects 1' '--object' '--object 0' '--object 65' '--object 1 extra' '--tsv'; do \
	  rc=0; $(H2_INSPECT) $$command >$(D)/h2-refused 2>/dev/null || rc=$$?; test "$$rc" = 2 && test ! -s $(D)/h2-refused || exit 1; \
	done
