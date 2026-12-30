.PHONY: metadata
META := $(SRC)/metadata.pcapng
OPT := pcapng.options.option.data
metadata:
	mkdir -p $(D)
	ulimit -s 4096 && timeout 10 $(INSPECT) $(META) --metadata >$(D)/metadata.jsonl
	timeout 10 $(TSHARK) -n -X 'read_format:MIME Files Format' -r $(META) -T fields \
	  -e $(OPT).comment -e $(OPT).interface.name -e $(OPT).packet.drop_count \
	  -e $(OPT).interface.received -e $(OPT).interface.dropped -e $(OPT).interface.accepted_by_filter \
	  -e $(OPT).interface.dropped_by_os -e $(OPT).interface.delivered_to_user >$(D)/metadata.tshark
	jq -sr 'def list(f): map(f) | map(select(.!=null)) | join(","); [list(select(.option=="comment")|.text),list(select(.option=="name")|.text),list(.drop_count),list(.received),list(.interface_dropped),list(.filter_accepted),list(.os_dropped),list(.delivered)] | @tsv' $(D)/metadata.jsonl | diff -u $(D)/metadata.tshark -
	jq -es 'length==20 and [ .[]|select(.kind=="packet_metadata")|[.packet,.flags,.packet_id,.queue] ]==[[1,"1","4294967297","3"],[2,"2","4294967297","3"]] and [.[]|select(.kind=="interface_statistics")|[.interface,.section,.block_offset,.start_ticks,.end_ticks,.ticks]]==[[0,0,212,"9","4294967366","4294967367"],[0,1,548,"9","4294967366","4294967367"]]' $(D)/metadata.jsonl
	timeout 10 $(EDITCAP) --capture-comment 'section note' -a 1:$$'a"\t\n\\ζ' -a 2:"$$(printf '%05001d' 0)" tests/replay/dns.pcap $(D)/annotated.pcapng
	timeout 10 $(INSPECT) $(D)/annotated.pcapng --metadata | jq -es '[.[]|select(.packet==1)|.text]==["a\"\t\n\\ζ"] and [.[]|select(.packet==2)|.chunk_offset]==[0,2048,4096] and ([.[]|select(.packet==2)|.hex]|join(""))==("30"*5001) and any(.[];.text=="section note")'
	timeout 10 $(INSPECT) tools/inspect/fixtures/section-selection.pcapng --metadata | jq -es 'length==5 and .[3].offset_seconds=="-8" and .[4].packet==2 and .[4].value_offset==216 and .[4].text=="abc"'
	timeout 10 $(INSPECT) tests/replay/dns.pcap --metadata | jq -es 'length==1 and .[0].kind=="pcap" and .[0].snaplen==1514'
	cp $(META) $(D)/bad-note.pcapng
	printf '\377' | dd of=$(D)/bad-note.pcapng bs=1 seek=28 conv=notrunc status=none
	timeout 10 $(INSPECT) $(D)/bad-note.pcapng --metadata | jq -es '.[1].hex=="ff6f63616c" and (.[1]|has("text")|not)'
	printf '\001' | dd of=$(D)/bad-note.pcapng bs=1 seek=220 conv=notrunc status=none
	rc=0; timeout 10 $(INSPECT) $(D)/bad-note.pcapng --metadata >$(D)/partial-meta 2>/dev/null || rc=$$?; test $$rc = 5
	jq -es 'length>0 and all(.[];.block_offset<212)' $(D)/partial-meta
	rc=0; timeout 10 $(INSPECT) $(META) --metadata --where tcp >/dev/null 2>&1 || rc=$$?; test $$rc = 2
