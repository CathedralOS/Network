# Decimal packet widths and exact epoch starts on multiple capture clocks.
.PHONY: fractional-intervals
compare: fractional-intervals
fractional-intervals: tcp-windows
	ulimit -s 3072; for width in 0.1 0.001 1.25; do \
	  target=$(D)/width-$$width; \
	  timeout 10 $(TSHARK) -n -r $(D)/stalled.pcap -q -z "io,stat,$$width,SUM(tcp.len)tcp.len,COUNT(tcp.len)tcp.len" | \
	    awk -F'|' -v width="$$width" 'BEGIN{OFS="\t"} $$2 ~ /<>/ && int($$4)>0 {print int($$2/width+0.5),int($$3),int($$4)}' >"$$target.reference"; \
	  test -s "$$target.reference"; \
	  for profile in '' --tcp; do \
	    timeout 10 $(INSPECT) $(D)/stalled.pcap $$profile --interval "$$width" --sum tcp.payload_length >"$$target.actual"; \
	    jq -r 'select(.index != null)|[.index,.measures[0].sum,.packets]|@tsv' "$$target.actual" | diff -u "$$target.reference" -; \
	  done; \
	done
	jq -es '.[0].start_epoch=="1798618624.800741000" and .[3].index=="13" and .[3].start_epoch=="1798618626.100741000"' $(D)/width-0.1.actual
	timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --interval 0.1000 --sum tcp.payload_length | cmp - $(D)/width-0.1.actual
	# Retain the binary IDB and signed offset from a real PCAPNG section.
	dd if=tools/inspect/fixtures/section-selection.pcapng of=$(D)/width-header bs=1 skip=68 count=80 status=none
	printf '\377\377\377\377\377\377\377\377' | dd of=$(D)/width-header bs=1 seek=16 conv=notrunc status=none
	dd if=tools/inspect/fixtures/section-selection.pcapng of=$(D)/width-record bs=1 skip=172 count=56 status=none
	# +/-102 and +/-103 ticks straddle 100 ms at 1024 ticks/s.
	{ cat $(D)/width-header; for low in '\377\003' '\145\004' '\146\004' '\231\003' '\230\003' '\377\005'; do \
	    printf '%b\000\000' "$$low" | dd of=$(D)/width-record bs=1 seek=16 conv=notrunc status=none; cat $(D)/width-record; \
	  done; } >$(D)/width-binary.pcapng
	timeout 10 $(TSHARK) -n -r $(D)/width-binary.pcapng -T fields -e frame.time_relative | \
	  awk '{tenths=$$1*10; bin=int(tenths)-(tenths<int(tenths)); packets[bin]++} END {for(bin in packets) print bin,packets[bin]}' | sort -n >$(D)/width-binary.reference
	timeout 10 $(INSPECT) $(D)/width-binary.pcapng --interval 0.1 >$(D)/width-binary.jsonl
	jq -r 'select(.index!=null)|[.index,.packets]|join(" ")' $(D)/width-binary.jsonl | sort -n | diff -u $(D)/width-binary.reference -
	jq -es 'map(.start_epoch)==["-7.0009765625","-7.1009765625","-7.2009765625","-6.9009765625","-6.5009765625",null] and .[-1].late==2' $(D)/width-binary.jsonl
	# Reuse the header at one tick per second. No allocation per empty bin.
	printf '\000' | dd of=$(D)/width-header bs=1 seek=48 conv=notrunc status=none
	{ cat $(D)/width-header; for high in '\000' '\001' '\010'; do \
	    printf '%b\000\000\000\000\000\000\000' "$$high" | dd of=$(D)/width-record bs=1 seek=12 conv=notrunc status=none; cat $(D)/width-record; \
	  done; } >$(D)/width-long.pcapng
	if timeout 10 $(INSPECT) $(D)/width-long.pcapng --interval 0.000000001 --sum frame.number >$(D)/width-long.jsonl 2>$(D)/width-long.err; then exit 1; else test $$? = 4; fi
	jq -es 'length==3 and .[1].index=="4294967296000000000" and .[1].start_epoch=="4294967288.000000000" and .[2].omitted==1 and .[2].measures[0].sum=="6"' $(D)/width-long.jsonl
	for width in .1 1. 1..0 -1.5 0.000000000 0.0000000001 1e-3 18446744073709551616.1; do \
	  for profile in '' --tcp; do \
	    if timeout 10 $(INSPECT) $(D)/stalled.pcap $$profile --interval "$$width" >$(D)/bad-width.out 2>/dev/null; then exit 1; else test $$? = 2; fi; \
	    test ! -s $(D)/bad-width.out; \
	  done; \
	done
