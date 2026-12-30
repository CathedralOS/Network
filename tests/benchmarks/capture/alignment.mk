# Reuse the bounded capture generator without retaining the large inputs.
.PHONY: compare-aligned
TIME ?= /usr/bin/time
compare-aligned:
	mkdir -p build/aligned
	$(GENERATE) p </dev/null >build/aligned/original
	tail -c+65561 build/aligned/original >build/aligned/tail
	head -c24 build/aligned/original >build/aligned/subset
	cat build/aligned/tail >>build/aligned/subset
	# A distinct first record before a long run of identical repeats.
	printf '\035' | dd of=build/aligned/original bs=1 seek=430 conv=notrunc status=none
	ulimit -s 4096; $(INSPECT) build/aligned/original --compare build/aligned/subset --align | jq -es 'length==2 and .[0].before_packet==1 and .[-1].same==32 and .[-1].removed==1 and .[-1].byte_limited==1'
	# More than two full read windows. Drop two frames on opposite
	# sides of a refill boundary, then a group of 31 just before EOF.
	$(GENERATE) f >build/aligned/ports.pcap
	{ head -c24 build/aligned/ports.pcap; for pass in {1..5}; do tail -c+25 build/aligned/ports.pcap; done; } >build/aligned/many.pcap
	timeout 30 build/inspect/inspect build/aligned/many.pcap --capture --where 'frame.number!=18724 && frame.number!=18725 && (frame.number<40934 || frame.number==40965)' >build/aligned/many-short.pcap
	ulimit -s 4096; $(INSPECT) build/aligned/many.pcap --compare build/aligned/many-short.pcap --align | jq -es 'length==34 and .[0].before_packet==18724 and .[1].before_packet==18725 and .[2].before_packet==40934 and .[32].before_packet==40964 and .[-1].same==40932 and .[-1].removed==33 and .[-1].unanchored==0'
	# The common final DNS reply anchors the missing query beyond 4 GiB.
	ulimit -s 4096; { $(GENERATE) P </dev/null; tail -c+25 tests/replay/dns.pcap; } | \
	  $(TIME) -f '%e %U %S %M' -o build/aligned/measurement $(INSPECT) /dev/stdin \
	  --compare <($(GENERATE) P </dev/null; tail -c+113 tests/replay/dns.pcap) --align >build/aligned/large.jsonl
	jq -es 'length==2 and .[0].before_packet==65538 and .[0].before.offset=="4294967366" and .[0].after==null and .[-1].same==65538 and .[-1].removed==1 and .[-1].added==0 and .[-1].changed==0 and .[-1].unanchored==0' build/aligned/large.jsonl
	cat build/aligned/measurement
