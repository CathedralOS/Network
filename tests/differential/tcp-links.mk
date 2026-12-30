# Follow direct packet references. A supporting packet does not trigger
# inclusion of its own dependencies unless it also matches the filter.
.PHONY: tcp-links
compare: tcp-links
tcp-links: tcp-diagnosis
	ulimit -s 3072; timeout 10 $(INSPECT) $(SRC)/joins.pcap --decode tcp 51008 --capture-exchanges --flows 8 --where 'tcp.stream=7 && tcp.analysis.ack_rtt>=0.003' | \
	  cmp - <(timeout 10 $(INSPECT) $(SRC)/joins.pcap --capture --where 'frame.number in {17,18}')
	# TShark supplies the opening and reopening packet IDs, even though
	# the predicate matches only the reopening. Omit the second closed report.
	read -r reopened closed reports ticks <$(D)/stall-reference.tsv; \
	  timeout 10 $(EDITCAP) -r -F pcap $(D)/stalled.pcap $(D)/stall-links.pcap "$$closed" "$$reopened"; \
	  timeout 10 $(INSPECT) $(D)/stalled.pcap --tcp --capture-exchanges --flows 1 --where tcp.analysis.zero_window_reopened | cmp - $(D)/stall-links.pcap
	# ACK-only packets, a timestamp echo and two paths back to ACK 10.
	ulimit -s 3072; capture=$(D)/repeats.pcapng; \
	  check_links() { \
	    timeout 10 $(INSPECT) "$$capture" --tcp --capture-exchanges --where "$$1" | \
	      cmp - <(timeout 10 $(INSPECT) "$$capture" --capture --where "$$2"); \
	  }; \
	  check_links 'frame.number=12' 'frame.number in {10,12}'; \
	  check_links 'tcp.analysis.fast_retransmission' 'frame.number in {8,9}'; \
	  check_links 'tcp.analysis.retransmission || tcp.analysis.duplicate_ack' 'frame.number in {5,7,8,9,10,11,13,14}'; \
	  check_links 'frame.number>=1' 'frame.number>=1'
	timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --capture-exchanges --where 'tcp.analysis.zero_window_reopened' | cmp - <(head -c24 $(SRC)/joins.pcap)
	status=0; timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --capture-exchanges --flows 7 --where 'frame.number=2' >$(D)/tcp-not-written 2>/dev/null || status=$$?; test $$status = 4; test ! -s $(D)/tcp-not-written
	status=0; cat $(SRC)/joins.pcap | timeout 10 $(INSPECT) /dev/stdin --tcp --capture-exchanges >$(D)/tcp-not-written 2>/dev/null || status=$$?; test $$status = 3; test ! -s $(D)/tcp-not-written
	head -c-1 $(D)/stalled.pcap >$(D)/cut-tail.pcap
	status=0; timeout 10 $(INSPECT) $(D)/cut-tail.pcap --tcp --capture-exchanges --where 'frame.number=74' >$(D)/tcp-not-written 2>/dev/null || status=$$?; test $$status = 5; test ! -s $(D)/tcp-not-written
