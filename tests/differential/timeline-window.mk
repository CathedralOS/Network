# Include timed service events before and after matching messages.
.PHONY: timeline-window
compare: timeline-window
WINDOW := $(D)/timeline-window
WINDOW_INSPECT := timeout 15 $(INSPECT)
WINDOW_DNS := --timeline dns:53
WINDOW_GUEST := --timeline dns:53,web:18184
WINDOW_MATCH := --around 0.1 --where 'dns.tcp.length || web.request'
timeline-window: timeline application-fragments
	mkdir -p $(WINDOW)
	ulimit -s 3072; for family in 4 6; do \
	  trace=$(WINDOW)/guest-$$family; gzip -dc examples/resources/dns/resources-$$family.pcap.gz >"$$trace"; \
	  timeout 15 $(TSHARK) -n -r "$$trace" -d tcp.port==18184,http \
	    -Y 'dns || tcp.flags.syn==1 || tcp.flags.fin==1 || tcp.flags.reset==1 || http.request.method || http.response.code' \
	    -T fields -e frame.number -e frame.time_epoch -e udp.stream -e tcp.stream -e dns.id -e http.request.method -e http.response.code \
	    | awk -v radius=100000 -f $(SRC)/timeline-window.awk >"$$trace.expected"; \
	  test "$$(wc -l <"$$trace.expected")" -gt 6; \
	  $(WINDOW_INSPECT) "$$trace" $(WINDOW_GUEST) $(WINDOW_MATCH) >"$$trace.events"; \
	  jq -r 'select(.packet)|[.packet,.window_match,.window_anchor,.window_delta_ticks,.window_resolution]|@tsv' "$$trace.events" | diff -u "$$trace.expected" -; \
	  jq -es '.[-1].events==24 and .[-1].window_matches==6 and .[-1].window_timed_packets==6 and .[-1].window_context==length-7 and .[-1].selected==length-1' "$$trace.events"; \
	  $(WINDOW_INSPECT) "$$trace" $(WINDOW_GUEST) --tsv web.request.method,dns.id $(WINDOW_MATCH) | tail -n+2 | cut -f1,7-10 | diff -u "$$trace.expected" -; \
	done
	# One delivery packet holds two events. The control row is context.
	$(WINDOW_INSPECT) $(TIMELINE)/controls --timeline resp:38080 --around 0.000001 --where 'frame.number=3 && resp.number=1' >$(WINDOW)/split
	jq -es '[.[:-1][].packet]==[2,3,3,4,4] and [.[:-1][].window_delta_ticks]==[-1,0,0,1,1] and [.[:-1][].window_match]==[0,1,0,0,0] and all(.[:-1][];.window_anchor==3) and .[-1].window_timed_packets==1' $(WINDOW)/split
	$(WINDOW_INSPECT) $(TIMELINE)/controls --timeline resp:38080 --around 1 --where 'frame.number=3' | jq -es '.[-1].window_matches==2 and .[-1].window_timed_packets==1'
	$(WINDOW_INSPECT) $(TIMELINE)/controls --timeline resp:38080 --around 1 --where 'frame.number=30' | jq -es 'length==1 and .[0].window_matches==0'
	$(WINDOW_INSPECT) $(APP_FRAG)/mixed-6 --timeline web:38080,dns:53 --around 0.000001 --reassemble --reorder --decoders 4097 --flows 8192 \
	  --where 'web.request' | jq -es '.[0].ip_sources==[3,7] and .[0].window_anchor==8 and .[0].window_match==0 and .[1].reorder_ip_sources==[4,5] and .[-1].selected==2'
	# Independent interface clocks, distinct sections, nonmonotone
	# ticks, same-time matches, and untimed Simple Packet Blocks.
	od -An -v -tu1 -j40 -N72 tests/replay/dns.pcap >$(WINDOW)/bytes
	LC_ALL=C awk -f $(SRC)/window-clock.awk $(WINDOW)/bytes >$(WINDOW)/clocks
	$(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) --around 0.1 --where 'frame.number in {1,5,8} || !frame.time_epoch' >$(WINDOW)/binary
	jq -es '[.[:-1][].packet]==[1,3,4,5,6,7,8,10] and [.[:-1][].window_anchor]==[1,1,1,5,5,1,8,10] and [.[:-1][].window_delta_ticks]==[0,-102,102,0,-101,64,0,null] and .[-1].window_untimed_matches==1 and .[-1].window_timed_packets==3' $(WINDOW)/binary
	$(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) --tsv dns.id --around 0.000000001 --where 'frame.number in {11,14}' | tail -n+2 | cut -f1,7-10 \
	  | cmp - <(printf '11\t1\t11\t0\t160\n12\t0\t11\t4\t160\n14\t1\t14\t0\t12\n15\t0\t14\t1000\t12\n')
	$(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) --around 18446744073709551615.999999999 --where 'frame.number=1' \
	  | jq -es '[.[:-1][].packet]==[1,2,3,4,5,6,7,8] and .[-1].window_matches==1'
	$(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) --tsv dns.id --around 1 --where '!frame.time_epoch' | tail -n+2 | cut -f1,7-11 \
	  | cmp - <(printf '10\t1\t10\t\t\t4660\n')
	# Checked replay needs a seekable descriptor and complete history.
	result=0; cat $(WINDOW)/clocks | $(WINDOW_INSPECT) /dev/stdin $(WINDOW_DNS) --tsv dns.id --around 1 --where dns.id \
	  >$(WINDOW)/pipe 2>/dev/null || result=$$?; test $$result = 3; test ! -s $(WINDOW)/pipe
	result=0; $(WINDOW_INSPECT) $(APP_FRAG)/missing-6 --timeline web:38080,dns:53 --tsv dns.id --around 1 --reassemble --reorder --where dns.id \
	  >$(WINDOW)/gap 2>/dev/null || result=$$?; test $$result = 9; test ! -s $(WINDOW)/gap
	for options in '--around' '--around 0 --where dns.id' '--around -1 --where dns.id' '--around 0.0000000001 --where dns.id' '--around 1' \
	  '--around 1 --stats --where dns.id' '--around 1 --capture-flows --where dns.id' '--around 1 --where tls.record.length'; do \
	  result=0; $(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) $$options >$(WINDOW)/bad 2>/dev/null || result=$$?; \
	  test $$result = 2; test ! -s $(WINDOW)/bad; \
	done
	# Every packet matches and time runs backwards. Exercise all slots,
	# then one more. Nothing, including a TSV header, escapes on overflow.
	LC_ALL=C awk -v count=65536 -f $(SRC)/window-clock.awk $(WINDOW)/bytes >$(WINDOW)/full
	ulimit -s 3072; $(WINDOW_INSPECT) $(WINDOW)/full $(WINDOW_DNS) --tsv dns.id --around 0.001 --where dns.id \
	  | tail -n+2 | awk -F '\t' '$$1!=NR || $$7!=1 || $$8!=NR || $$9!=0 || $$11!=4660 {exit 1} END{if(NR!=65536)exit 1}'
	LC_ALL=C awk -v count=65537 -f $(SRC)/window-clock.awk $(WINDOW)/bytes >$(WINDOW)/overflow
	result=0; $(WINDOW_INSPECT) $(WINDOW)/overflow $(WINDOW_DNS) --tsv dns.id --around 0.001 --where dns.id \
	  >$(WINDOW)/refused 2>/dev/null || result=$$?; test $$result = 4; test ! -s $(WINDOW)/refused
	@dir=$$(mktemp -d $(WINDOW)/changed.XXXXXXXX); \
	  cp $(WINDOW)/full "$$dir/input"; length=$$(stat -c%s "$$dir/input"); \
	  set +e; $(WINDOW_INSPECT) "$$dir/input" $(WINDOW_DNS) --tsv dns.id --around 0.001 --where dns.id 2>"$$dir/error" | { \
	    head -c16 >"$$dir/heading"; printf '\001' | dd of="$$dir/input" bs=1 seek=$$((length-1)) conv=notrunc status=none; cat >"$$dir/tail"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/error"; \
	  rows=$$(wc -l <"$$dir/tail"); test "$$rows" -gt 1; test "$$rows" -lt 65537; \
	  rm "$$dir/"{input,heading,tail,error}; rmdir "$$dir"
