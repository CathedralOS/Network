# Export complete original conversations behind matches and timed context.
.PHONY: timeline-window-flows
compare: timeline-window-flows
WINDOW_EXPORT := --capture-flows --around
timeline-window-flows: timeline-window fragment-flows timeline-flows
	# Both guests have UDP DNS before TCP fallback. A quarter second
	# also includes the start of a web connection, but excludes the next.
	ulimit -s 3072; for family in 4 6; do \
	  trace=$(WINDOW)/guest-$$family; \
	  for radius in 0.001 0.1 0.25; do \
	    case "$$radius" in \
	      0.001) selection='tcp.stream==0';; \
	      0.1) selection='tcp.stream==0 || udp.port==53';; \
	      0.25) selection='tcp.stream<=1 || udp.port==53';; \
	    esac; \
	    target="$$trace.$$radius"; \
	    timeout 10 $(TSHARK) -n -r "$$trace" -Y "$$selection" -T fields -e frame.number >"$$target.ids"; \
	    test "$$(wc -l <"$$target.ids")" -ge 10; \
	    timeout 10 $(EDITCAP) -r -F pcap "$$trace" "$$target.reference" $$(cat "$$target.ids"); \
	    $(WINDOW_INSPECT) "$$trace" $(WINDOW_GUEST) $(WINDOW_EXPORT) "$$radius" --where dns.tcp.length | cmp - "$$target.reference"; \
	  done; \
	  trace=$(APP_FRAG)/mixed-$$family; \
	  $(WINDOW_INSPECT) "$$trace" $(APP_SCAN) $(WINDOW_EXPORT) 0.000001 $(APP_REASSEMBLE) --decoders 4097 --flows 8192 --where web.request | cmp - "$$trace"; \
	  $(WINDOW_INSPECT) "$$trace" $(APP_SCAN) $(WINDOW_EXPORT) 0.000000999 $(APP_REASSEMBLE) --where web.request | cmp - "$$trace.tcp"; \
	  $(WINDOW_INSPECT) "$$trace" $(APP_SCAN) $(WINDOW_EXPORT) 1 $(APP_REASSEMBLE) --where 'frame.number=6' | cmp - <(head -c24 "$$trace"); \
	done
	# Same address tuple and timestamps across independent clocks.
	$(WINDOW_INSPECT) $(FLOW_PICK)/interfaces --timeline dns:53,web:80 $(WINDOW_EXPORT) 5 --where frame.number=13 | cmp - <(cat $(FLOW_PICK)/{headers,one})
	$(WINDOW_INSPECT) $(APP_FRAG)/sections.pcapng $(APP_SCAN) $(WINDOW_EXPORT) 1 $(APP_REASSEMBLE) --where 'frame.number=17 && dns.id=4660' \
	  | cmp - <($(WINDOW_INSPECT) $(APP_FRAG)/sections.pcapng --capture --where 'frame.number>10')
	# Untimed matches select just their own conversation. Name blocks
	# remain excluded while selected packet options stay intact.
	$(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) $(WINDOW_EXPORT) 10 --where '!frame.time_epoch' \
	  | cmp - <($(WINDOW_INSPECT) $(WINDOW)/clocks --capture --where 'frame.number<=8 || frame.number=10')
	$(WINDOW_INSPECT) $(EVENT_PICK)/mixed --timeline dns:53,web:80 $(WINDOW_EXPORT) 0.000000001 --where 'dns.tcp.length && dns.id=45057 && frame.number=8' \
	  | cmp - $(FLOW_PICK)/mixed
	for mode in pending disputed late pressure; do \
	  result=0; $(WINDOW_INSPECT) $(TIMELINE_FLOW_DIR)/$$mode --timeline web:38080,dns:53 $(WINDOW_EXPORT) 1 --reorder --where web.request \
	    >$(WINDOW)/failure 2>/dev/null || result=$$?; \
	  case "$$mode" in pressure) test $$result = 4;; *) test $$result = 9;; esac; test ! -s $(WINDOW)/failure; \
	done
	for mode in missing pressure overlap; do \
	  result=0; $(WINDOW_INSPECT) $(APP_FRAG)/$$mode-6 $(APP_SCAN) $(WINDOW_EXPORT) 1 $(APP_REASSEMBLE) --where dns.id \
	    >$(WINDOW)/failure 2>/dev/null || result=$$?; \
	  case "$$mode" in pressure) test $$result = 4;; *) test $$result = 9;; esac; test ! -s $(WINDOW)/failure; \
	done
	for options in '--around 1' '--around -1 --where dns.id' '--tsv dns.id --around 1 --where dns.id' '--around 1 --tsv dns.id --where dns.id'; do \
	  result=0; $(WINDOW_INSPECT) $(WINDOW)/clocks $(WINDOW_DNS) --capture-flows $$options >$(WINDOW)/failure 2>/dev/null || result=$$?; \
	  test $$result = 2; test ! -s $(WINDOW)/failure; \
	done
	result=0; $(WINDOW_INSPECT) $(WINDOW)/guest-4 $(WINDOW_GUEST) $(WINDOW_EXPORT) 1 --flows 1 --where dns.id \
	  >$(WINDOW)/failure 2>/dev/null || result=$$?; test $$result = 4; test ! -s $(WINDOW)/failure
	result=0; $(WINDOW_INSPECT) $(WINDOW)/overflow $(WINDOW_DNS) $(WINDOW_EXPORT) 1 --where dns.id \
	  >$(WINDOW)/failure 2>/dev/null || result=$$?; test $$result = 4; test ! -s $(WINDOW)/failure
	ulimit -s 3072; $(WINDOW_INSPECT) $(WINDOW)/full $(WINDOW_DNS) $(WINDOW_EXPORT) 0.001 --where dns.id | cmp - $(WINDOW)/full
	# A writer blocked in the output pipe cannot have reached the
	# final chunk. Change exactly that suffix after both preflights.
	@dir=$$(mktemp -d $(WINDOW)/changed.XXXXXXXX); \
	  cp $(WINDOW)/full "$$dir/input"; length=$$(stat -c%s "$$dir/input"); \
	  set +e; $(WINDOW_INSPECT) "$$dir/input" $(WINDOW_DNS) $(WINDOW_EXPORT) 0.001 --where dns.id 2>"$$dir/error" | { \
	    head -c16 >"$$dir/header"; printf '\001' | dd of="$$dir/input" bs=1 seek=$$((length-1)) conv=notrunc status=none; cat >"$$dir/tail"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/error"; \
	  prefix=$$((16+$$(stat -c%s "$$dir/tail"))); test "$$prefix" -gt 16; test "$$prefix" -lt "$$length"; \
	  cat "$$dir/header" "$$dir/tail" | cmp -n "$$prefix" - $(WINDOW)/full; \
	  rm "$$dir/"{input,header,tail,error}; rmdir "$$dir"
