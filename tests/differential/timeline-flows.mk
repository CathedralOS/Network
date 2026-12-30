# Select whole conversations from different service profiles. Keep
# packet order, earlier queued bytes and original capture metadata.
.PHONY: timeline-flows
compare: timeline-flows
TIMELINE_FLOW_DIR := $(D)/timeline-flows
timeline-flows: reordered-payload flow-capture application-flows service-intervals timeline-sse
	mkdir -p $(TIMELINE_FLOW_DIR)
	ulimit -s 3072; for family in 4 6; do \
	  input=$(D)/reorder/reordered-$$family; target=$(TIMELINE_FLOW_DIR)/guest-$$family; \
	  timeout 10 $(TSHARK) -n -r "$$input" -Y 'udp.port==53 || tcp.stream==1' -T fields -e frame.number >"$$target.ids"; \
	  test "$$(wc -l <"$$target.ids")" -gt 40; \
	  timeout 10 $(EDITCAP) -r -F pcap "$$input" "$$target.reference" $$(cat "$$target.ids"); \
	  timeout 10 $(INSPECT) "$$input" --timeline dns:53,web:18184 --capture-flows --reorder --flows 8192 \
	    --where 'udp || (tcp.stream=1 && web.request.method=GET)' >"$$target.pcap"; \
	  cmp "$$target.reference" "$$target.pcap"; \
	  timeout 10 $(INSPECT) "$$target.pcap" --timeline dns:53,web:18184 --reorder | \
	    jq -es '.[-1].conversations==2 and .[-1].dns_datagrams==2 and .[-1].dns_messages==0 and .[-1].reorder_released==1 and any(.[]; ."web.request.method"=="GET" and ."tcp.stream"==0 and .reorder_source)'; \
	done
	# Same tuple on two interfaces. Copy only interface one's records.
	timeout 10 $(INSPECT) $(FLOW_PICK)/interfaces --timeline dns:53,web:80 --capture-flows --reorder \
	  --where 'tcp.stream=1 && frame.number=13 && dns.tcp.length && dns.id=45057' | cmp - <(cat $(FLOW_PICK)/{headers,one})
	# The standalone filter already checked that name tables were
	# dropped and that the retained packet comment survived.
	timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --timeline dns:53,web:80 --capture-flows \
	  --where 'dns.tcp.length && dns.id=45057 && frame.number=8' | cmp - $(FLOW_PICK)/mixed
	timeout 10 $(INSPECT) $(TIMELINE)/event-streams --timeline $(EVENT_SERVICES) --capture-flows \
	  --where 'sse.id=second || web.response.request_path=/part' >$(TIMELINE_FLOW_DIR)/events
	timeout 10 $(INSPECT) $(TIMELINE_FLOW_DIR)/events --timeline $(EVENT_SERVICES) --stats | \
	  jq -es '[.[:-1][]|[.service,.observed_packets,.events]]==[["sse",16,6],["mqtt",0,0],["web",16,8]]'
	# Global slot 4098 is decoded using the first application slot.
	timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --timeline mqtt:19883,dns:53 --capture-flows --flows 4098 \
	  --where 'mqtt.msgtype=3 && tcp.stream=4097' | cmp - <(timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --capture --where 'frame.number>=4098')
	for options in 'mqtt:19883 --capture-flows --flows 4097' 'mqtt:19883,resp:38080 --capture-flows --flows 4098'; do \
	  result=0; timeout 10 $(INSPECT) $(APPLICATION_FLOWS)/combined --timeline $$options >$(TIMELINE_FLOW_DIR)/limit 2>/dev/null || result=$$?; \
	  test $$result = 4; test ! -s $(TIMELINE_FLOW_DIR)/limit; \
	done
	# A later contradiction with an already selected request must
	# invalidate the complete export, even its header.
	for mode in full duplicate covered disputed late pending reset pressure; do \
	  input=$(TIMELINE_FLOW_DIR)/$$mode; \
	  LC_ALL=C awk -v mode="$$mode" -f $(SRC)/stream-records.awk -f $(SRC)/reorder.awk >"$$input"; \
	  result=0; timeout 10 $(INSPECT) "$$input" --timeline web:38080,dns:53 --capture-flows --reorder \
	    --where web.request >"$$input.selected" 2>/dev/null || result=$$?; \
	  case "$$mode" in \
	    full|duplicate|covered) test $$result = 0; cmp "$$input" "$$input.selected";; \
	    pressure) test $$result = 4; test ! -s "$$input.selected";; \
	    *) test $$result = 9; test ! -s "$$input.selected";; \
	  esac; \
	done
	timeout 10 $(TEXT2PCAP) -q -4 192.0.2.3,192.0.2.53 -u 60001,15353 $(SRC)/edns.hex $(TIMELINE_FLOW_DIR)/edns
	result=0; timeout 10 $(INSPECT) $(TIMELINE_FLOW_DIR)/edns --timeline dns:15353 --capture-flows --where frame.number=1 \
	  >$(TIMELINE_FLOW_DIR)/limit 2>/dev/null || result=$$?; test $$result = 4; test ! -s $(TIMELINE_FLOW_DIR)/limit
	for options in '--tsv frame.number' '--capture-names' '--stats' '--interval 1' '--where mqtt.topic'; do \
	  result=0; timeout 10 $(INSPECT) $(TIMELINE)/controls --timeline resp:38080 --capture-flows $$options >$(TIMELINE_FLOW_DIR)/bad 2>/dev/null || result=$$?; \
	  test $$result = 2; test ! -s $(TIMELINE_FLOW_DIR)/bad; \
	done
	# Change a private copy after its first replayed bytes. The pipe
	# blocks the writer long enough to keep the final window unread.
	@dir=$$(mktemp -d $(TIMELINE_FLOW_DIR)/change.XXXXXXXX); \
	  capture="$$dir/changing.pcap"; cp $(TIMELINE)/live "$$capture"; \
	  length=$$(stat -c%s "$$capture"); last=$$(tail -c1 "$$capture" | od -An -tu1); \
	  set +e; timeout 20 $(INSPECT) "$$capture" --timeline resp:38080 --capture-flows --reorder --where 'resp.number=32768' 2>"$$dir/errors" | { \
	    head -c24 >"$$dir/header"; \
	    if ((last)); then printf '\000'; else printf '\001'; fi | dd of="$$capture" bs=1 seek=$$((length-1)) conv=notrunc status=none; \
	    cat >"$$dir/tail"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/errors"; \
	  prefix=$$((24+$$(stat -c%s "$$dir/tail"))); test "$$prefix" -gt 24; test "$$prefix" -lt "$$length"; \
	  cat "$$dir/header" "$$dir/tail" | cmp -n "$$prefix" - $(TIMELINE)/live; \
	  rm "$$dir/"{changing.pcap,errors,header,tail}; rmdir "$$dir"
