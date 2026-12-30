# Whole-flow capture must preserve original fragments in input order.
.PHONY: fragment-flows fragment-flow-scale
compare: fragment-flows
fragment-flows: application-fragments
	ulimit -s 3072; for family in 4 6; do \
	  trace=$(APP_FRAG)/mixed-$$family; \
	  timeout 10 $(EDITCAP) -r -F pcap "$$trace" "$$trace.tcp" 1-2 4-6 8-10; \
	  timeout 10 $(EDITCAP) -r -F pcap "$$trace" "$$trace.udp" 3 7; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) --where 'web.request && frame.number=8' | cmp - "$$trace.tcp"; \
	  timeout 10 $(INSPECT) "$$trace" --decode http 38080 --capture-flows $(APP_REASSEMBLE) --decoders 4097 --where 'http.request_in=8' | cmp - "$$trace.tcp"; \
	  timeout 10 $(INSPECT) "$$trace" --tcp --capture-flows --reassemble --where 'frame.number=5 && tcp.stream=0' | cmp - "$$trace.tcp"; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows --reassemble --where 'dns.id=4660 && frame.number=7' | cmp - "$$trace.udp"; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) --where 'web.response || dns.id' | cmp - "$$trace"; \
	  timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) --where 'frame.number=6' | cmp - <(head -c24 "$$trace"); \
	  timeout 10 $(EDITCAP) -r -F pcap "$$trace.vlan" "$$trace.tag" 1 4; \
	  timeout 10 $(INSPECT) "$$trace.vlan" --timeline dns:53 --capture-flows --reassemble --where 'udp.stream=1' | cmp - "$$trace.tag"; \
	  for scenario in pressure missing overlap; do \
	    result=0; timeout 10 $(INSPECT) "$(APP_FRAG)/$$scenario-$$family" $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) \
	      --where 'frame.number=1 || dns.id' >"$$trace.limited" 2>/dev/null || result=$$?; \
	    case "$$scenario" in pressure) test $$result = 4;; *) test $$result = 9;; esac; test ! -s "$$trace.limited"; \
	  done; \
	  result=0; timeout 10 $(INSPECT) "$$trace" $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) --flows 1 --where 'frame.number=1' \
	    >"$$trace.full" 2>/dev/null || result=$$?; test $$result = 4; test ! -s "$$trace.full"; \
	done
	$(APP_RECORDS) -v family=4 -v scenario=duplicates >$(APP_FRAG)/duplicates
	timeout 10 $(INSPECT) $(APP_FRAG)/duplicates --timeline dns:53 --reassemble | jq -es '.[0].ip_sources==[1,2] and .[1].ip_sources==[3,5] and .[-1].ip_duplicates==1'
	timeout 10 $(INSPECT) $(APP_FRAG)/duplicates --timeline dns:53 --capture-flows --reassemble --where 'frame.number=5' | cmp - $(APP_FRAG)/duplicates
	# Distinct sections, same tuples. Keep section and interface blocks.
	timeout 10 $(EDITCAP) -F pcapng $(APP_FRAG)/mixed-6 $(APP_FRAG)/section
	cat $(APP_FRAG)/section $(APP_FRAG)/section >$(APP_FRAG)/sections.pcapng
	timeout 10 $(INSPECT) $(APP_FRAG)/sections.pcapng --capture --where 'frame.number in {13,17}' >$(APP_FRAG)/second-dns
	timeout 10 $(INSPECT) $(APP_FRAG)/sections.pcapng $(APP_SCAN) --capture-flows $(APP_REASSEMBLE) --where 'frame.number=17 && dns.id=4660' | cmp - $(APP_FRAG)/second-dns
	timeout 10 $(TSHARK) -n -r $(APP_FRAG)/second-dns -o ipv6.defragment:TRUE -Y dns -T fields -e frame.number -e dns.id | cmp - <(printf '2\t0x1234\n')

	# A changed suffix invalidates replay even when the affected output
	# would have had the same flow ID. The prior verified prefix is exact.
	@dir=$$(mktemp -d $(APP_FRAG)/change.XXXXXXXX); \
	  $(APP_RECORDS) -v family=4 -v scenario=repeat -v repeats=65536 >"$$dir/input"; \
	  cp "$$dir/input" "$$dir/changing"; length=$$(stat -c%s "$$dir/input"); \
	  set +e; timeout 20 $(INSPECT) "$$dir/changing" --timeline dns:53 --capture-flows --reassemble --where 'dns.id' 2>"$$dir/errors" | { \
	    head -c24 >"$$dir/header"; \
	    printf '\003' | dd of="$$dir/changing" bs=1 seek=$$((length-1)) conv=notrunc status=none; \
	    cat >"$$dir/tail"; \
	  }; results=("$${PIPESTATUS[@]}"); set -e; \
	  test "$${results[0]}" = 18; test "$${results[1]}" = 0; grep -q 'capture changed' "$$dir/errors"; \
	  prefix=$$((24+$$(stat -c%s "$$dir/tail"))); test "$$prefix" -gt 24; test "$$prefix" -lt "$$length"; \
	  cat "$$dir/header" "$$dir/tail" | cmp -n "$$prefix" - "$$dir/input"; \
	  rm "$$dir/"{input,changing,errors,header,tail}; rmdir "$$dir"

# An adversarial run of tolerated identical IPv4 fragments must not
# overflow the stack. The 1,048,577th physical fragment exceeds the plan.
fragment-flow-scale: fragment-flows
	$(APP_RECORDS) -v family=4 -v scenario=repeat -v repeats=1048574 >$(APP_FRAG)/million
	ulimit -s 3072; timeout 60 $(INSPECT) $(APP_FRAG)/million --timeline dns:53 --capture-flows --reassemble \
	  --where 'frame.number=1048576' | cmp - $(APP_FRAG)/million
	$(APP_RECORDS) -v family=4 -v scenario=repeat -v repeats=1048575 >$(APP_FRAG)/overflow
	ulimit -s 3072; result=0; timeout 60 $(INSPECT) $(APP_FRAG)/overflow --timeline dns:53 --capture-flows --reassemble \
	  --where 'dns.id' >$(APP_FRAG)/refused 2>$(APP_FRAG)/budget || result=$$?; test $$result = 4; test ! -s $(APP_FRAG)/refused
