# Pick completing packets using TShark's field view on the original input.
# editcap copies the exact selected IDs without following dependencies.
.PHONY: event-capture
compare: event-capture
EVENT_PICK := $(D)/event-capture
event-capture: names tcp-windows
	mkdir -p $(EVENT_PICK)
	ulimit -s 6144; for sample in dns question http mqtt repeat; do \
	  decode=; case "$$sample" in \
	    dns) capture=$(TCP_DNS_INPUT); arguments='--decode dns 53 --capture'; filter=dns ;; \
	    question) capture=$(TCP_DNS_INPUT); arguments='--decode dns 53 --capture --where dns.id=45057'; filter='dns.id==0xb001' ;; \
	    http) capture=$(HTTP_INPUT); arguments='--decode http 38080 --capture --where http.response'; decode='-d tcp.port==38080,http'; filter=http.response ;; \
	    mqtt) capture=$(MQTT_INPUT); arguments='--decode mqtt 19883 --capture --where mqtt.msgtype=3'; decode='-d tcp.port==19883,mqtt'; filter='mqtt.msgtype==3' ;; \
	    repeat) capture=$(D)/stalled.pcap; arguments='--tcp --capture --flows 1 --where tcp.analysis.repeated_bytes>0'; filter=tcp.analysis.retransmission ;; \
	  esac; \
	  target=$(EVENT_PICK)/$$sample; \
	  timeout 10 $(TSHARK) -n -r "$$capture" $$decode -Y "$$filter" -T fields -e frame.number >"$$target.ids"; \
	  test -s "$$target.ids"; \
	  timeout 10 $(EDITCAP) -F pcap -r "$$capture" "$$target.reference" $$(cat "$$target.ids"); \
	  timeout 10 $(INSPECT) /dev/stdin $$arguments <"$$capture" >"$$target.pcap"; \
	  cmp "$$target.reference" "$$target.pcap"; \
	done
	printf '4\n5\n6\n' | cmp - $(EVENT_PICK)/dns.ids
	printf '4\n6\n' | cmp - $(EVENT_PICK)/question.ids
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode tcp 53 --capture | cmp - $(TCP_DNS_INPUT)
	timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture --where dns.id=0 | cmp - <(head -c24 $(TCP_DNS_INPUT))
	# Preserve both section byte orders, IDBs, timestamp offsets and comments.
	timeout 10 $(EDITCAP) -F pcapng -a 4:coalesced $(TCP_DNS_INPUT) $(EVENT_PICK)/dns.pcapng
	cat tools/inspect/fixtures/section-selection.pcapng $(NRB)/named $(EVENT_PICK)/dns.pcapng >$(EVENT_PICK)/mixed
	for mode in --capture --capture-names; do \
	  timeout 10 $(INSPECT) $(EVENT_PICK)/mixed --decode dns 53 "$$mode" >$(EVENT_PICK)/"$$mode".pcapng; \
	  timeout 10 $(INSPECT) $(EVENT_PICK)/mixed "$$mode" --where 'frame.number in {8,9,10}' | cmp - $(EVENT_PICK)/"$$mode".pcapng; \
	  timeout 10 $(TSHARK) -n -r $(EVENT_PICK)/"$$mode".pcapng -T fields -e frame.comment -e frame.time_epoch -e frame.len | \
	    cmp - <(printf 'coalesced\t4.000000000\t103\n\t5.000000000\t80\n\t6.000000000\t80\n'); \
	done
	timeout 10 $(INSPECT) $(EVENT_PICK)/--capture.pcapng --names >$(EVENT_PICK)/bindings
	test ! -s $(EVENT_PICK)/bindings
	timeout 10 $(INSPECT) $(EVENT_PICK)/--capture-names.pcapng --names | jq -es 'map(.name)==["a","b","www"]'
	timeout 10 $(INSPECT) $(NRB)/named --tcp --capture-names | cmp - $(NRB)/empty
	if timeout 10 $(INSPECT) $(NRB)/invalid --tcp --capture-names >$(EVENT_PICK)/partial 2>/dev/null; then exit 1; else test $$? = 5; fi
	if timeout 10 $(INSPECT) $(NRB)/input --tcp --capture-names >$(EVENT_PICK)/limited 2>/dev/null; then exit 1; else test $$? = 4; fi
	timeout 10 $(INSPECT) $(NRB)/invalid --tcp --capture | cmp - $(EVENT_PICK)/partial
	cmp $(EVENT_PICK)/limited $(EVENT_PICK)/partial
	if timeout 10 $(INSPECT) $(SRC)/joins.pcap --tcp --capture --flows 1 >$(EVENT_PICK)/first 2>/dev/null; then exit 1; else test $$? = 4; fi
	timeout 10 $(INSPECT) $(SRC)/joins.pcap --capture --where 'frame.number in {3..5}' | cmp - $(EVENT_PICK)/first
	if timeout 10 $(INSPECT) $(TCP_DNS_INPUT) --decode dns 53 --capture >/dev/full 2>/dev/null; then exit 1; else test $$? = 6; fi
	for arguments in '--follow 1 --large --decode dns --capture' '--tcp --capture --where dns.time' '--decode dns 53 --capture --tsv dns.id' '--tcp --capture-names --interval 1' '--decode dns 53 --capture --flows 1' '--tcp --capture --capture-names'; do \
	  if timeout 10 $(INSPECT) $(TCP_DNS_INPUT) $$arguments >$(EVENT_PICK)/bad.out 2>/dev/null; then exit 1; else test $$? = 2; fi; \
	  test ! -s $(EVENT_PICK)/bad.out; \
	done
