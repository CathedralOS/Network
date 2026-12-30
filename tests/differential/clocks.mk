.PHONY: compare-clocks
compare: compare-clocks
CLOCK_DIR := $(D)/clocks
CLOCK_SRC := tools/inspect/fixtures/section-selection.pcapng
compare-clocks:
	mkdir -p $(CLOCK_DIR)
	# Shift the second trace by 2.300001 seconds, drop four frames,
	# and check each clock against independent epoch observations.
	timeout 12 $(EDITCAP) -t 2.300001 -F pcapng $(SRC)/joins.pcap $(CLOCK_DIR)/delayed 1 4 5 15
	timeout 12 $(TSHARK) -n -r $(SRC)/joins.pcap -Y '!(frame.number in {1,4,5,15})' -Tfields -e frame.number -e frame.time_epoch >$(CLOCK_DIR)/original
	timeout 12 $(TSHARK) -n -r $(CLOCK_DIR)/delayed -Tfields -e frame.number -e frame.time_epoch >$(CLOCK_DIR)/revised
	ulimit -s 4096; timeout 12 $(INSPECT) /dev/stdin --compare $(CLOCK_DIR)/delayed --align --clocks <$(SRC)/joins.pcap >$(CLOCK_DIR)/paired
	jq -r 'select(.kind=="clock_pair") | [.before_packet,.before_time,.after_packet,.after_time] | @tsv' $(CLOCK_DIR)/paired | diff -u <(paste $(CLOCK_DIR)/original $(CLOCK_DIR)/revised) -
	jq -es 'length==20 and .[-1].later==15 and .[-1].removed==4 and all(.[]|select(.kind=="clock_pair");.delta_seconds=="2.300001000")' $(CLOCK_DIR)/paired
	timeout 12 $(INSPECT) $(CLOCK_DIR)/delayed --compare $(SRC)/joins.pcap --align --clocks | jq -es '.[-1].earlier==15 and .[-1].added==4 and all(.[]|select(.kind=="clock_pair");.delta_seconds=="-2.300001000")'
	# Two byte orders, signed epoch offset, missing Simple Packet time
	# and a change of exactly 1/1024 second on a binary clock.
	cp $(CLOCK_SRC) $(CLOCK_DIR)/binary
	printf '\004' | dd of=$(CLOCK_DIR)/binary bs=1 seek=188 conv=notrunc status=none
	timeout 12 $(INSPECT) $(CLOCK_SRC) --compare $(CLOCK_DIR)/binary --align --clocks | jq -es 'length==3 and .[0].before_time==null and .[0].after_time==null and .[0].delta_seconds==null and .[1].before_section==1 and .[1].after_interface==0 and .[1].before_time=="56.5029296875" and .[1].after_time=="56.503906250" and .[1].delta_seconds=="0.0009765625" and .[-1].untimed==1 and .[-1].later==1'
	# Repeated sections wrap both coordinate queues and keep section IDs.
	for section in {1..20}; do cat $(CLOCK_SRC); done >$(CLOCK_DIR)/repeated
	timeout 12 $(INSPECT) $(CLOCK_DIR)/repeated --compare $(CLOCK_DIR)/repeated --align --clocks | jq -es 'length==41 and .[-1].equal==20 and .[-1].untimed==20 and all(.[:-1][];.before_section==(.before_packet-1) and .after_section==.before_section) and .[-2].delta_seconds=="0.000000000"'
	for flags in '--clocks' '--align --clocks x' '--align --clock'; do \
	  status=0; timeout 10 $(INSPECT) $(CLOCK_SRC) --compare $(CLOCK_SRC) $$flags >$(CLOCK_DIR)/empty 2>/dev/null || status=$$?; test $$status = 2; test ! -s $(CLOCK_DIR)/empty; \
	done
