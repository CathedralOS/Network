.PHONY: alignment
compare: alignment
ALIGN_DIR := $(D)/alignment
ALIGN_SRC := $(SRC)/joins.pcap
alignment:
	mkdir -p $(ALIGN_DIR)
	# Delete the first packet, consecutive records and the IPv6 query.
	timeout 10 $(EDITCAP) -F pcapng $(ALIGN_SRC) $(ALIGN_DIR)/subset 1 4 5 15
	timeout 10 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_DIR)/subset | jq -es '.[-1].same==0 and .[-1].changed==15 and .[-1].removed==4'
	ulimit -s 4096; timeout 12 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_DIR)/subset --align >$(ALIGN_DIR)/forward
	jq -es 'length==5 and map(.before_packet)==[1,4,5,15,null] and all(.[];.after==null) and .[-1].same==15 and .[-1].removed==4 and .[-1].changed==0 and .[-1].unanchored==0' $(ALIGN_DIR)/forward
	timeout 12 $(INSPECT) /dev/stdin --compare $(ALIGN_SRC) --align <$(ALIGN_DIR)/subset | jq -es 'length==5 and map(.after_packet)==[1,4,5,15,null] and all(.[];.before==null) and .[-1].same==15 and .[-1].added==4'
	# Check which original frames survived using independent fields.
	timeout 12 $(TSHARK) -n -r $(ALIGN_SRC) -T fields -e frame.number -e frame.time_epoch -e frame.len -e tcp.srcport -e dns.id >$(ALIGN_DIR)/original
	timeout 12 $(TSHARK) -n -r $(ALIGN_DIR)/subset -T fields -e frame.time_epoch -e frame.len -e tcp.srcport -e dns.id >$(ALIGN_DIR)/retained
	jq -r 'select(.before_packet).before_packet' $(ALIGN_DIR)/forward | awk 'NR==FNR {removed[$$1]=1; next} !($$1 in removed)' - $(ALIGN_DIR)/original | cut -f2- | diff -u $(ALIGN_DIR)/retained -
	# A genuine edit after a deletion keeps both original ordinals.
	timeout 10 $(EDITCAP) -F pcap $(ALIGN_SRC) $(ALIGN_DIR)/changed 1
	printf '\037' | dd of=$(ALIGN_DIR)/changed bs=1 seek=168 conv=notrunc status=none
	timeout 10 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_DIR)/changed --align | jq -es '.[1].before_packet==3 and .[1].after_packet==2 and .[1].first_byte==8 and .[2].name=="ipv4.ttl" and .[2].before.value=="64" and .[2].after.value=="31" and .[-1].same==17 and .[-1].changed==1 and .[-1].removed==1'
	# Byte-identical repeats are paired at the earliest position.
	{ head -c100 $(ALIGN_SRC); tail -c+25 $(ALIGN_SRC); } >$(ALIGN_DIR)/duplicate
	timeout 10 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_DIR)/duplicate --align | jq -es 'length==2 and .[0].after_packet==2 and .[-1].same==19 and .[-1].added==1'
	# Retain exact TCP openings across multiple PCAPNG sections.
	for count in 1 2; do cat $(ALIGN_DIR)/subset; done >$(ALIGN_DIR)/twice
	cat $(ALIGN_DIR)/twice $(ALIGN_DIR)/twice >$(ALIGN_DIR)/repeated
	timeout 10 $(INSPECT) $(ALIGN_DIR)/repeated --capture-headers >$(ALIGN_DIR)/headers
	timeout 12 $(INSPECT) $(ALIGN_DIR)/repeated --compare $(ALIGN_DIR)/headers --align | jq -es '.[-1].lookahead==32 and .[-1].changed>0 and .[-1].same>0'
	# A change in every remaining packet exceeds the lookahead.
	timeout 10 $(EDITCAP) -F pcap -s 10 $(ALIGN_DIR)/repeated $(ALIGN_DIR)/short
	timeout 12 $(INSPECT) $(ALIGN_DIR)/repeated --compare $(ALIGN_DIR)/short --align | jq -es '.[-1].changed==60 and .[-1].same==0 and .[-1].unanchored==29'
	head -c-1 $(ALIGN_DIR)/subset >$(ALIGN_DIR)/truncated
	status=0; timeout 10 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_DIR)/truncated --align >$(ALIGN_DIR)/partial 2>/dev/null || status=$$?; test $$status = 5
	jq -es 'all(.[];.kind!="comparison")' $(ALIGN_DIR)/partial
	for flags in '--align x' '--align --align' '--alig'; do \
	  status=0; timeout 10 $(INSPECT) $(ALIGN_SRC) --compare $(ALIGN_SRC) $$flags >$(ALIGN_DIR)/empty 2>/dev/null || status=$$?; test $$status = 2; test ! -s $(ALIGN_DIR)/empty; \
	done
