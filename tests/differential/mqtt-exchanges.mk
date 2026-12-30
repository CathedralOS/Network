# Compare capture bytes with editcap using the independent peer's packet IDs.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D ?= build/differential
.PHONY: check verify

check:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/mqtt-exchanges.XXXXXXXX)
	for profile in mqtt mqtt5; do
	    gzip -dc tests/differential/$$profile-peer.pcap.gz >"$$dir/$$profile"
	    $(MAKE) -s -f tests/differential/mqtt-exchanges.mk verify PROFILE="$$profile" PEER="$$dir/$$profile" DIR="$$dir"
	done
	ulimit -s 4096
	src=tests/differential/mqtt.pcap
	reject() {
	    local wanted=$$1; shift
	    local status=0
	    timeout 10 $(INSPECT) "$$@" >"$$dir/rejected" 2>"$$dir/diagnostic" || status=$$?
	    test "$$status" = "$$wanted" && test ! -s "$$dir/rejected" || { cat "$$dir/diagnostic"; exit 1; }
	    if test "$$wanted" = 22; then grep -q 'MQTT exchange' "$$dir/diagnostic"; fi
	}
	pick() {
	    local expression=$$1; shift
	    timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/expected" "$$@"
	    timeout 10 $(INSPECT) "$$src" --decode mqtt 19883 --capture-exchanges --where "$$expression" | cmp - "$$dir/expected"
	}
	# ID 1 and ID 2 are each in flight in both directions at once.
	pick 'mqtt.msgtype=4 && mqtt.client=true' 13 14
	pick 'mqtt.msgtype=4 && mqtt.client=false' 12 15
	pick 'mqtt.msgtype=5 && mqtt.client=true' 19 20 23 25
	pick 'mqtt.msgtype=6 && mqtt.client=true' 16 17 18 21
	pick 'mqtt.msgtype=6' 16-21 23 25
	pick 'mqtt.msgtype in {2,9,12,10}' 4 6 8 9 27 29 30 31
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/all" 4 6 8 9 12-21 23 25 27 29 30 31
	timeout 10 $(INSPECT) "$$src" --decode mqtt 19883 --capture-exchanges | cmp - "$$dir/all"
	timeout 10 $(INSPECT) "$$src" --decode mqtt 19883 --capture-exchanges --where 'mqtt.msgid=325' | cmp - <(head -c24 "$$src")
	reject 22 "$$src" --decode mqtt 19883 --capture-exchanges --where 'mqtt.qos=0'
	reject 22 "$$src" --decode mqtt 19883 --capture-exchanges --where 'mqtt.msgtype=14'
	reject 2 "$$src" --decode tls 19883 --capture-exchanges
	reject 2 "$$src" --follow 1 --large --decode mqtt --capture-exchanges
	timeout 10 $(EDITCAP) -F pcap -r "$$src" "$$dir/short" 1-21
	reject 22 "$$dir/short" --decode mqtt 19883 --capture-exchanges --where 'mqtt.msgtype=5'
	original="$$src"; src="$$dir/short"
	pick 'mqtt.msgtype=7' 16 17 18 21

	# Give packet 12 two distinct publications. Its second ID remains
	# pending. Selecting only the first keeps the whole shared segment.
	cp "$$original" "$$dir/coalesced"; src="$$dir/coalesced"
	printf '\062\005\000\001a\000\001\062\012\000\001b\000\011abcde' | dd of="$$src" bs=1 seek=1102 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -r "$$src" -d tcp.port==19883,mqtt -Y 'frame.number==12' -T fields -e mqtt.msgid | cmp - <(echo 1,9)
	pick 'mqtt.topic=a' 12 15
	reject 22 "$$src" --decode mqtt 19883 --capture-exchanges --where 'mqtt.topic=b'
	printf '\072' | dd of="$$src" bs=1 seek=1102 conv=notrunc status=none
	reject 22 "$$src" --decode mqtt 19883 --capture-exchanges --where 'frame.number=15'
	pick 'frame.number=14' 13 14

	# End the publisher exchange at a negative MQTT 5 PUBREC. Cut at
	# packet 18 and extend its captured, original, IP and control lengths.
	head -c 1691 "$$dir/mqtt5" >"$$dir/refused"
	for offset in 1613 1617; do printf '\107' | dd of="$$dir/refused" bs=1 seek=$$offset conv=notrunc status=none; done
	printf '\071' | dd of="$$dir/refused" bs=1 seek=1638 conv=notrunc status=none
	printf '\003' | dd of="$$dir/refused" bs=1 seek=1688 conv=notrunc status=none
	printf '\200' >>"$$dir/refused"
	timeout 10 $(TSHARK) -n -r "$$dir/refused" -d tcp.port==19883,mqtt -Y 'mqtt.pubrec.reason_code==128' -T fields -e frame.number | cmp - <(echo 18)
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/refused" "$$dir/expected" 17 18
	timeout 10 $(INSPECT) "$$dir/refused" --decode mqtt5 19883 --capture-exchanges --where 'mqtt.msgtype=5 && mqtt.complete=true' | cmp - "$$dir/expected"

# Use both the small MQTT 5 capture and the large MQTT 3.1.1 PUBLISH
# segmented across several packets. The broker forwards to another TCP
# connection, so the same ID is active on two different streams.
verify:
	ulimit -s 4096
	dir="$(DIR)"
	for stream in 0 1; do
	    timeout 15 $(TSHARK) -n -2 -r "$(PEER)" -d tcp.port==19883,mqtt -Y "tcp.stream==$$stream && mqtt.msgtype>=3 && mqtt.msgtype<=7" \
	        -T fields -e frame.number -e tcp.segment -e mqtt.msgtype -e mqtt.msgid >"$$dir/stages"
	    cut -f3,4 "$$dir/stages" | cmp - <(printf '3\t1\n5\t1\n6\t1\n7\t1\n')
	    awk -F '\t' '{print $$1; count=split($$2,parts,",");for(part=1;part<=count;part++) print parts[part]}' "$$dir/stages" | sort -nu >"$$dir/segments"
	    if test "$(PROFILE)" = mqtt; then test $$(wc -l <"$$dir/segments") -gt 4; fi
	    timeout 10 $(EDITCAP) -F pcap -r "$(PEER)" "$$dir/expected" $$(cat "$$dir/segments")
	    for kind in 3 5 6 7; do
	        timeout 15 $(INSPECT) "$(PEER)" --decode $(PROFILE) 19883 --capture-exchanges \
	          --where "tcp.stream=$$stream && mqtt.msgtype=$$kind" | cmp - "$$dir/expected"
	    done
	done
