# Exercise independent clients and broker inside an isolated namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
BROKER ?= /usr/sbin/mosquitto
D := build/differential
.PHONY: offline live verify

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/mqtt5-live.XXXXXXXX")
	echo "$$dir"
	timeout 25 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	# Keep the only user mapped into this namespace.
	{ cat tests/mqtt/loopback.conf; echo 'user root'; } >"$$dir/loopback.conf"
	stdbuf -oL $(BROKER) -c "$$dir/loopback.conf" >"$$dir/broker.log" 2>&1 &
	peer=$$!
	build/capture/capture --loopback 19883 256 6 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	subscriber=''
	cleanup() { kill "$$peer" "$$monitor" "$$subscriber" 2>/dev/null || :; wait "$$peer" || :; wait "$$monitor" || :; wait "$$subscriber" 2>/dev/null || :; }
	trap cleanup EXIT
	sleep .5
	kill -0 "$$peer" || { cat "$$dir/broker.log"; exit 1; }
	mosquitto_sub -V mqttv5 -h 127.0.0.1 -p 19883 -i Sink5 -q 2 -t local/data -C 1 -W 5 -N -D connect topic-alias-maximum 8 -D subscribe subscription-identifier 7 >"$$dir/received" &
	subscriber=$$!
	for attempt in {1..100}; do grep -q 'Sending SUBACK to Sink5' "$$dir/broker.log" && break; sleep .02; done
	grep -q 'Sending SUBACK to Sink5' "$$dir/broker.log"
	mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 19883 -i Source5 -q 2 -t local/data -m 'sample' \
	  -D connect session-expiry-interval 60 -D publish message-expiry-interval 120 -D publish topic-alias 1 \
	  -D publish user-property key test-value -D publish payload-format-indicator 1
	wait "$$subscriber"
	subscriber=''
	cmp "$$dir/received" <(printf sample)
	# One explicit alias mapping and one publish with an absent topic.
	exec 3<>/dev/tcp/127.0.0.1/19883
	printf '\x10\x12\0\4MQTT\5\2\0\x3c\0\0\5Alias' >&3
	sleep .1
	printf '\x30\x13\0\x0alocal/five\3\x23\0\1one' >&3
	printf '\x30\x09\0\0\3\x23\0\1two' >&3
	printf '\xe0\0' >&3
	timeout .3 cat <&3 >"$$dir/reply" || test $$? = 124
	exec 3>&-
	grep -a -q 'Received PUBLISH from Alias' "$$dir/broker.log"
	mosquitto_pub -V mqttv311 -h 127.0.0.1 -p 19883 -i Legacy -t local/old -m 'legacy'
	wait "$$monitor"
	jq -e '.written>0 and .written<256 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/mqtt5-peer.mk verify DIR="$$dir"
	$(MAKE) -s -f tests/differential/mqtt-exchanges.mk verify PROFILE=mqtt5 PEER="$$dir/peer.pcap" DIR="$$dir"

offline:
	mkdir -p $(D)/mqtt5
	gzip -dc tests/differential/mqtt5-peer.pcap.gz >$(D)/mqtt5/peer.pcap
	$(MAKE) -s -f tests/differential/mqtt5-peer.mk verify DIR=$(D)/mqtt5

verify:
	ulimit -s 6144
	dir="$(DIR)"
	peer="$$dir/peer.pcap"
	inspect=(timeout 10 $(INSPECT) "$$peer")
	events=("$${inspect[@]}" --decode mqtt5 19883)
	reader=(timeout 10 $(TSHARK) -n -r "$$peer" -d tcp.port==19883,mqtt)
	# The last stream is deliberately MQTT 3.1.1. A TCP segment can carry
	# several controls, including the two consecutive alias publications.
	"$${reader[@]}" -Y 'mqtt.msgtype && tcp.stream < 3' -T fields \
	  -e frame.number -e tcp.stream -e mqtt.msgtype -e mqtt.len -e mqtt.property_len \
	  -e mqtt.property.topic_alias -e mqtt.topic_len -e mqtt.topic >"$$dir/controls"
	awk -F '\t' 'BEGIN { OFS="\t" } {
	  count=split($$3,kind,",")
	  split($$4,size,",")
	  split($$5,properties,",")
	  split($$6,alias,",")
	  split($$7,lengths,",")
	  split($$8,topics,",")
	  for(control=1; control<=count; control++)
	    print $$1,$$2,kind[control],size[control],properties[control],alias[control],lengths[control],topics[control]
	}' "$$dir/controls" >"$$dir/reference"
	"$${events[@]}" --tsv tcp.stream,mqtt.msgtype,mqtt.len,mqtt.property_len,mqtt.property.topic_alias,mqtt.topic_len,mqtt.topic |
	  tail -n+2 | diff -u "$$dir/reference" -
	"$${events[@]}" >"$$dir/rows"
	if grep -Eq 'test-value|local/|Source5|Sink5|sample' "$$dir/rows"; then exit 1; fi
	jq -es '
	  map(select(.["mqtt.ver"]==5))|length==3
	' "$$dir/rows"
	jq -es '
	  .[-1].kind=="mqtt5_summary" and .[-1].controls==21 and .[-1].completed_exchanges==6 and
	  .[-1].publishes==4 and .[-1].payload_bytes==18 and .[-1].topic_alias_limits==0 and
	  .[-1].unsupported==1 and .[-1].unpaired==1 and
	  any(.[]; .["mqtt.property.session_expiry_interval"]==60) and
	  any(.[]; .["mqtt.property.payload_format_indicator"]==1 and .["mqtt.property.message_expiry_interval"]==120 and .["mqtt.property_count"]==4) and
	  any(.[]; .["mqtt.property.subscription_identifier"]==7 and .["mqtt.msgtype"]==3)
	' "$$dir/rows"
	"$${events[@]}" --latency --by mqtt.msgtype | jq -es '
	  [ .[] | select(.kind=="latency_group") | [(.value|tonumber),.samples] ] | sort == [[2,3],[7,2],[9,1]]
	'
	"$${events[@]}" --where 'mqtt.topic="local/five" && mqtt.topic_len=0 && mqtt.property.topic_alias=1' |
	  jq -es --slurpfile all "$$dir/rows" '
	    length==2 and .[0]["mqtt.topic_alias_in"]==([$$all[] | select(.["tcp.stream"]==2 and .["mqtt.topic_len"]==10)][0].packet)
	  '
	"$${inspect[@]}" --decode mqtt 19883 | jq -es '.[-1].controls==4 and .[-1].connects==1 and .[-1].unsupported==3'
	status=0
	"$${inspect[@]}" --decode mqtt 19883 --where mqtt.property.topic_alias >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	test "$$status" = 2
	test ! -s "$$dir/rejected"
	"$${inspect[@]}" --follow 1 --mqtt5 | jq -c 'select(.kind=="mqtt5")' >"$$dir/bounded"
	"$${inspect[@]}" --follow 1 --full --mqtt5 | jq -c 'select(.kind=="mqtt5")' | cmp - "$$dir/bounded"
	jq -es 'length==9 and any(.[]; .type==3 and .["mqtt.property.subscription_identifier"]==7 and .message_length==6)' "$$dir/bounded"
	"$${inspect[@]}" --follow 1 --large --decode mqtt5 |
	  jq -c 'select(.kind=="mqtt5_control")' | cmp - <(jq -c 'select(.["tcp.stream"]==0)' "$$dir/rows")

	# Change only the alias on the second PUBLISH. An unknown alias must
	# have no topic, even though the sender just established another alias.
	cp "$$peer" "$$dir/unknown"
	offset=$$(od -An -tx1 -v "$$peer" | tr -d ' \n' | awk '{print (index($$0,"300900000323000174776f")-1)/2}')
	test "$$offset" -gt 0
	printf '\002' | dd of="$$dir/unknown" bs=1 seek=$$((offset+7)) conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/unknown" --decode mqtt5 19883 --where 'mqtt.unknown_topic_alias && !mqtt.topic' |
	  jq -es 'length==2 and .[0]["mqtt.property.topic_alias"]==2 and .[0]["mqtt.topic_len"]==0 and (.[0]|has("mqtt.topic_alias_in")|not)'

	# Compare explicit publication exports with TShark, including the
	# resolved second topic. Neither property strings nor topic names
	# should appear in the metadata-only catalog.
	"$${reader[@]}" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e frame.number >"$$dir/openings"
	mapfile -t openings <"$$dir/openings"
	test "$${#openings[@]}" = 4
	for stream in 0 1 2; do
	    publish=("$${inspect[@]}" --follow "$${openings[stream]}" --mqtt5)
	    "$${publish[@]}" --messages >"$$dir/publications"
	    if grep -Eq 'local/|sample|test-value' "$$dir/publications"; then exit 1; fi
	    "$${reader[@]}" -Y "tcp.stream==$$stream && mqtt.msgtype==3" -T fields -e frame.number -e mqtt.topic -e mqtt.msg |
	      awk -F '\t' 'BEGIN { OFS="\t" } {
	        count=split($$2,topics,",")
	        gsub(/:/,"",$$3)
	        split($$3,bodies,",")
	        for(message=1;message<=count;message++) print $$1,topics[message],bodies[message]
	      }' >"$$dir/expected"
	    : >"$$dir/export"
	    while read -r number packet; do
	        printf '%s\t' "$$packet" >>"$$dir/export"
	        "$${publish[@]}" --topic "$$number" >>"$$dir/export"
	        printf '\t' >>"$$dir/export"
	        "$${publish[@]}" --message "$$number" | od -An -tx1 -v | tr -d ' \n' >>"$$dir/export"
	        printf '\n' >>"$$dir/export"
	    done < <(jq -r '[.number,.end_packet]|@tsv' "$$dir/publications")
	    diff -u "$$dir/expected" "$$dir/export"
	done
	jq -es 'length==2 and all(.[]; .kind=="mqtt5_message" and .topic_alias==1 and .topic_length==10)
	  and .[1].topic_from_message==1 and .[0].topic_offset==.[1].topic_offset and .[0].message_offset<.[1].message_offset' "$$dir/publications"
	# The error is in publication 2. Even the earlier bytes must be withheld.
	for option in '--messages' '--topic 1' '--message 1'; do
	    status=0
	    timeout 10 $(INSPECT) "$$dir/unknown" --follow "$${openings[2]}" --mqtt5 $$option >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	    test "$$status" = 20
	    test ! -s "$$dir/rejected"
	done
	status=0
	"$${inspect[@]}" --follow "$${openings[3]}" --mqtt5 --messages >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	test "$$status" = 20
	test ! -s "$$dir/rejected"
