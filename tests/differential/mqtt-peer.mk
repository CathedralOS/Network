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
	export dir=$$(mktemp -d "$$PWD/$(D)/mqtt-live.XXXXXXXX")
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
	{ printf 'test\000\377'; head -c 131072 /dev/zero; printf 'end'; } >"$$dir/data"
	printf 'local/\302\265' >"$$dir/topic"
	mosquitto_sub -V mqttv311 -h 127.0.0.1 -p 19883 -i Sink -q 2 -t "$$(cat "$$dir/topic")" -C 1 -W 5 -N >"$$dir/received" &
	subscriber=$$!
	for attempt in {1..100}; do grep -q 'Sending SUBACK to Sink' "$$dir/broker.log" && break; sleep .02; done
	grep -q 'Sending SUBACK to Sink' "$$dir/broker.log"
	mosquitto_pub -V mqttv311 -h 127.0.0.1 -p 19883 -i Source -q 2 -r -t "$$(cat "$$dir/topic")" -f "$$dir/data"
	wait "$$subscriber"
	subscriber=''
	cmp "$$dir/received" "$$dir/data"
	mosquitto_pub -V mqttv311 -h 127.0.0.1 -p 19883 -i Clear -q 1 -r -t "$$(cat "$$dir/topic")" -n
	mosquitto_pub -V mqttv5 -h 127.0.0.1 -p 19883 -i Other -q 1 -t other -m unsupported
	wait "$$monitor"
	jq -e '.written>0 and .written<256 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/mqtt-peer.mk verify DIR="$$dir"
	$(MAKE) -s -f tests/differential/mqtt-exchanges.mk verify PROFILE=mqtt PEER="$$dir/peer.pcap" DIR="$$dir"
	$(MAKE) -s -f tests/differential/mqtt-pairs.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

verify:
	ulimit -s 6144
	dir="$(DIR)"
	{ printf 'test\000\377'; head -c 131072 /dev/zero; printf 'end'; } >"$$dir/expected"
	printf 'local/\302\265' >"$$dir/expected-topic"
	reader=(timeout 15 $(TSHARK) -n -2 -r "$$dir/peer.pcap" -d tcp.port==19883,mqtt)
	"$${reader[@]}" -Y 'tcp.flags.syn==1 && tcp.flags.ack==0' -T fields -e frame.number >"$$dir/starts"
	mapfile -t starts <"$$dir/starts"
	test "$${#starts[@]}" == 4
	for stream in 0 1; do
	  first="$${starts[stream]}"
	  decode=(timeout 15 $(INSPECT) "$$dir/peer.pcap" --follow "$$first" --mqtt)
	  "$${decode[@]}" --messages >"$$dir/rows"
	  jq -es --argjson stream "$$stream" '.[0] as $$row | length==1 and
	    $$row.kind=="mqtt_message" and $$row.number==1 and $$row.qos==2 and
	    $$row.id==1 and $$row.length==131081 and $$row.topic_length==8 and
	    $$row.flags==(4+$$stream) and $$row.message_offset+$$row.length==$$row.offset+$$row.wire_length and
	    $$row.from==(["b","a"][$$stream])' "$$dir/rows"
	  "$${reader[@]}" -Y "tcp.stream==$$stream && mqtt.msgtype==3" -T fields -e tcp.segment -e frame.number -e mqtt.topic -e mqtt.msg >"$$dir/reference"
	  awk -F '\t' '{ if(split($$1, frames, ",")<2) exit 1; print frames[1],$$2 }' "$$dir/reference" |
	    cmp - <(jq -r '[.start_packet,.end_packet]|join(" ")' "$$dir/rows")
	  "$${decode[@]}" --topic 1 >"$$dir/selected-topic"
	  "$${decode[@]}" --message 1 >"$$dir/selected"
	  cmp "$$dir/selected-topic" "$$dir/expected-topic"
	  cmp "$$dir/selected" "$$dir/expected"
	  cut -f3 "$$dir/reference" | tr -d '\n' | cmp - "$$dir/selected-topic"
	  cut -f4 "$$dir/reference" | tr -d ':\n' | cmp - <(od -An -tx1 -v "$$dir/selected" | tr -d ' \n')
	done
	clear=(timeout 10 $(INSPECT) "$$dir/peer.pcap" --follow "$${starts[2]}" --mqtt)
	"$${clear[@]}" --messages | jq -es 'length==1 and .[0].length==0 and .[0].flags==3'
	"$${clear[@]}" --message 1 >"$$dir/empty"
	test ! -s "$$dir/empty"
	"$${clear[@]}" --topic 1 | cmp - "$$dir/expected-topic"
	for option in '--messages' '--message 1' '--topic 1'; do
	  status=0
	  timeout 10 $(INSPECT) "$$dir/peer.pcap" --follow "$${starts[3]}" --mqtt $$option >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	  test $$status = 20
	  test ! -s "$$dir/rejected"
	done

offline:
	ulimit -s 6144
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/mqtt-peer.XXXXXXXX)
	gzip -dc tests/differential/mqtt-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/mqtt-peer.mk verify DIR="$$dir"
	src=tests/differential/mqtt.pcap
	decode=(timeout 10 $(INSPECT) "$$src" --follow 1 --mqtt)
	"$${decode[@]}" --messages >"$$dir/messages"
	jq -es 'length==6 and map(.number)==[1,2,3,4,5,6] and map(.from)==["a","a","a","b","b","b"] and all(.[]; .topic_length==10 and .start_packet==.end_packet)' "$$dir/messages"
	if grep -Eq 'local/data|zero|one|two' "$$dir/messages"; then exit 1; fi
	: >"$$dir/observed"
	while read -r number; do
	  jq -r --argjson number "$$number" 'select(.number==$$number)|[.start_packet,.qos,(.id//"")]|@tsv' "$$dir/messages" | tr -d '\n' >>"$$dir/observed"
	  printf '\t' >>"$$dir/observed"
	  "$${decode[@]}" --topic "$$number" >>"$$dir/observed"
	  printf '\t' >>"$$dir/observed"
	  "$${decode[@]}" --message "$$number" | od -An -tx1 -v | tr -d ' \n' >>"$$dir/observed"
	  printf '\n' >>"$$dir/observed"
	done < <(jq -r .number "$$dir/messages")
	timeout 10 $(TSHARK) -n -2 -r "$$src" -d tcp.port==19883,mqtt -Y 'mqtt.msgtype==3' -T fields -e frame.number -e mqtt.qos -e mqtt.msgid -e mqtt.topic -e mqtt.msg |
	  tr -d ':' | cmp - <(sort -n "$$dir/observed")
	$(EDITCAP) "$$src" "$$dir/gap" 19
	reject() {
	  expected=$$1; shift
	  status=0
	  timeout 10 $(INSPECT) "$$@" >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	  test $$status = "$$expected"
	  test ! -s "$$dir/rejected"
	}
	reject 9 "$$dir/gap" --follow 1 --mqtt --message 1
	reject 20 tests/differential/closed-ws.pcap --follow 1 --mqtt --messages
	reject 21 "$$src" --follow 1 --mqtt --topic 7
	reject 21 "$$src" --follow 1 --mqtt --message 7
	reject 2 "$$src" --follow 1 --mqtt --topic 0
	reject 2 "$$src" --follow 1 --mqtt --topic 1 --message 1
	reject 2 "$$src" --follow 1 --mqtt --topic
	reject 2 "$$src" --follow 1 --mqtt --objects
	reject 2 "$$src" --follow 1 --websocket --topic 1
