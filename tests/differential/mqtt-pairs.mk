SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D := build/differential
.PHONY: check verify

check:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/mqtt-pairs.XXXXXXXX)
	gzip -dc tests/differential/mqtt-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/mqtt-pairs.mk verify DIR="$$dir"
	ulimit -s 4096
	src=tests/differential/mqtt.pcap
	decode=(timeout 10 $(INSPECT) "$$src" --decode mqtt 19883)
	"$${decode[@]}" --where 'mqtt.complete=true && mqtt.time>=0.04 && mqtt.step_time<0.0001' |
	  jq -es 'length==2 and .[0].packet==25 and .[0]["mqtt.request_in"]==19 and .[0]["mqtt.response_to"]==23 and .[-1].selected==1'
	"$${decode[@]}" --values mqtt.time_ticks --where 'mqtt.msgtype==7' |
	  jq -es 'map(select(.kind=="field_value") | .value) | sort == ["42","42241"]'
	timeout 10 $(INSPECT) "$$src" --follow 1 --large --decode mqtt --latency --by mqtt.msgtype --where 'mqtt.msgtype==7' |
	  jq -es '.[0].mean=="0.021141500" and .[0].low_packet==21 and .[0].high_packet==25 and .[-2].samples==2 and .[-2].field=="mqtt.time"'
	# The first client QoS 1 PUBLISH in packet 12 now carries DUP.
	# Broker publication 13 shares its ID but has a distinct origin.
	cp "$$src" "$$dir/duplicate"
	printf '\072' | dd of="$$dir/duplicate" bs=1 seek=1102 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -r "$$dir/duplicate" -d tcp.port==19883,mqtt -Y 'mqtt.dupflag==1' -T fields -e frame.number | cmp - <(echo 12)
	timeout 10 $(INSPECT) "$$dir/duplicate" --decode mqtt 19883 --where 'mqtt.ambiguous && !mqtt.time && !mqtt.response_to' |
	  jq -es 'map(.packet)==[12,15,null]'
	timeout 10 $(INSPECT) "$$dir/duplicate" --decode mqtt 19883 --tsv mqtt.response_to --where 'frame.number==14' | tail -n+2 | cmp - <(printf '14\t13\n')
	timeout 10 $(INSPECT) "$$dir/duplicate" --decode mqtt 19883 --latency --by mqtt.msgtype --where 'mqtt.msgtype=4' |
	  jq -es '.[0].samples==1 and .[0].missing==1 and .[-2].missing==1 and .[-2].samples==1'
	# Set packet 17's microsecond fraction to zero. Its PUBREC remains linked.
	cp "$$src" "$$dir/backward"
	printf '\000\000\000\000' | dd of="$$dir/backward" bs=1 seek=1499 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/backward" --decode mqtt 19883 --where 'mqtt.time_reversed && !mqtt.time' |
	  jq -es 'length==2 and .[0].packet==17 and .[0]["mqtt.response_to"]==16'
	$(EDITCAP) "$$src" "$$dir/gap" 12
	timeout 10 $(INSPECT) "$$dir/gap" --decode mqtt 19883 --where 'mqtt.history_lost && !mqtt.request_in' |
	  jq -es '.[0].packet==14 and .[-1].gap==1 and .[-1].selected==7'

	# Replace the start of the large client publication by 17 unacknowledged
	# QoS 1 publications and a length-adjusted QoS 0 suffix. TCP spans stay put.
	cp "$$dir/peer.pcap" "$$dir/full"
	{
	  for id in {1..17}; do printf '\062\005\000\001a\000'; printf '%b' "\\$$(printf '%03o' "$$id")"; done
	  printf '\060\236\377\007\000\001b'
	} | dd of="$$dir/full" bs=1 seek=1598 conv=notrunc status=none
	timeout 10 $(TSHARK) -n -2 -r "$$dir/full" -d tcp.port==19883,mqtt -Y 'frame.number==18' -T fields -e mqtt.msgid | cmp - <(seq -s, 1 17)
	status=0
	timeout 10 $(INSPECT) "$$dir/full" --decode mqtt 19883 --where mqtt.history_lost >"$$dir/rows" 2>"$$dir/error" || status=$$?
	test "$$status" = 4
	status=0
	timeout 10 $(INSPECT) "$$dir/full" --decode mqtt 19883 --capture-exchanges --where 'mqtt.msgtype=1' >"$$dir/rejected" 2>"$$dir/error" || status=$$?
	test "$$status" = 4
	test ! -s "$$dir/rejected"
	jq -es '.[0].packet==18 and .[0]["mqtt.msgid"]==17 and .[-1].history_limits==1 and .[-1].selected==4' "$$dir/rows"

verify:
	ulimit -s 4096
	dir="$(DIR)"
	columns=mqtt.number,mqtt.request_in,mqtt.request_number,mqtt.response_to,mqtt.response_to_number,mqtt.complete,mqtt.time_ticks,mqtt.step_time_ticks,mqtt.time,mqtt.step_time
	for src in tests/differential/mqtt.pcap "$$dir/peer.pcap"; do
	  # Exclude only the deliberately unsupported MQTT 5 session.
	  timeout 10 $(TSHARK) -n -2 -r "$$src" -d tcp.port==19883,mqtt -Y 'mqtt && tcp.stream<3' -T fields \
	    -e frame.number -e frame.time_epoch -e tcp.stream -e tcp.srcport -e mqtt.msgtype -e mqtt.msgid -e mqtt.qos >"$$dir/control"
	  awk -f tests/differential/mqtt-pairs.awk "$$dir/control" >"$$dir/pairs"
	  # Derive terminal control counts and mean request-to-final durations
	  # independently, retaining the reference packet type from TShark.
	  awk -F '\t' 'NR==FNR { types[$$1]=$$5; next } $$7 { kind=types[$$1]; totals[kind]+=$$8; samples[kind]++ }
	    END { for (kind in samples) printf "%d\t%d\t%.9f\n", kind, samples[kind], int(totals[kind]*1000/samples[kind])/1000000000 }' \
	    "$$dir/control" "$$dir/pairs" | sort >"$$dir/means"
	  timeout 10 $(INSPECT) "$$src" --decode mqtt 19883 --latency --by mqtt.msgtype |
	    jq -r 'select(.kind=="latency_group")|[.value,.samples,.mean[:11]]|@tsv' | sort | diff -u "$$dir/means" -
	  expected=12; if test "$$src" = "$$dir/peer.pcap"; then expected=11; fi
	  test $$(wc -l <"$$dir/pairs") = "$$expected"
	  timeout 10 $(INSPECT) "$$src" --decode mqtt 19883 --tsv "$$columns" --where mqtt.response_to | tail -n+2 | diff -u "$$dir/pairs" -
	  awk -F '\t' '$$3==0' "$$dir/control" | awk -f tests/differential/mqtt-pairs.awk >"$$dir/first"
	  timeout 10 $(INSPECT) "$$src" --follow 1 --large --decode mqtt --tsv "$$columns" --where mqtt.response_to | tail -n+2 | diff -u "$$dir/first" -
	done
