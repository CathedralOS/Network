# Replay the two guest byte streams without a live broker.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: verify replay replay-mdns
NETWORK ?= $(CURDIR)
APP := $(NETWORK)/examples/streams/mqtt
include $(APP)/../capture.mk
include $(APP)/local.mk

define inspect_mqtt
	inspect="$(NETWORK)/build/inspect/inspect"
	$(inspect_segments)
	if test "$$mode" = direct; then
	    timeout 10 "$$inspect" "$$capture" --tsv frame.number --where 'udp && !(udp.port=67)' </dev/null >"$$summary.udp"
	    cmp <(cut -f1 "$$summary.dns") <(cut -f1 "$$summary.udp")
	else
	    $(check_mdns)
	fi
endef

define check_mqtt
	awk -v family="$$family" -f "$(APP)/windows.awk" "$$summary.dns" "$$summary" >"$$summary.frames"
	read -r held zero active broker_fin guest_fin reset <"$$summary.frames"
	timeout 10 "$$inspect" "$$capture" --decode mqtt5 1883 --tsv tcp.stream,mqtt.client,mqtt.msgtype,mqtt.msgid,mqtt.qos,mqtt.msg_length,mqtt.len </dev/null >"$$summary.mqtt"
	awk -f "$(APP)/controls.awk" "$$summary.mqtt"
	export_message() {
	    timeout 10 "$$inspect" "$$capture" --follow "$$active" --mqtt5 "$$@" </dev/null
	}
	export_message --topic 1 >"$$summary.topic"
	printf fixture/reply | cmp - "$$summary.topic"
	export_message --topic 2 >"$$summary.topic"
	printf fixture/command | cmp - "$$summary.topic"
	export_message --message 1 >"$$summary.reply"
	export_message --message 2 >"$$summary.command"
	{ printf '\277'; head -c 254 /dev/zero; printf '\357'; } | cmp - "$$summary.reply"
	printf 'command\000%.0s' {1..32} | cmp - "$$summary.command"
	# Restrict exchange export to complete publications. The held
	# session intentionally contains only a partial retained PUBLISH.
	timeout 10 "$$inspect" "$$capture" --decode mqtt5 1883 --capture-exchanges --where 'tcp.stream=1 && mqtt.msgtype=3' </dev/null >"$$summary.qos.pcap"
	timeout 10 "$$inspect" "$$summary.qos.pcap" --tsv tcp.src_port,tcp.payload --where tcp </dev/null >"$$summary.qos"
	awk -F '\t' 'NR>1 {
	    if (($$2!=1883 && $$2!=41941) || !length($$3)) exit 1
	    data[$$2]=data[$$2] $$3
	} END {
	    if (data[1883]!~/359402000f666978747572652f636f6d6d616e64000100.*500200016202000170020001/) exit 1
	    if (data[41941]!~/349202000d666978747572652f7265706c79000100.*500200016202000170020001/) exit 1
	}' "$$summary.qos"
	echo "PASS: IPv$$family MQTT pressure and paired QoS 2 $$(cat "$$summary.frames")"
endef

# Exercise the evidence checks independently of packet decoding.
define reject_changes
	for change in credit reset prefix; do
	    awk -F '\t' -v change="$$change" 'BEGIN {OFS="\t"}
	        change=="credit" && $$2==41940 && $$7==0 {$$7=1}
	        change=="reset" && $$4==20 {next}
	        change=="prefix" && $$2==41940 && $$9=="c000" {$$9="d000"}
	        {print}' "$$summary" >"$$summary.changed"
	    if awk -v family="$$family" -f "$(APP)/windows.awk" "$$summary.dns" "$$summary.changed" >/dev/null; then
	        echo "accepted a changed $$change" >&2
	        exit 1
	    fi
	done
	for change in identifier release qos; do
	    awk -F '\t' -v change="$$change" 'BEGIN {OFS="\t"}
	        change=="identifier" && $$3==1 && $$4==5 {$$5=2}
	        change=="release" && $$3==0 && $$4==6 {next}
	        change=="qos" && $$3==1 && $$4==3 {$$6=1}
	        {print}' "$$summary.mqtt" >"$$summary.changed"
	    if awk -f "$(APP)/controls.awk" "$$summary.changed"; then
	        echo "accepted a changed $$change" >&2
	        exit 1
	    fi
	done
endef

replay:
	@mode=direct
	for family in 4 6; do
	    summary="build/guest-mqtt-$$family.tsv"
	    capture="build/guest-mqtt-$$family.pcap"
	    gzip -dc "$(APP)/exchange-$$family.pcap.gz" >"$$capture"
	    $(inspect_mqtt)
	    $(check_mqtt)
	    $(reject_changes)
	done

replay-mdns:
	@for family in 4 6; do
	    for mode in approved alternate; do
	        summary="build/guest-mdns-$$mode-$$family.tsv"
	        capture="build/guest-mdns-$$mode-$$family.pcap"
	        gzip -dc "$(APP)/$$mode-$$family.pcap.gz" >"$$capture"
	        $(inspect_mqtt)
	        if test "$$mode" = approved; then
	            $(check_mqtt)
	        fi
	    done
	done

verify:
	@family="$$IP_VERSION"
	capture=streams.pcap
	summary=streams/segments.tsv
	mode=direct
	if test "$${MDNS:-0}" = 1; then mode="$${MDNS_CASE:-approved}"; fi
	$(inspect_mqtt)
	if test "$$mode" != direct; then
	    $(verify_mdns)
	    if test "$$mode" = alternate; then exit 0; fi
	fi
	$(check_mqtt)
	$(verify_segments)
	# Compare every complete control. TShark groups controls that
	# completed in the same TCP segment into comma-separated lists.
	awk -F '\t' 'NR==1 {next} {sep=($$1==packet ? "," : "")
	    if (sep=="") {if (packet) print packet, flow, sender, kinds, sizes; packet=$$1; flow=$$2; sender=$$3; kinds=""; sizes=""}
	    kinds=kinds sep $$4; sizes=sizes sep $$8
	} END {if (packet) print packet, flow, sender, kinds, sizes}' "$$summary.mqtt" >streams/controls
	timeout 10 tshark -nr "$$capture" -Y mqtt -Tfields -e frame.number -e tcp.stream -e tcp.srcport -e mqtt.msgtype -e mqtt.len </dev/null |
	    awk -F '\t' '{print $$1,$$2,($$3==1883 ? 0 : 1),$$4,$$5}' | cmp - streams/controls
	cmp streams/reply "$$summary.reply"
	cmp streams/command "$$summary.command"
	test -f streams/live
	test ! -s streams/live
	test "$$(grep -c 'Received PUBLISH from omega-active' streams/broker.log)" = 1
	grep -F "Received PUBLISH from omega-active" streams/broker.log | grep -Fq "q2, r0, m1, 'fixture/reply', ... (256 bytes)"
	grep -Fq 'Sending PINGRESP to omega-held' streams/broker.log
	grep -Fq 'Received DISCONNECT from omega-active' streams/broker.log
	if grep -Eq 'Received PUBREC from omega-held|fixture/other' streams/broker.log; then exit 1; fi
	for marker in 'Network supervisor has no device' 'Network reader has no device' \
	    'Network MQTT stopped after 214 bytes with PING outstanding' 'Network MQTT forbidden topic unsent' \
	    'Network MQTT crossed QoS 2 with identifier one' 'Network MQTT active close while blocked window full' \
	    'Network MQTT active session complete' 'Network MQTT unconsumed PING expired' 'Network MQTT blocked session cancelled' \
	    'Network MQTT blocked stream reset' 'Network MQTT one clean flow and one cancellation released' \
	    'Cathedral network: verified' 'Cathedral kernel: initial program stopped: Returned(0)'; do
	    test "$$(grep -acF "$$marker" streams.log)" = 1
	done
	echo 'PASS: TShark, Mosquitto and both guest applications agree'
