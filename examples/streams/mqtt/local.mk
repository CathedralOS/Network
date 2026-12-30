# The bootstrap lookup still goes to dnsmasq. Verify the independent
# multicast question and its unicast response before inspecting TCP.
define check_mdns
	case "$$family" in
	    4) group=224.0.0.251; mac=01:00:5e:00:00:fb; hops=ipv4.ttl; kind=1; code=0001
	       record=00040a000202; host=10.0.2.2; other=10.0.2.9;;
	    6) group=ff02::fb; mac=33:33:00:00:00:fb; hops=ipv6.hop_limit; kind=28; code=001c
	       record=001020010db8000100000000000000000002; host=2001:db8:1::2; other=2001:db8:1::9;;
	    *) exit 1;;
	esac
	if test "$$mode" = alternate; then host="$$other"; record="$${record%2}9"; fi
	lan="eth.src==52:55:0a:00:02:02 && ipv$$family.src==$$peer"
	client="eth.src==52:54:00:12:34:56 && ipv$$family.src==$$guest"
	link="eth.dst==$$mac && ipv$$family.dst==$$group"
	announce="$$lan && $$link && udp.src_port=5353 && udp.dst_port=5353"
	request="$$client && $$link && udp.src_port=41950 && udp.dst_port=5353"
	response="$$lan && eth.dst==52:54:00:12:34:56 && ipv$$family.dst==$$guest && udp.src_port=5353 && udp.dst_port=41950"
	# Compare the complete datagram set with these disjoint directions.
	frames() {
	    timeout 10 "$$inspect" "$$capture" --tsv frame.number --where "$$1" </dev/null | tail -n+2 | cut -f1
	}
	test "$$(wc -l <"$$summary.dns")" = 3
	valid="$$hops=255 && udp.checksum_status=2"
	frames "$$valid && $$request" >"$$summary.question"
	frames "$$valid && $$response" >"$$summary.answer"
	frames 'udp && !(udp.port=67)' >"$$summary.udp"
	{ tail -n+2 "$$summary.dns" | cut -f1; cat "$$summary.question" "$$summary.answer"; frames "$$valid && $$announce"; } | sort -n | cmp - "$$summary.udp"
	timeout 10 "$$inspect" "$$capture" --tsv udp.src_port,udp.dst_port,dns.id,dns.qtype,dns.answer.ttl,udp.payload \
	    --where 'udp.port=41950 && dns.qname=fixture.local' </dev/null >"$$summary.mdns"
	suffix="0766697874757265056c6f63616c00$${code}0001"
	printf '41950\t5353\t18177\t%s\t\t470100000001000000000000%s\n5353\t41950\t18177\t%s\t10\t470184000001000100000000%sc00c%s00010000000a%s\n' \
	    "$$kind" "$$suffix" "$$kind" "$$suffix" "$$code" "$$record" | cmp - <(tail -n+2 "$$summary.mdns" | cut -f2-)
	query=$$(awk 'NR==2 {print $$1}' "$$summary.mdns")
	answer=$$(awk 'NR==3 {print $$1}' "$$summary.mdns")
	test "$$(cat "$$summary.question")" = "$$query"
	test "$$(cat "$$summary.answer")" = "$$answer"
	test "$$query" -gt "$$(tail -n1 "$$summary.dns"|cut -f1)"
	test "$$answer" -gt "$$query"
	if test "$$mode" = approved; then
	    test "$$(awk 'NR==2 {print $$1}' "$$summary")" -gt "$$answer"
	else test "$$(wc -l <"$$summary")" = 1
	fi
	echo "PASS: IPv$$family local $$mode question $$query answer $$answer"
endef

define verify_mdns
	grep -Fq 'Static host name "fixture.local" successfully established.' streams/avahi.log
	timeout 10 tshark -nr "$$capture" -Y 'udp.port==41950' -o udp.check_checksum:TRUE \
	    -Tfields -e frame.number -e dns.id -e dns.qry.name -e dns.qry.type -e dns.resp.ttl -e dns.a -e dns.aaaa -e udp.checksum.status \
	    </dev/null | awk -F '\t' '{print $$1,$$2,$$3,$$4,$$5 $$6 $$7,$$8}' >streams/mdns.reference
	printf '%s 0x4701 fixture.local %s  1\n%s 0x4701 fixture.local %s 10%s 1\n' \
	    "$$query" "$$kind" "$$answer" "$$kind" "$$host" | cmp - streams/mdns.reference
	if test "$$mode" = approved; then
	    grep -aFq 'Network mDNS matched fixture.local and pinned peer' streams.log
	else
	    grep -aFq 'Network mDNS refused reply before grants' streams.log
	    grep -aFq 'Network MQTT neither stream granted' streams.log
	    test "$$(grep -acF 'Network MQTT application could not open stream' streams.log)" = 2
	    grep -aFq 'Cathedral kernel: initial program stopped: Returned(37)' streams.log
	    if grep -aFq 'Network MQTT stream grants ready' streams.log || grep -Eq 'omega-held|omega-active' streams/broker.log; then exit 1; fi
	    test -f streams/reply
	    test ! -s streams/reply
	    timeout 10 tshark -nr "$$capture" -Y tcp -Tfields -e frame.number </dev/null >streams/denied
	    test ! -s streams/denied
	    echo 'PASS: neither MQTT client opened a socket'
	fi
endef
