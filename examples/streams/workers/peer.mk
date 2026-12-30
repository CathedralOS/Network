# Replay checks wire data only. The live path also requires the two
# application results, service cleanup, supervisor and Linux logs.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: replay verify

define check_mixed
	case "$$family" in
	    4) guest=10.0.2.15; peer=10.0.2.2;;
	    6) guest=2001:db8:1::15; peer=2001:db8:1::2;;
	    *) exit 1;;
	esac
	inspect() { timeout 15 "$$tool" "$$capture" "$$@" </dev/null; }
	to_peer="ipv$$family.src==$$guest && ipv$$family.dst==$$peer"
	to_guest="ipv$$family.src==$$peer && ipv$$family.dst==$$guest"
	inspect --tsv frame.number --where \
	    "tcp && !(($$to_peer && tcp.src_port=41910 && tcp.dst_port=18184) || ($$to_guest && tcp.src_port=18184 && tcp.dst_port=41910))" >"$$out.other"
	test "$$(wc -l <"$$out.other")" = 1
	inspect --tsv frame.number --where \
	    "udp && !udp.port=67 && !(($$to_peer && (udp.src_port=41931 || udp.src_port=41674)) || ($$to_guest && (udp.src_port=18191 || udp.src_port=53)))" >"$$out.foreign"
	test "$$(wc -l <"$$out.foreign")" = 1
	inspect --tsv udp.src_port,udp.dst_port,udp.length,udp.checksum_status,udp.payload --where 'udp && !udp.port=67' >"$$out.udp"
	awk -F '\t' -v profile="$$profile" '
	    function message(source,destination,hex) {
	        if ($$2!=source || $$3!=destination || ("x" $$6)!=("x" hex)) bad=1
	    }
	    NR==1 {next}
	    $$5!=2 || $$4!=8+length($$6)/2 {bad=1}
	    NR==2 {if ($$2!=41674 || $$3!=53) bad=1; next}
	    NR==3 {if ($$2!=53 || $$3!=41674) bad=1; next}
	    {
	        step++
	        if (step==1) {message(41931,18191,"6869"); first=$$1}
	        if (step==2) message(18191,41931,"580a")
	        if (step==3) message(41931,18191,"3f")
	        if (step==4) message(18191,41931,"3031323334353637383930313233343536373839303132333435363738393031323334")
	        if (step==5) message(41931,18191,"3f")
	        if (step==6) message(18191,41931,"68656c6c6f")
	        if (step==7) message(41931,18191,"6f6b")
	    }
	    END {
	        if (bad || step!=(profile=="cancel" ? 1 : 7)) exit 1
	        print first
	    }
	' "$$out.udp" >"$$out.hi"
	inspect --tsv tcp.src_port,tcp.dst_port,tcp.flags,tcp.checksum_status,tcp.payload --where tcp >"$$out.tcp"
	awk -F '\t' -v hello="$$(cat "$$out.hi")" -v profile="$$profile" '
	    NR==1 {next}
	    $$5!=2 || int($$4/4)%2 {bad=1}
	    $$4==2 {syn=$$1; opens++}
	    $$2==41910 && length($$6)>0 && !request {request=$$1}
	    $$2==41910 && $$4%2 {guest_fin=$$1}
	    $$2==18184 && length($$6)>0 {response=$$1}
	    $$2==18184 && $$4%2 {peer_fin=$$1}
	    END {
	        if (bad || opens!=1 || request<=syn || !guest_fin || !peer_fin) exit 1
	        if (profile=="cancel" && response<=hello) exit 1
	        print syn,request,guest_fin,peer_fin
	    }
	' "$$out.tcp" >"$$out.frames"
	connection=$$(cut -d' ' -f1 "$$out.frames")
	inspect --follow "$$connection" --raw-a >"$$out.get"
	printf 'GET /asset HTTP/1.1\r\nHost: omega.invalid:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' | cmp - "$$out.get"
	inspect --follow "$$connection" --object 1 >"$$out.asset"
	printf 'resource%.0s' {1..1024} | cmp - "$$out.asset"
	echo "PASS: IPv$$family $$profile UDP at $$(cat "$$out.hi"), TCP SYN, request and both FINs at $$(cat "$$out.frames")"
endef

verify:
	@for marker in 'Network supervisor has no device' 'Chat Bob has no device' \
	    'Network supervisor denied all eight moved endpoints' \
	    'Network reader has no device' 'Network separate reader verified 8192 bytes' \
	    'Network UDP and HTTP grants released after one orderly TCP close' \
	    'Network three children reclaimed' 'Cathedral kernel: initial program stopped: Returned(0)'; do
	    grep -aFq "$$marker" streams.log
	done
	case "$$WORKERS" in
	    both)
	        grep -aFq 'Chat Bob received hello, held unsent draft' streams.log
	        grep -aFq 'Chat Bob rejected control suffix and 35-byte line' streams.log
	        grep -Fxq 'Linux Chat peer matched the full conversation' streams/peer.log;;
	    cancel)
	        grep -aFq 'Network cancelled pending Chat read and denied retired handle while TCP active' streams.log
	        awk '/Network HTTP bytes and Chat timeouts before cancellation/ {if ($$9+0>=3072 && $$9+0<8192 && $$10+0>0) pass++} END {exit pass!=1}' streams.log
	        if grep -aFq 'Chat Bob received hello' streams.log; then exit 1; fi
	        grep -Fxq 'Linux Chat peer received hi and withheld its answer' streams/peer.log;;
	    *) exit 1;;
	esac
	echo '41910|1|GET /asset HTTP/1.1|omega.invalid:18184|200|8192|identity|close' | cmp - streams/access.log
	family="$$IP_VERSION"
	profile="$$WORKERS"
	tool="$$NETWORK/build/inspect/inspect"
	capture=streams.pcap
	out=streams/mixed
	$(check_mixed)
	timeout 15 tshark -r "$$capture" -o udp.check_checksum:TRUE -Y 'udp && !(udp.port == 67)' \
	    -Tfields -e frame.number -e udp.srcport -e udp.dstport -e udp.length -e udp.checksum.status -e udp.payload </dev/null |
	    awk -F '\t' 'BEGIN {OFS="\t"} $$5!=1 {exit 1} {print $$1,$$2,$$3,$$4,2,$$6}' >streams/tshark.udp
	tail -n +2 "$$out.udp" | cmp - streams/tshark.udp
	timeout 15 tshark -r "$$capture" -o tcp.check_checksum:TRUE -Y tcp \
	    -Tfields -e frame.number -e tcp.srcport -e tcp.dstport -e tcp.checksum.status -e tcp.payload </dev/null |
	    awk -F '\t' 'BEGIN {OFS="\t"} $$4!=1 {exit 1} {print $$1,$$2,$$3,2,$$5}' >streams/tshark.tcp
	tail -n +2 "$$out.tcp" | cut -f1-3,5-6 | cmp - streams/tshark.tcp
	echo 'PASS: two independent workers, exactly one asset and all control outcomes'

replay:
	@tool=build/inspect/inspect
	for family in 4 6; do
	    for profile in both cancel; do
	        capture="examples/streams/workers/$$profile-$$family.pcap"
	        out="build/workers-$$profile-$$family"
	        $(check_mixed)
	    done
	done
