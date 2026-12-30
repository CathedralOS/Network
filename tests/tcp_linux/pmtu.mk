# Real PMTU feedback from Linux forwarding one private TAP to a private
# veth. The station and sink each have a 1500-byte interface. The router
# has a 1280-byte output. Neither namespace accepts an inherited link.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.DEFAULT_GOAL := replay
.PHONY: compare live verify replay
IP_VERSION ?= 4
STATION ?= build/tcp-time/tcp_linux
INSPECT ?= build/inspect/inspect
include tests/tcp_linux/tap.mk

compare:
	@$(MAKE) --no-print-directory -f tests/tcp_linux/timestamps.mk build-station
	for family in 4 6; do
	    $(MAKE) --no-print-directory -f tests/tcp_linux/pmtu.mk live IP_VERSION="$$family"
	done

live:
	@export SOCAT="$${SOCAT:-socat}" DUMPCAP="$${DUMPCAP:-dumpcap}"
	for tool in "$$SOCAT" "$$DUMPCAP" tshark ip unshare; do command -v "$$tool" >/dev/null; done
	case "$(IP_VERSION)" in 4|6) ;; *) exit 2;; esac
	test -x "$(STATION)"
	export binary="$$(realpath "$(STATION)")" family="$(IP_VERSION)"
	export parent="$$(readlink /proc/self/ns/net)"
	export evidence="$$(mktemp -d "$$PWD/build/tcp-time/pmtu-$$family.XXXXXXXX")"
	printf 'Peer evidence in %s\n' "$$evidence"
	# Use a private proc mount so the child's PID cannot refer to a
	# different process outside this lab when moving its veth end.
	timeout 42 unshare --user --map-root-user --net --pid --fork --kill-child --mount-proc bash <<'LAB'
	$(call isolated_tap,pmtu,,512)
	export namespace
	test "$$$$" = 1
	LC_ALL=C awk 'BEGIN{for (position=0;position<4096;position++) printf "%c",1+position%113}' >expected
	unshare --net bash <<'SINK' &
	set -euo pipefail
	here=$$(readlink /proc/self/ns/net)
	test -n "$$here" && test "$$here" != "$$parent" && test "$$here" != "$$namespace" || exit 1
	test "$$(ip -o link | awk '{print $$2}')" = lo:
	test -z "$$(ip -4 route)"
	test -z "$$(ip -6 route)"
	echo "$$here" >sink.net
	touch ready
	until ip link show sink >/dev/null 2>&1; do sleep .01; done
	ip link set sink addrgenmode none address 02:00:00:00:01:02 up
	if test "$$family" = 4; then
	    ip -4 addr add 198.51.100.2/24 dev sink
	    ip -4 route add 192.0.2.1 via 198.51.100.1
	    bind=198.51.100.2
	else
	    ip -6 addr add 2001:db8:2::2/64 dev sink nodad
	    ip -6 route add 2001:db8:1::1 via 2001:db8:2::1
	    ip -6 neigh replace 2001:db8:2::1 lladdr 02:00:00:00:01:01 nud permanent dev sink
	    bind='[2001:db8:2::2]'
	fi
	test "$$(ip -o link | awk -F'[:@]' '{print $$2}')" = $$' lo\n sink'
	test "$$(ip -o link show sink | awk '{print $$5}')" = 1500
	{ ip -4 route | awk '{print $$1}'; ip -6 route | awk '{print $$1}'; } | LC_ALL=C sort >sink.routes
	if test "$$family" = 4; then
	    printf '192.0.2.1\n198.51.100.0/24\n'
	else
	    printf '2001:db8:1::1\n2001:db8:2::/64\n'
	fi | cmp - sink.routes
	reply="SYSTEM:/bin/dd bs=4096 count=1 iflag=fullblock of=received status=none && printf ok"
	"$$SOCAT" -T32 "TCP$$family-LISTEN:18183,bind=$$bind,reuseaddr" "$$reply" </dev/null >server.log 2>&1
	sleep .4
	SINK
	server=$$!
	until test -f ready; do kill -0 "$$server"; sleep .01; done
	test "$$(cat sink.net)" = "$$(readlink "/proc/$$server/ns/net")"
	ip link add relay type veth peer name sink
	ip link set dev sink netns "$$server"
	ip link set relay addrgenmode none address 02:00:00:00:01:01 mtu 1280 up
	if test "$$family" = 4; then
	    ip -4 addr add 198.51.100.1/24 dev relay
	else
	    ip -6 addr add 2001:db8:2::1/64 dev relay nodad
	    ip -6 neigh replace 2001:db8:2::2 lladdr 02:00:00:00:01:02 nud permanent dev relay
	fi
	until test -f server.log; do kill -0 "$$server"; sleep .01; done
	test "$$(ip -o link | awk -F'[:@]' '{print $$2}')" = $$' lo\n omega-lab\n relay'
	{ ip -4 route | awk '{print $$1}'; ip -6 route | awk '{print $$1}'; } | LC_ALL=C sort >router.routes
	if test "$$family" = 4; then
	    printf '192.0.2.0/24\n198.51.100.0/24\n' | cmp - router.routes
	    echo 1 >/proc/sys/net/ipv4/ip_forward
	else
	    printf '2001:db8:1::/64\n2001:db8:2::/64\n' | cmp - router.routes
	    echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
	fi
	until grep -q '^Exact byte account' station.log; do
	    kill -0 "$$station"
	    kill -0 "$$capture"
	    sleep .01
	done
	cmp expected received
	sleep .55
	kill -INT "$$capture"
	wait "$$capture"
	wait "$$server"
	wait "$$station"
	grep -Eq '[0-9]+/0 \(pcap:0/dumpcap:0' dump.log
	LAB
	$(MAKE) --no-print-directory -f tests/tcp_linux/pmtu.mk verify IP_VERSION="$$family" CAPTURE="$$evidence/pmtu.pcap"

replay:
	@for family in 4 6; do
	    $(MAKE) --no-print-directory -f tests/tcp_linux/pmtu.mk verify IP_VERSION="$$family" \
	        CAPTURE="tests/tcp_linux/pmtu-$$family.pcap" REPLAY=1
	done

verify:
	@case "$(IP_VERSION)" in
	    4)
	        outer='ipv4.src==192.0.2.2 && ipv4.dst==192.0.2.1'
	        fields=icmp.quote.ipv4.src,icmp.quote.ipv4.dst
	        addresses=$$'3221225985\t3325256706'
	        expected=$$'3\t4'
	        protocol=icmp;;
	    6)
	        outer='ipv6.src==2001:db8:1::2 && ipv6.dst==2001:db8:1::1'
	        fields=icmp.quote.ipv6.src.high,icmp.quote.ipv6.src.low,icmp.quote.ipv6.dst.high,icmp.quote.ipv6.dst.low
	        addresses=$$'2306139568115613696\t1\t2306139568115679232\t2'
	        expected=$$'2\t0'
	        protocol=icmpv6;;
	    *) exit 2;;
	esac
	file="$(CAPTURE)"
	rows="build/pmtu-$(IP_VERSION).quote"
	timeout 10 "$(INSPECT)" "$$file" --tsv "icmp.type,icmp.code,icmp.checksum_status,icmp.mtu,icmp.quote.status,icmp.quote.version,icmp.quote.protocol,icmp.quote.length,icmp.quote.tcp.src_port,icmp.quote.tcp.dst_port,icmp.quote.tcp.seq,$$fields" --where icmp.mtu </dev/null >"$$rows"
	timeout 10 "$(INSPECT)" "$$file" --tsv frame.number --where "icmp.mtu && ($$outer)" </dev/null >"$$rows.outer"
	test "$$(wc -l <"$$rows")" = 2
	quote=$$(tail -n1 "$$rows" | cut -f1)
	test "$$quote" -gt 1
	test "$$(tail -n1 "$$rows.outer"|cut -f1)" = "$$quote"
	printf '%s\t%s\t2\t1280\t2\t%s\t6\t1500\t49163\t18183\t4294965505\t%s\n' \
	    "$$quote" "$$expected" "$(IP_VERSION)" "$$addresses" | cmp - <(tail -n1 "$$rows")
	timeout 10 "$(INSPECT)" "$$file" --tsv ipv4.length,ipv4.flags.df,ipv4.flags.mf,ipv4.fragment_offset,ipv6.payload_length,ipv6.fragment_id,tcp.header_length,tcp.payload \
	    --where 'tcp.src_port==49163' </dev/null >"$$rows.lengths"
	awk -F '\t' -v family="$(IP_VERSION)" -v quote="$$quote" 'NR>1 {
	    tcp=$$8+length($$9)/2
	    if (family==4 && ($$2!=20+tcp || $$3!=1 || $$4!=0 || $$5!=0)) bad=1
	    if (family==6 && ($$6!=tcp || $$7!="")) bad=1
	    packet=tcp+(family==4 ? 20 : 40)
	    if (packet==1500 && $$1<quote) oversize++
	    else if (packet>1280) bad=1
	    if (packet==1280 && $$1>quote) full++
	} END {exit bad || oversize!=1 || !full}' "$$rows.lengths"
	if test "$(REPLAY)" != 1; then
	    timeout 10 tshark -nr "$$file" -o tcp.relative_sequence_numbers:FALSE -Y "$$protocol.mtu" -Tfields \
	        -e frame.number -e "$$protocol.type" -e "$$protocol.code" -e "$$protocol.checksum.status" \
	        -e "$$protocol.mtu" -e tcp.srcport -e tcp.dstport -e tcp.seq </dev/null >"$$rows.tshark"
	    printf '%s\t%s\t1\t1280\t49163\t18183\t4294965505\n' "$$quote" "$$expected" | cmp - "$$rows.tshark"
	fi
	$(MAKE) --no-print-directory -f tests/tcp_linux/throughput.mk verify PROFILE=pmtu QUOTE="$$quote" \
	    IP_VERSION="$(IP_VERSION)" CAPTURE="$$file"
