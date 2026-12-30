# The optional live run uses only a private namespace and local Unbound.
# The standard suite exercises a checked-in recording from that run.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
UNBOUND ?= unbound
D := build/differential
.PHONY: offline live verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/edns-peer.XXXXXXXX)
	gzip -dc tests/differential/edns-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/edns-peer.mk verify DIR="$$dir"

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/edns-live.XXXXXXXX")
	timeout 20 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	$(UNBOUND) -d -c "$$PWD/tests/differential/dns-peer.conf" >"$$dir/unbound.log" 2>&1 &
	peer=$$!
	build/capture/capture --loopback 30953 100 4 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	cleanup() { kill "$$peer" "$$monitor" 2>/dev/null || :; wait "$$peer" || :; wait "$$monitor" || :; }
	trap cleanup EXIT
	sleep .5
	kill -0 "$$peer" || { cat "$$dir/unbound.log"; exit 1; }
	# 32-byte question, 11-byte OPT header, 4-byte padding header and 3 zero bytes.
	printf '\000\062\261\001\001\000\000\001\000\000\000\000\000\001\001a\007fixture\004test\000\000\001\000\001' >"$$dir/question"
	printf '\000\000\051\004\320\000\000\200\000\000\007\000\014\000\003\000\000\000' >>"$$dir/question"
	test "$$(wc -c <"$$dir/question")" = 52
	{ head -c1 "$$dir/question"; sleep .1; tail -c+2 "$$dir/question"; sleep .2; } | socat - TCP:127.0.0.1:30953,nodelay >"$$dir/answer"
	test -s "$$dir/answer"
	wait "$$monitor"
	jq -e '.written>0 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/edns-peer.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

verify:
	ulimit -s 6144
	dir="$(DIR)"
	reader=(timeout 10 $(TSHARK) -n -2 -r "$$dir/peer.pcap" -d tcp.port==30953,dns)
	decode=(timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode dns 30953)
	"$${reader[@]}" -Y dns -T fields -e frame.number -e dns.rr.udp_payload_size -e dns.resp.edns0_version -e dns.opt.code -e dns.opt.len >"$$dir/peer.tsv"
	test "$$(wc -l <"$$dir/peer.tsv")" = 2
	"$${decode[@]}" --tsv dns.opt.udp_size,dns.opt.version,dns.opt.code,dns.opt.length | tail -n+2 | diff -u "$$dir/peer.tsv" -
	"$${decode[@]}" --tsv dns.opt.code --where 'dns.opt.do=true && dns.opt.padding.length=3 && dns.opt.udp_size=1232' | tail -n+2 | cut -f2 | cmp - <(printf '12\n')
	"$${decode[@]}" --capture-exchanges --where 'dns.opt.padding.length=3' >"$$dir/both.pcap"
	timeout 10 $(TSHARK) -n -r "$$dir/both.pcap" -Y 'tcp.len>0' -T fields -e tcp.len | head -n2 | cmp - <(printf '1\n51\n')
	"$${reader[@]}" -Y 'dns.a' -T fields -e dns.a | cmp - <(printf '127.0.0.2\n')
