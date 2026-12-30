# The optional live run uses only a private namespace and local Unbound.
# The standard suite exercises a checked-in recording from that run.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
UNBOUND ?= unbound
D := build/differential
.PHONY: offline live verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/dns-peer.XXXXXXXX)
	gzip -dc tests/differential/dns-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/dns-peer.mk verify DIR="$$dir"

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/dns-live.XXXXXXXX")
	timeout 20 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	$(UNBOUND) -d -c "$$PWD/tests/differential/dns-peer.conf" >"$$dir/unbound.log" 2>&1 &
	peer=$$!
	build/capture/capture --loopback 30953 100 4 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	build/capture/capture --loopback 53 4 5 >"$$dir/udp.pcap" 2>"$$dir/udp-stats" &
	udp=$$!
	cleanup() { kill "$$peer" "$$monitor" "$$udp" 2>/dev/null || :; wait "$$peer" || :; wait "$$monitor" || :; wait "$$udp" || :; }
	trap cleanup EXIT
	sleep .5
	kill -0 "$$peer" || { cat "$$dir/unbound.log"; exit 1; }
	# Three 32-byte A questions with the same DNS ID and a length prefix.
	for name in a b c; do
	  printf '\000\040\261\001\001\000\000\001\000\000\000\000\000\000\001%s\007fixture\004test\000\000\001\000\001' "$$name" >"$$dir/$$name"
	done
	{ tail -c+2 "$$dir/a"; cat "$$dir/b"; } >"$$dir/tail"
	cat "$$dir/c" "$$dir/c" >"$$dir/twins"
	{ head -c1 "$$dir/a"; sleep .1; cat "$$dir/tail"; sleep .2; } | socat - TCP:127.0.0.1:30953,nodelay >"$$dir/distinct"
	{ cat "$$dir/twins"; sleep .2; } | socat - TCP:127.0.0.1:30953,nodelay >"$$dir/same"
	# Reuse one UDP tuple and ID after each confirmed answer.
	for name in a b; do
	  tail -c+3 "$$dir/$$name" | socat -t .25 - UDP:127.0.0.1:53,sourceport=40053 >"$$dir/$$name.udp"
	  test $$(wc -c <"$$dir/$$name.udp") = 48
	done
	wait "$$udp"
	jq -e '.written==4 and .dropped==0 and .interface_dropped==0' "$$dir/udp-stats"
	wait "$$monitor"
	test $$(wc -c <"$$dir/distinct") = 100
	test $$(wc -c <"$$dir/same") = 100
	jq -e '.written>0 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/dns-peer.mk verify DIR="$$dir"
	timeout 10 $(TSHARK) -n -2 -r "$$dir/udp.pcap" -Y dns.a -T fields -e frame.number -e dns.response_to -e dns.a |
	  cmp - <(printf '2\t1\t127.0.0.2\n4\t3\t127.0.0.3\n')
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/udp.pcap" "$$dir/expected-udp" 3-4
	timeout 10 $(INSPECT) "$$dir/udp.pcap" --dns --capture-exchanges --where 'dns.qname=b.fixture.test && flow.reverse=true' | cmp - "$$dir/expected-udp"
	echo "Verified $$dir/peer.pcap and $$dir/udp.pcap"

verify:
	ulimit -s 6144
	dir="$(DIR)"
	reader=(timeout 10 $(TSHARK) -n -2 -r "$$dir/peer.pcap" -d tcp.port==30953,dns)
	decode=(timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode dns 30953)
	"$${reader[@]}" -Y 'tcp.dstport==30953 && tcp.len>0' -T fields -e tcp.len -e dns.id -e dns.qry.name |
	  cmp - <(printf '1\t\t\n67\t0xb101,0xb101\ta.fixture.test,b.fixture.test\n68\t0xb101,0xb101\tc.fixture.test,c.fixture.test\n')
	# Compare the actual Unbound answers. DNS ID alone cannot resolve
	# the duplicate questions. The inspector must leave those unpaired.
	"$${reader[@]}" -Y dns.a -T fields -e dns.a | tr ',' '\n' | sort | cmp - <(printf '127.0.0.%d\n' 2 3 4 4)
	"$${decode[@]}" >"$$dir/rows"
	jq -es '.[-1].matched==2 and .[-1].ambiguous==2 and .[-1].queries==4 and ([.[]|select(.["dns.tcp.matches"]==2)]|length)==2' "$$dir/rows"
	for name in a b; do
	  # The first query includes a separate one-byte prefix packet.
	  minimum=0; address=2; if test "$$name" = b; then minimum=1; address=3; fi
	  "$${reader[@]}" -Y "tcp.stream==0 && ((tcp.dstport==30953 && tcp.len>$$minimum) || dns.a==127.0.0.$$address)" -T fields -e frame.number >"$$dir/ids"
	  timeout 10 $(EDITCAP) -F pcap -r "$$dir/peer.pcap" "$$dir/expected" $$(cat "$$dir/ids")
	  for side in true false; do
	    "$${decode[@]}" --capture-exchanges --where "flow.reverse=$$side && dns.qname=$$name.fixture.test" | cmp - "$$dir/expected"
	  done
	done
	for predicate in 'dns.tcp.matches>1' 'dns.qname=c.fixture.test' 'dns.id=45313'; do
	  status=0
	  "$${decode[@]}" --capture-exchanges --where "$$predicate" >"$$dir/rejected" 2>"$$dir/errors" || status=$$?
	  test $$status = 19
	  test ! -s "$$dir/rejected"
	  grep -q 'ambiguous DNS exchange' "$$dir/errors"
	done
