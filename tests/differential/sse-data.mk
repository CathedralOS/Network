# Compare observed HTTP bytes and decoded EventSource fields independently.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
NGINX_BIN ?= nginx
export NGINX_BIN
D := build/differential
.PHONY: offline live prepare verify

prepare:
	mkdir -p "$(DIR)/site"
	{
	  printf 'id: across\nevent: start\ndata: =\t\134"\377\342\202\254\n\n'
	  for line in 1 2; do printf 'data:'; head -c4090 /dev/zero; printf '\n'; done
	  printf 'data:'; head -c10 /dev/zero; printf '\n\n'
	  printf 'data:\n\nid: after\ndata: dropped\n'
	} >"$(DIR)/site/initial.sse"

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$(D)/sse-data-live.XXXXXXXX")
	$(MAKE) -s -f tests/differential/sse-data.mk prepare DIR="$$dir"
	cp examples/events/nginx.conf "$$dir/nginx.conf"
	timeout 18 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo mtu 1500 up
	"$$NGINX_BIN" -g 'user root;' -p "$$PWD/$$dir/" -c nginx.conf -e stderr >"$$dir/server.log" 2>&1 &
	peer=$$!
	build/capture/capture --loopback 18181 128 8 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	cleanup() { kill "$$peer" "$$monitor" 2>/dev/null || :; wait "$$peer" || :; wait "$$monitor" || :; }
	trap cleanup EXIT
	sleep .5
	kill -0 "$$peer"
	timeout 10 curl -q -fsS --noproxy '*' --http1.1 -H 'Host: omega.invalid:18181' -H 'Accept: text/event-stream' -o "$$dir/received" http://127.0.0.1:18181/events
	wait "$$monitor"
	cmp "$$dir/site/initial.sse" "$$dir/received"
	jq -e '.written>0 and .written<128 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/sse-data.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d "$(D)/sse-data.XXXXXXXX")
	gzip -dc tests/differential/sse-data.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/sse-data.mk prepare DIR="$$dir"
	$(MAKE) -s -f tests/differential/sse-data.mk verify DIR="$$dir"

verify:
	ulimit -s 6144
	dir="$(DIR)"
	inspect=(timeout 10 $(INSPECT) "$$dir/peer.pcap")
	mkdir "$$dir/objects"
	timeout 10 $(TSHARK) -n -r "$$dir/peer.pcap" -d tcp.port==18181,http -q --export-objects http,"$$dir/objects" >/dev/null
	cmp "$$dir/site/initial.sse" "$$dir/objects/events"
	"$${inspect[@]}" --decode sse 18181 >"$$dir/metadata"
	jq -es 'length==4 and .[-1].discarded_tails==1 and .[-1].events==3 and
	  map(.["sse.data_length"])==[10,8192,0,null] and all(.[];has("sse.data")|not)' "$$dir/metadata"
	{
	  for line in 1 2; do printf '\\x00%.0s' {1..4090}; printf '\\x0a'; done
	  printf '\\x00%.0s' {1..10}
	} >"$$dir/large"
	test $$(wc -c <"$$dir/large") = 32768
	{
	  printf 'start\tacross\t%s\t10\n' '\x3d\x09\x5c\x22\xef\xbf\xbd\xe2\x82\xac'
	  printf 'message\tacross\t'; cat "$$dir/large"; printf '\t8192\n'
	  printf 'message\tacross\t\t0\n'
	} >"$$dir/expected"
	for mode in '--decode sse 18181' '--follow 1 --large --decode sse'; do
	  "$${inspect[@]}" $$mode --tsv sse.event,sse.id,sse.data,sse.data_length | tail -n+2 | cut -f2- | cmp - "$$dir/expected"
	  "$${inspect[@]}" $$mode --where 'sse.event=start && sse.id=across && sse.data=\x3d\x09\x5c\x22\xef\xbf\xbd\xe2\x82\xac' | jq -es 'length==2 and .[0]["sse.number"]==1'
	  "$${inspect[@]}" $$mode --where 'sse.data' | jq -es 'length==3 and .[-1].selected==2'
	  "$${inspect[@]}" $$mode --tsv tcp.payload,sse.data,sse.id --where 'sse.data_length=8192' >"$$dir/mixed"
	  packet=$$(tail -n+2 "$$dir/mixed" | cut -f1)
	  timeout 10 $(TSHARK) -n -r "$$dir/peer.pcap" -Y "frame.number==$$packet" -T fields -e tcp.payload |
	    tr -d ':' | cmp - <(tail -n+2 "$$dir/mixed" | cut -f2)
	  tail -n+2 "$$dir/mixed" | cut -f3 | tr -d '\n' | cmp - "$$dir/large"
	  tail -n+2 "$$dir/mixed" | cut -f4 | cmp - <(echo across)
	done

	# The largest escaped field crosses two full output buffers and
	# retains its event ID. A zero-byte event still contributes a row.
	"$${inspect[@]}" --timeline sse:18181,mqtt:19883 --tsv sse.event,sse.id,sse.data,sse.data_length --where sse.number | \
	  tail -n+2 | cut -f7- | cmp - "$$dir/expected"
	"$${inspect[@]}" --timeline sse:18181,mqtt:19883 --stats --where 'sse.data_length=0 || sse.data_length=8192' | \
	  jq -es '.[0].events==2 and .[0].tcp_controls==0 and .[-1].sse_data_bytes==8202 and .[-1].sse_discarded_tails==1'
