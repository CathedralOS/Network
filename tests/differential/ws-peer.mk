# Recreate the checked-in trace entirely within a fresh network namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
WEBSOCKETD ?= websocketd
D := build/differential
.PHONY: offline live verify

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/ws-live.XXXXXXXX")
	timeout 20 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	$(WEBSOCKETD) --address=127.0.0.1 --port=30954 /bin/cat >"$$dir/websocketd.log" 2>&1 &
	peer=$$!
	build/capture/capture --loopback 30954 100 4 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	cleanup() { kill "$$peer" "$$monitor" 2>/dev/null || :; wait "$$peer" || :; wait "$$monitor" || :; }
	trap cleanup EXIT
	sleep .5
	kill -0 "$$peer" || { cat "$$dir/websocketd.log"; exit 1; }
	# Static masks are a test vector. Force a TCP split inside the second mask.
	{
	  printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1:30954\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n'
	  sleep .2
	  printf '\001\203\001\002\003\004\142\143\167\211\201\013\014'
	  sleep .1
	  printf '\015\016\123\200\206\005\006\007\010\155\143\143\172\144\152'
	  sleep .1
	  printf '\201\204\017\020\021\022\151\174\176\145'
	  sleep .1
	  printf '\210\200\024\025\026\027'
	} | socat -t 1 - TCP:127.0.0.1:30954,nodelay >"$$dir/reply"
	wait "$$monitor"
	jq -e '.written>0 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/ws-peer.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

verify:
	ulimit -s 6144
	dir="$(DIR)"
	reader=(timeout 10 $(TSHARK) -n -2 -r "$$dir/peer.pcap" -d tcp.port==30954,http)
	decode=(timeout 10 $(INSPECT) "$$dir/peer.pcap" --follow 1 --websocket)
	"$${decode[@]}" --messages >"$$dir/catalog"
	jq -es 'length==4 and all(.[]; .kind=="websocket_message" and .first==1 and .opcode==1) and
	  map(.number)==[1,2,3,4] and map(.from)==["a","a","b","b"] and map(.length)==[9,4,9,4] and
	  map(.wire_length)==[28,10,11,6] and map(.controls)==[1,0,0,0] and map(.frames)==[2,1,1,1]' "$$dir/catalog"
	"$${reader[@]}" -Y websocket.fragment.count -T fields -e websocket.fragment.count -e websocket.reassembled.length |
	  cmp - <(jq -r 'select(.frames>1)|[.frames,.length]|@tsv' "$$dir/catalog")
	"$${reader[@]}" -Y 'tcp.dstport==30954 && websocket.opcode==1' -T fields -e frame.number |
	  cmp - <(jq -r 'select(.from=="a")|.start_packet' "$$dir/catalog")
	for side in dstport srcport; do
	  sender=a; if test "$$side" = srcport; then sender=b; fi
	  "$${reader[@]}" -Y "tcp.$$side==30954 && websocket.payload.text" -T fields -e frame.number -e websocket.payload.text >"$$dir/reassembled"
	  cut -f1 "$$dir/reassembled" | cmp - <(jq -r --arg sender "$$sender" 'select(.from==$$sender)|.end_packet' "$$dir/catalog")
	  cut -f2 "$$dir/reassembled" | cmp - <(printf 'cathedral\nflow\n')
	  while read -r number; do
	    "$${decode[@]}" --message "$$number"
	    printf '\n'
	  done < <(jq -r --arg sender "$$sender" 'select(.from==$$sender)|.number' "$$dir/catalog") | cmp - <(cut -f2 "$$dir/reassembled")
	done

offline:
	ulimit -s 6144
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/ws-peer.XXXXXXXX)
	gzip -dc tests/differential/ws-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/ws-peer.mk verify DIR="$$dir"
	src=tests/differential/closed-ws.pcap
	decode=(timeout 10 $(INSPECT) "$$src" --follow 1 --websocket)
	"$${decode[@]}" --messages | jq -es 'length==2 and map(.offset)==[155,131] and map(.start_packet)==[7,8]'
	"$${decode[@]}" --message 1 | cmp - <(printf Hello)
	"$${decode[@]}" --message 2 | cmp - <(printf OK)
	# Change the last byte of server text to invalid UTF-8.
	cp "$$src" "$$dir/bad"
	printf '\377' | dd of="$$dir/bad" bs=1 seek=772 conv=notrunc status=none
	$(EDITCAP) "$$src" "$$dir/gap" 7
	reject() {
	  expected=$$1; shift
	  status=0
	  timeout 10 $(INSPECT) "$$@" >"$$dir/result" 2>"$$dir/errors" || status=$$?
	  test $$status = "$$expected"
	  test ! -s "$$dir/result"
	}
	reject 20 "$$dir/bad" --follow 1 --websocket --message 1
	reject 20 "$$dir/bad" --follow 1 --websocket --messages
	reject 20 tests/differential/mqtt.pcap --follow 1 --websocket --messages
	reject 9 "$$dir/gap" --follow 1 --websocket --message 1
	reject 21 "$$src" --follow 1 --websocket --message 3
	reject 2 "$$src" --follow 1 --websocket --messages 1
	reject 2 "$$src" --follow 1 --websocket --message 0
	reject 2 "$$src" --follow 1 --websocket --message 4097
	reject 2 "$$src" --follow 1 --websocket --message
	reject 2 "$$src" --follow 1 --websocket --message 1 --hex
	reject 2 "$$src" --follow 1 --websocket --object 1
	reject 2 "$$src" --follow 1 --http2 --message 1
