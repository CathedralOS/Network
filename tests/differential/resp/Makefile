# Redis and both test clients run only on a fresh private loopback.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D := build/differential/resp
SRC := tests/differential/resp
OMEGA ?= omega
.PHONY: build live record
build:
	$(MAKE) -s -f tools/capture/Makefile build
	timeout 120 $(OMEGA) build --build-dir $(D)/commands $(SRC)/build.omg </dev/null

live: build
	$(MAKE) -s -f $(SRC)/Makefile record
record:
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/peer.XXXXXXXX")
	timeout 5 $(D)/commands/resp_pipeline >"$$dir/commands"
	printf '+PONG\r\n+OK\r\n$$4\r\n\000\r\n!\r\n:1\r\n*2\r\n$$4\r\n\000\r\n!\r\n$$-1\r\n+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n*2\r\n$$4\r\n\000\r\n!\r\n$$-1\r\n+PONG\r\n-ERR value is not an integer or out of range\r\n' >"$$dir/expected"
	timeout 12 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo up
	unset REDISCLI_AUTH
	redis-server --bind 127.0.0.1 --port 16379 --dir "$$dir" --save '' --appendonly no >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 8 build/capture/capture --loopback 16379 128 4 >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .5
	kill -0 "$$peer" "$$recorder"
	exec 3<>/dev/tcp/127.0.0.1/16379
	head -c9 "$$dir/commands" >&3
	sleep .1
	tail -c+10 "$$dir/commands" >&3
	head -c "$$(wc -c <"$$dir/expected")" <&3 >"$$dir/actual"
	exec 3>&-
	cmp "$$dir/actual" "$$dir/expected"
	test "$$(redis-cli -2 -h 127.0.0.1 -p 16379 --raw PING)" = PONG
	wait "$$recorder"
	LAB
	jq -es 'length==1 and .[0].dropped==0 and .[0].interface_dropped==0 and .[0].failed_packets==0 and .[0].written>0' "$$dir/capture.log"
	echo "Verified $$dir/peer.pcap"
