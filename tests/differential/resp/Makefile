# Redis and both test clients run only on a fresh private loopback.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D := build/differential/resp
SRC := tests/differential/resp
OMEGA ?= omega
INSPECT ?= build/inspect/inspect
.PHONY: build live record large invalid
build:
	$(MAKE) -s -f tools/capture/Makefile build
	timeout 120 $(OMEGA) build --build-dir $(D)/commands $(SRC)/build.omg </dev/null

live: build
	$(MAKE) -s -f $(SRC)/Makefile record
# Each scenario has a fresh server and a single independent capture.
record large invalid:
	mkdir -p $(D)
	export mode=$@
	export dir=$$(mktemp -d "$$PWD/$(D)/$$mode.XXXXXXXX")
	case "$$mode" in
	  record)
	    timeout 5 $(D)/commands/resp_pipeline >"$$dir/commands"
	    printf '+PONG\r\n+OK\r\n$$4\r\n\000\r\n!\r\n:1\r\n*2\r\n$$4\r\n\000\r\n!\r\n$$-1\r\n+OK\r\n+QUEUED\r\n+QUEUED\r\n*2\r\n*2\r\n$$4\r\n\000\r\n!\r\n$$-1\r\n+PONG\r\n-ERR value is not an integer or out of range\r\n' >"$$dir/expected"
	    ;;
	  large) printf '+OK\r\n:8388608\r\n' >"$$dir/expected" ;;
	  invalid) printf '+PONG\r\n-ERR Protocol error: invalid bulk length\r\n' >"$$dir/expected" ;;
	esac
	timeout 16 unshare --user --map-root-user --net bash -eu <<'LAB'
	packets=128
	duration=4
	if [[ "$$mode" == large ]]; then
	  packets=4096
	  duration=8
	  ip link set lo mtu 32000
	fi
	ip link set lo up
	unset REDISCLI_AUTH
	redis-server --bind 127.0.0.1 --port 16379 --dir "$$dir" --save '' --appendonly no >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 12 build/capture/capture --loopback 16379 "$$packets" "$$duration" >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .5
	kill -0 "$$peer" "$$recorder"
	exec 3<>/dev/tcp/127.0.0.1/16379
	case "$$mode" in
	  record)
	    head -c9 "$$dir/commands" >&3
	    sleep .1
	    tail -c+10 "$$dir/commands" >&3
	    ;;
	  large)
	    printf '*3\r\n$$3\r\nSET\r\n$$7\r\nfixture\r\n$$8388608\r\n' >&3
	    for block in {1..256}; do
	      head -c 32768 /dev/zero >&3
	      sleep .006
	    done
	    printf '\r\n*2\r\n$$6\r\nSTRLEN\r\n$$7\r\nfixture\r\n' >&3
	    ;;
	  invalid)
	    printf '*1\r\n$$4\r\nPING\r\n*2\r\n$$3\r\nGET\r\n$$' >"$$dir/prefix"
	    cat "$$dir/prefix" >&3
	    sleep .15
	    printf 'bad\r\n' >&3
	    ;;
	esac
	if [[ "$$mode" == invalid ]]; then
	  cat <&3 >"$$dir/actual"
	else
	  head -c "$$(wc -c <"$$dir/expected")" <&3 >"$$dir/actual"
	fi
	exec 3>&-
	cmp "$$dir/actual" "$$dir/expected"
	if [[ "$$mode" == record ]]; then
	  test "$$(redis-cli -2 -h 127.0.0.1 -p 16379 --raw PING)" = PONG
	fi
	wait "$$recorder"
	LAB
	jq -es 'length==1 and .[0].dropped==0 and .[0].interface_dropped==0 and .[0].failed_packets==0 and .[0].written>0' "$$dir/capture.log"
	case "$$mode" in
	  invalid)
	    timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode resp 16379 --expert | jq -es 'length==2 and .[0].issue=="invalid_framing" and .[0]."stream.detail"==14 and .[0]."stream.start_in"<.[0].packet'
	    ;;
	  large)
	    ulimit -s 4096
	    timeout 20 $(INSPECT) "$$dir/peer.pcap" --follow 1 --large --decode resp >"$$dir/observed"
	    jq -es 'length==5 and .[0]."resp.bulk_bytes"==8388618 and .[0]."resp.length"==8388646 and .[0]."resp.start_packet"<.[0].packet and .[1]."resp.offset"==8388646 and .[1]."resp.length"==29 and .[-1].commands==2 and .[-1].server_messages==2 and .[-1].fin==2' "$$dir/observed"
	    timeout 20 tshark -n -r "$$dir/peer.pcap" -d tcp.port==16379,resp -Y 'tcp.dstport==16379 && resp.bulk_string.length==8388608' -T fields -e frame.number >"$$dir/completion"
	    jq -r -s '.[0].packet' "$$dir/observed" | diff -u "$$dir/completion" -
	    ;;
	esac
	echo "Verified $$dir/peer.pcap"
