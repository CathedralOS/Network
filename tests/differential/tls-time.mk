# First visible TLS response, timed from completed ClientHello.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
D := build/differential
.PHONY: live offline verify

# Use two compatible peers with different initial key-share preferences.
# No key log, session material or external network interface is used.
live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/tls-retry.XXXXXXXX")
	echo "$$dir"
	timeout 25 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	unset SSLKEYLOGFILE
	recorder="$$PWD/build/capture/capture"
	cd "$$dir"
	server=''
	monitor=''
	cleanup() {
	    kill "$$server" "$$monitor" 2>/dev/null || :
	    wait "$$server" 2>/dev/null || :
	    wait "$$monitor" 2>/dev/null || :
	    rm -f peer.key
	}
	trap cleanup EXIT
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout peer.key -out peer.pem -subj '/CN=fixture.test' -days 1 2>peer.log
	openssl s_server -accept 127.0.0.1:18445 -tls1_3 -groups P-256 -cert peer.pem -key peer.key -www -no_ticket >server.log 2>&1 &
	server=$$!
	"$$recorder" --loopback 18445 96 4 >retry.pcap 2>stats &
	monitor=$$!
	sleep .5
	kill -0 "$$server" || { cat server.log; exit 1; }
	printf 'GET / HTTP/1.0\r\n\r\n' | timeout 4 openssl s_client -connect 127.0.0.1:18445 -servername fixture.test -tls1_3 -groups X25519:P-256 -quiet -verify_return_error -CAfile peer.pem >response 2>client.log
	grep -q 'HTTP/1.0 200' response
	wait "$$monitor"
	monitor=''
	jq -e '.written>0 and .written<96 and .dropped==0 and .interface_dropped==0' stats
	LAB
	$(MAKE) -s -f tests/differential/tls-time.mk verify DIR="$$dir"

offline:
	header=tools/inspect/fixtures/hello.pcap
	dir=$(D)/tls-time
	mkdir -p "$$dir"
	gzip -dc tests/differential/tls-retry.pcap.gz >"$$dir/retry.pcap"
	$(MAKE) -s -f tests/differential/tls-time.mk verify DIR="$$dir"

	ulimit -s 4096
	response=(timeout 10 $(INSPECT) "$$header" --decode tls 38443)
	"$${response[@]}" --latency --by tls.handshake.ciphersuite |
	  jq -es '[ .[] | select(.kind=="latency_group") | [.value,.mean] ] | sort == [["4866","0.005419000"],["49196","0.002337000"]]'
	timeout 10 $(INSPECT) "$$header" --follow 1 --large --decode tls --latency --where 'tls.time>=0.005 && tls.handshake.retry=false' |
	  jq -es '.[1].field=="tls.time" and .[1].samples==1 and .[1].p50.low=="0.005419000" and .[1].p50.low_packet==6'

	# The server reply remains a candidate when packet 4 is missing.
	$(EDITCAP) "$$header" "$$dir/gap" 4
	timeout 10 $(INSPECT) "$$dir/gap" --decode tls 38443 --latency --where 'tls.unmatched && !tls.response_to' |
	  jq -es '.[0].samples==0 and .[0].missing==1 and .[1].selected==1'
	# Rewind the clock on packet 6 without changing any TCP bytes.
	offset=$$(timeout 10 $(TSHARK) -n -r "$$header" -T fields -e frame.cap_len |
	  awk 'BEGIN { offset=24 } NR<6 { offset+=16+$$1 } END { print offset }')
	cp "$$header" "$$dir/backward"
	printf '\0\0\0\0' | dd of="$$dir/backward" bs=1 seek="$$offset" conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/backward" --decode tls 38443 --where 'tls.time_reversed && tls.response_to=4 && !tls.time' |
	  jq -es 'length==2 and .[0].packet==6'
	timeout 10 $(INSPECT) "$$dir/backward" --decode tls 38443 --latency |
	  jq -es '.[1].samples==1 and .[1].missing==1 and .[1].p95.high_packet==19'

verify:
	ulimit -s 4096
	dir="$(DIR)"
	gzip -dc tests/differential/proxy-peer.pcap.gz >"$$dir/proxy.pcap"
	gzip -dc tests/differential/tls-controls.pcap.gz >"$$dir/controls.pcap"
	# TShark exposes the messages, directions and packet clocks. Derive
	# one duration per connection from its first visible server reaction.
	check() {
	    capture=$$1; port=$$2; profile=$$3; expected=$$4; shift 4
	    timeout 15 $(TSHARK) -n -r "$$capture" "$$@" -Y 'tls.handshake.type in {1,2} || tls.alert_message.level==2' \
	      -T fields -E occurrence=f -e frame.number -e tcp.stream -e frame.time_epoch -e tcp.srcport \
	      -e tls.handshake.type -e tls.alert_message.level >"$$dir/$$port.messages"
	    awk -F '\t' -v server="$$port" '
	      BEGIN { OFS="\t" }
	      {
	        packet=$$1; stream=$$2
	        split($$3, time, ".")
	        if (!epoch) epoch=time[1]
	        ticks=(time[1]-epoch)*1000000+substr(time[2]"000000",1,6)
	        if (stream in seen) next
	        if ($$4!=server && $$5==1) { request[stream]=packet; start[stream]=ticks }
	        if ($$4==server && ($$5==2 || $$6==2)) {
	          if (!(stream in request)) exit 1
	          seen[stream]=1
	          elapsed=ticks-start[stream]
	          print packet,stream,request[stream],elapsed,sprintf("%.9f",elapsed/1000000)
	        }
	      }
	    ' "$$dir/$$port.messages" >"$$dir/$$port.reference"
	    test "$$(wc -l <"$$dir/$$port.reference")" = "$$expected"
	    timeout 10 $(INSPECT) "$$capture" --decode "$$profile" "$$port" --tsv tcp.stream,tls.response_to,tls.time_ticks,tls.time --where tls.response_to |
	      tail -n+2 | diff -u "$$dir/$$port.reference" -
	}
	check tools/inspect/fixtures/hello.pcap 38443 tls 2 -d tcp.port==38443,tls
	check "$$dir/controls.pcap" 18444 tls 3 -d tcp.port==18444,tls
	check "$$dir/retry.pcap" 18445 tls 1 -d tcp.port==18445,tls
	check "$$dir/proxy.pcap" 30660 proxy 8 -d tcp.port==30660,http -o http.desegment_body:FALSE
	cut -f5 "$$dir/18445.messages" | cmp - <(printf '1\n2\n1\n2\n')
	timeout 10 $(INSPECT) "$$dir/retry.pcap" --decode tls 18445 --latency --where 'tls.handshake.retry=true' |
	  jq -es 'length==3 and .[1].field=="tls.time" and .[1].samples==1 and .[2].selected==1'
	timeout 10 $(INSPECT) "$$dir/controls.pcap" --decode tls 18444 --latency --by tls.alert_message.desc --where 'tls.alert_message.fatal=true' |
	  jq -es '[ .[] | select(.kind=="latency_group") | [.value,.samples] ] | sort == [["120",1],["70",1]]'
	timeout 10 $(INSPECT) "$$dir/proxy.pcap" --decode proxy 30660 --latency --by proxy.target_port |
	  jq -es '[ .[] | select(.kind=="latency_group") | [.value,.samples] ] | sort == [["30661",7],["30662",1]]'
