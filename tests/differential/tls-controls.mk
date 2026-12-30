# Observe visible TLS alerts only on isolated loopback. No session keys.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
D := build/differential
.PHONY: offline live verify

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/tls-controls.XXXXXXXX")
	echo "$$dir"
	timeout 25 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	umask 077
	recorder="$$PWD/build/capture/capture"
	cd "$$dir"
	peer=''
	monitor=''
	cleanup() {
	    kill "$$peer" "$$monitor" 2>/dev/null || :
	    wait "$$peer" 2>/dev/null || :
	    wait "$$monitor" 2>/dev/null || :
	    rm -f peer.key
	}
	trap cleanup EXIT
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout peer.key -out peer.pem -subj '/CN=fixture.test' -days 1 2>peer.log
	openssl s_server -accept 127.0.0.1:18444 -tls1_2 -alpn h2 -cert peer.pem -key peer.key -www >server.log 2>&1 &
	peer=$$!
	"$$recorder" --loopback 18444 128 4 >peer.pcap 2>stats &
	monitor=$$!
	sleep .5
	kill -0 "$$peer" || { cat server.log; exit 1; }
	reject() {
	    label=$$1; shift
	    if timeout 4 openssl s_client -connect 127.0.0.1:18444 -servername fixture.test -quiet "$$@" </dev/null >"$$label.log" 2>&1; then
	        echo "Expected failure for $$label"; exit 1
	    fi
	}
	reject version -tls1_3 -alpn h2
	reject protocol -tls1_2 -alpn http/1.1
	reject issuer -tls1_2 -alpn h2 -verify_return_error -no-CAfile -no-CApath -no-CAstore
	wait "$$monitor"
	monitor=''
	jq -e '.written>0 and .written<128 and .dropped==0 and .interface_dropped==0' stats
	LAB
	$(MAKE) -s -f tests/differential/tls-controls.mk verify DIR="$$dir"

offline:
	mkdir -p $(D)/tls-controls
	gzip -dc tests/differential/tls-controls.pcap.gz >$(D)/tls-controls/peer.pcap
	$(MAKE) -s -f tests/differential/tls-controls.mk verify DIR=$(D)/tls-controls

	ulimit -s 4096
	dir=$(D)/tls-controls
	# Packet 6 ends with the first two-byte alert. A visible close_notify
	# keeps its zero-valued description present in the filter engine.
	cp "$$dir/peer.pcap" "$$dir/close"
	printf '\1\0' | dd of="$$dir/close" bs=1 seek=2027 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/close" --decode tls 18444 --where 'tls.alert_message.close_notify=true && tls.alert_message.desc=0 && tls.alert_message.fatal=false' |
	  jq -es 'length==2 and .[0].packet==6 and .[-1].visible_alerts==3 and .[-1].fatal_alerts==2'
	cp "$$dir/peer.pcap" "$$dir/invalid"
	printf '\3' | dd of="$$dir/invalid" bs=1 seek=2027 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/invalid" --decode tls 18444 --where 'tls.control.status=4 && !tls.alert_message.desc' |
	  jq -es 'length==2 and .[0].packet==6 and .[-1].visible_alerts==2'
	hello=tools/inspect/fixtures/hello.pcap
	timeout 10 $(TSHARK) -n -r "$$hello" -d tcp.port==38443,tls -Y tls.change_cipher_spec -T fields -e frame.number -e tcp.stream -e tls.change_cipher_spec >"$$dir/markers"
	test "$$(wc -l <"$$dir/markers")" = 4
	timeout 10 $(INSPECT) "$$hello" --decode tls 38443 --tsv tcp.stream,tls.change_cipher_spec --where tls.change_cipher_spec |
	  tail -n+2 | diff -u "$$dir/markers" -
	timeout 10 $(INSPECT) "$$hello" --decode tls 38443 --where 'tls.record.content_type==21' |
	  jq -es 'map(.packet)==[23,25,null] and .[-1].visible_alerts==0 and all(.[:-1][]; .["tls.control.status"]==2 and (has("tls.alert_message.desc")|not))'
	timeout 10 $(INSPECT) "$$hello" --follow 14 --full --tls |
	  jq -es '[.[]|select(.content_type==21)] | length==2 and all(.[]; .control_status==2 and (has("alert_description")|not))'

verify:
	test -s "$(DIR)/peer.pcap"
	dir="$(DIR)"
	peer="$$dir/peer.pcap"
	ulimit -s 4096
	timeout 10 $(TSHARK) -n -r "$$peer" -d tcp.port==18444,tls -Y tls.alert_message -T fields -e frame.number -e tcp.stream -e tls.alert_message.level -e tls.alert_message.desc >"$$dir/reference"
	cut -f3,4 "$$dir/reference" | cmp - <(printf '2\t70\n2\t120\n2\t48\n')
	timeout 10 $(INSPECT) "$$peer" --decode tls 18444 --tsv tcp.stream,tls.alert_message.level,tls.alert_message.desc --where 'tls.alert_message.fatal=true && tls.control.status=1' |
	  tail -n+2 | diff -u "$$dir/reference" -
	timeout 10 $(INSPECT) "$$peer" --decode tls 18444 --where 'tls.alert_message && !flow.reverse=true' |
	  jq -es 'length==2 and .[0]["tls.alert_message.desc"]==48 and .[-1].fatal_alerts==3 and .[-1].visible_alerts==3'
	for command in '--tls' '--full --tls'; do
	    timeout 10 $(INSPECT) "$$peer" --follow 1 $$command |
	      jq -es '[.[]|select(.content_type==21)] | length==1 and .[0].from=="b" and .[0].alert_level==2 and .[0].alert_description==70 and .[0].alert_fatal'
	done
	timeout 10 $(INSPECT) "$$peer" --follow 1 --large --decode tls --tsv tcp.stream,tls.alert_message.level,tls.alert_message.desc --where tls.alert_message |
	  tail -n+2 | cmp - <(head -1 "$$dir/reference")
