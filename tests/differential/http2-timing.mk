# HTTP/2 response timing, cancellation and trailers on private loopback.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
NGHTTPD ?= nghttpd
EDITCAP ?= editcap
export NGHTTPD
D := build/differential
.PHONY: offline live verify

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/h2-timing.XXXXXXXX")
	echo "$$dir"
	mkdir "$$dir/public"
	printf 'alpha' >"$$dir/public/a"
	printf 'beta' >"$$dir/public/b"
	timeout 15 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	"$$NGHTTPD" --no-tls -a 127.0.0.1 -d "$$dir/public" --trailer 'x-finished: yes' 38082 >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	build/capture/capture --loopback 38082 128 4 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	sleep .5
	kill -0 "$$peer" || { cat "$$dir/server.log"; exit 1; }
	exec 3<>/dev/tcp/127.0.0.1/38082
	# Prior knowledge, SETTINGS, then three literal GET header blocks.
	# Hold stream 1 open while 3 and 5 finish in independent records.
	printf 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\4\0\0\0\0\0' >&3
	printf '\0\0\x0d\1\4\0\0\0\1\x82\x86\1\5local\4\2/a' >&3
	printf '\0\0\x0d\1\5\0\0\0\3\x82\x86\1\5local\4\2/b' >&3
	printf '\0\0\x09\1\1\0\0\0\5\x82\x86\1\5local' >&3
	printf '\0\0\4\x09\4\0\0\0\5\4\2/a' >&3
	sleep .1
	# Acknowledge settings and cancel stream 1.
	printf '\0\0\0\4\1\0\0\0\0\0\0\4\3\0\0\0\0\1\0\0\0\x08' >&3
	timeout .3 cat <&3 >"$$dir/received" || test $$? = 124
	exec 3>&-
	wait "$$monitor"
	jq -e '.written>0 and .written<128 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f tests/differential/http2-timing.mk verify DIR="$$dir"

offline:
	mkdir -p $(D)/h2-timing
	gzip -dc tests/differential/http2-timing.pcap.gz >$(D)/h2-timing/peer.pcap
	$(MAKE) -s -f tests/differential/http2-timing.mk verify DIR=$(D)/h2-timing

	ulimit -s 3072
	dir=$(D)/h2-timing
	# Stream 5 starts in packet 18, before its CONTINUATION in packet 20.
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --tsv http2.streamid,http2.request_in,http2.request_number,http2.response_number,http2.time_ticks --where 'http2.time>0.000240 && http2.time<0.001' |
	  tail -n+2 | cmp - <(printf '24\t3\t16\t3\t3\t251\n24\t5\t18\t4\t4\t241\n')
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --follow 1 --large --decode http2 --tsv http2.streamid,http2.request_in,http2.time --where http2.time |
	  tail -n+2 | diff -u "$$dir/timing.reference" -
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --values http2.response_bytes --where 'http2.complete=true' |
	  jq -es '.[-2].kind=="field_summary" and .[-2].rows==2 and .[-2].packets==1 and ([.[0].value,.[1].value]|sort)==["4","5"]'

	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --latency --by http2.headers.status |
	  jq -es '.[0].value=="200" and .[0].samples==2 and .[0].mean=="0.000246000" and .[-2].field=="http2.time" and .[-2].samples==2 and .[-2].missing==0 and .[-2].excluded==13'
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --follow 1 --large --decode http2 --latency --by http2.streamid --where 'http2.streamid==5' |
	  jq -es '.[0].value=="5" and .[0].samples==1 and .[0].mean=="0.000241000" and .[-2].samples==1 and .[-2].missing==0'
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --latency --where 'http2.complete=true || http2.reset=true' |
	  jq -es '.[-2].samples==0 and .[-2].excluded==3 and .[-2].missing==0'
	# Remove the second request before later streams start.
	$(EDITCAP) "$$dir/peer.pcap" "$$dir/gap" 16
	timeout 10 $(INSPECT) "$$dir/gap" --decode http2 38082 --where 'http2.history_lost && !http2.request_in' |
	  jq -es '.[-1].gap==1 and .[-1].selected==6 and .[-1].complete==0'
	# Clear packet 24's fractional timestamp. Links remain valid.
	cp "$$dir/peer.pcap" "$$dir/backward"
	printf '\0\0\0\0' | dd of="$$dir/backward" bs=1 seek=2053 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/backward" --decode http2 38082 --where 'http2.time_reversed && !http2.time && !http2.elapsed && http2.request_in' |
	  jq -es '.[-1].selected==6 and .[-1].complete==2'
	timeout 10 $(INSPECT) "$$dir/backward" --decode http2 38082 --latency |
	  jq -es '.[-2].samples==0 and .[-2].missing==2 and .[-2].excluded==13'
	# Reuse stream 1 instead of opening stream 3. Only stream 5 can finish.
	cp "$$dir/peer.pcap" "$$dir/repeated"
	printf '\1' | dd of="$$dir/repeated" bs=1 seek=1415 conv=notrunc status=none
	timeout 10 $(INSPECT) "$$dir/repeated" --decode http2 38082 --where 'http2.sequence_invalid || http2.unmatched' |
	  jq -es '.[0].packet==16 and .[-1].stream_errors==1 and .[-1].complete==1 and .[-1].selected==5'
	timeout 10 $(INSPECT) "$$dir/repeated" --decode http2 38082 --latency --by http2.headers.status |
	  jq -es '.[0].value=="200" and .[0].samples==1 and .[0].missing==1 and .[-2].missing==1 and .[-2].samples==1'
	for key in http2.headers.path http2.time tls.record.length; do
	    result=0
	    timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --latency --by "$$key" >"$$dir/bad" 2>/dev/null || result=$$?
	    test $$result = 2 && test ! -s "$$dir/bad"
	done

verify:
	test -s "$(DIR)/peer.pcap"
	dir="$(DIR)"
	ulimit -s 3072
	$(MAKE) -s -f tests/differential/http2-timing.mk compare DIR="$$dir"
	decode=(timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082)
	"$${decode[@]}" --where 'http2.complete=true || http2.reset=true' |
	  jq -es 'length==4 and (map(select(.["http2.complete"]==1) | [.["http2.streamid"],.["http2.response_bytes"],.["http2.headers.trailer"]]) | sort)==[[3,4,1],[5,5,1]] and
	    any(.[]; .["http2.streamid"]==1 and .["http2.type"]==3 and .["http2.argument"]==8 and .["http2.reset"]==1 and .["http2.complete"]==0 and (has("http2.time")|not)) and
	    .[-1].stream_resets==1 and .[-1].requests==3 and .[-1].responses==2 and .[-1].complete==2 and .[-1].pending==0 and .[-1].stream_errors==0'
	"$${decode[@]}" --where 'http2.type=0 && http2.response_headers_in && http2.request_in' |
	  jq -es '.[-1].selected==2 and all(.[:-1][]; .["http2.response_bytes"]==.["http2.data.length"] and .["http2.complete"]==0)'

.PHONY: compare
compare:
	ulimit -s 3072
	dir="$(DIR)"
	timeout 15 $(TSHARK) -n -2 -r "$$dir/peer.pcap" -d tcp.port==38082,http2 -Y http2.time -T json --no-duplicate-keys |
	  jq -r -f tests/differential/http2-times.jq >"$$dir/timing.reference"
	test "$$(wc -l <"$$dir/timing.reference")" = 2
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --tsv http2.streamid,http2.request_in,http2.time --where http2.time |
	  tail -n+2 | diff -u "$$dir/timing.reference" -
	# Each of the two HTTP/2 streams has a single final status.
	cut -f2,4 "$$dir/timing.reference" | sort -n >"$$dir/means.reference"
	timeout 10 $(INSPECT) "$$dir/peer.pcap" --decode http2 38082 --latency --by http2.streamid |
	  jq -r 'select(.kind=="latency_group") | [.value,.mean] | @tsv' | sort -n | diff -u "$$dir/means.reference" -
