# Complete HTTP/2 exchanges are a set of frame spans, not the whole
# interval between request and response.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
D ?= build/differential
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap

.PHONY: check
check:
	ulimit -s 4096
	dir=$(D)/http2-capture
	mkdir -p "$$dir"
	gzip -dc tests/differential/http2-timing.pcap.gz >"$$dir/timing"
	gzip -dc tests/differential/http2-peer.pcap.gz >"$$dir/peer"
	# The fixture has client WINDOW_UPDATE frames. Only client HEADERS
	# and server response frames contribute to stream 3. Ask TShark
	# for all component TCP packets too, then compare original bytes.
	timeout 15 $(TSHARK) -n -2 -r "$$dir/peer" -d tcp.port==38082,http2 \
		-Y 'http2.streamid==3 && (tcp.srcport==38082 || http2.headers.method)' -T fields -e frame.number -e tcp.segment |
		tr ',\t' '\n' | sed '/^$$/d' | sort -nu >"$$dir/ids"
	test "$$(wc -l <"$$dir/ids")" = 83
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/peer" "$$dir/expected" $$(cat "$$dir/ids")
	timeout 15 $(INSPECT) "$$dir/peer" --decode http2 38082 --capture-exchanges --where 'http2.streamid=3 && http2.complete=true' |
		cmp - "$$dir/expected"
	# Packet 24 also contains frames for stream 3. Every contributing
	# packet is copied intact, including the split request on 18 and 20.
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/timing" "$$dir/expected" 18 20 24
	for where in 'http2.streamid=5 && http2.type=1' 'http2.type=9' 'http2.request_in=18 && http2.response.request_path=/a && http2.complete=true'; do
		timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --capture-exchanges --where "$$where" |
			cmp - "$$dir/expected"
	done
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/timing" "$$dir/reset" 14 26
	timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --capture-exchanges --where 'http2.reset=true' | cmp - "$$dir/reset"
	timeout 10 $(INSPECT) "$$dir/timing" --decode http2 38082 --capture-exchanges --where 'http2.type=4' | cmp - <(head -c24 "$$dir/timing")
	# Preserve original stream numbers and interface metadata on reuse.
	{ cat "$$dir/timing"; tail -c+25 "$$dir/timing"; } >"$$dir/twice"
	count=$$(timeout 10 $(TSHARK) -n -r "$$dir/timing" -T fields -e frame.number | wc -l)
	timeout 10 $(EDITCAP) -F pcapng -a "$$((count+24)):shared" "$$dir/twice" "$$dir/comments"
	timeout 10 $(INSPECT) "$$dir/comments" --decode http2 38082 --capture-exchanges --where 'tcp.stream=1 && http2.streamid=5' >"$$dir/second"
	timeout 10 $(INSPECT) "$$dir/comments" --capture --where "frame.number in {$$((count+18)),$$((count+20)),$$((count+24))}" | cmp - "$$dir/second"
	timeout 10 $(TSHARK) -n -r "$$dir/second" -Y frame.comment -T fields -e frame.number -e frame.comment | cmp - <(printf '3\tshared\n')
	for scenario in upload batch history; do
		LC_ALL=C awk -v scenario="$$scenario" -f tests/differential/stream-records.awk -f tests/differential/http2-requests.awk >"$$dir/$$scenario"
	done
	# A shared request packet, an unrelated response (4), DATA spanning
	# two packets, then response and request trailers with CONTINUATION.
	timeout 10 $(EDITCAP) -F pcap -r "$$dir/upload" "$$dir/expected" 3 5-10
	for where in 'http2.response.request_method=POST' 'http2.type=0' 'http2.headers.trailer=true'; do
		timeout 10 $(INSPECT) "$$dir/upload" --decode http2 38080 --capture-exchanges --where "$$where" |
			cmp - "$$dir/expected"
	done
	timeout 10 $(EDITCAP) -F pcap "$$dir/upload" "$$dir/gap" 5
	timeout 10 $(EDITCAP) -F pcap "$$dir/upload" "$$dir/missing" 10
	for sample in gap missing batch history; do
		expected=10
		case "$$sample" in batch|history) expected=4 ;; esac
		status=0
		timeout 20 $(INSPECT) "$$dir/$$sample" --decode http2 38080 --capture-exchanges --where 'http2.streamid=1' >"$$dir/refused" 2>/dev/null || status=$$?
		test "$$status" = "$$expected"
		test ! -s "$$dir/refused"
	done
