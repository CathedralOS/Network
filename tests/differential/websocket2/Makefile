# Independent Node HTTP/2 and ws peer. Default tests need only the
# checked-in capture. The optional live run needs the peer dependencies.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
TEXT2PCAP ?= text2pcap
NODE ?= node
PEER := tests/differential/websocket2
DIR ?= build/differential/websocket2
.PHONY: replay compare live

replay:
	mkdir -p "$(DIR)"
	gzip -dc "$(PEER)/peer.pcap.gz" >"$(DIR)/peer.pcap"
	$(MAKE) -s -f $(PEER)/Makefile compare
	dir=$(DIR)
	ulimit -s 4096
	for scenario in split mask extension reset no-setting late-setting revoked partial pressure; do
		LC_ALL=C awk -v scenario="$$scenario" -f tests/differential/stream-records.awk -f $(PEER)/cases.awk >"$$dir/$$scenario"
		status=0
		timeout 10 $(INSPECT) "$$dir/$$scenario" --decode websocket2 38080 >"$$dir/$$scenario.json" 2>"$$dir/$$scenario.err" || status=$$?
		if test "$$scenario" = pressure; then test $$status = 4; else test $$status = 0; fi
	done
	jq -es '.[0].packet==6 and .[0]."websocket.request_in"==5 and .[1]."websocket.response_in"==7 and
		.[2].packet==9 and .[2]."websocket.start_packet"==8 and .[2]."websocket.payload_length"==2 and .[-1].active_tunnels==1' "$$dir/split.json"
	jq -es '.[-1].stream_invalid==1 and .[-1].frames==0' "$$dir/mask.json"
	jq -es '.[-1].stream_unsupported==1 and .[-1].frames==0' "$$dir/extension.json"
	jq -es '.[2]."websocket2.reset_code"==8 and .[-1].stream_resets==1 and .[-1].frames==0' "$$dir/reset.json"
	for sample in no-setting late-setting; do
		jq -es 'length==2 and .[-1].not_enabled==1 and .[-1].frames==0' "$$dir/$$sample.json"
	done
	jq -es '.[-1].stopped==1 and .[-1].interrupted==1 and .[-1].frames==0' "$$dir/revoked.json"
	jq -es '.[-1].stream_partial==1 and .[-1].frames==1 and .[-1].active_tunnels==0' "$$dir/partial.json"
	jq -es '.[-1].stream_limits==1 and .[-1].offers==128 and .[-1].active_tunnels==128' "$$dir/pressure.json"

compare:
	dir=$(DIR)
	ulimit -s 4096
	peer="$$dir/peer.pcap"
	reader=(timeout 12 $(TSHARK) -n -r "$$peer" -d tcp.port==38086,http2)
	decode=(timeout 10 $(INSPECT) "$$peer" --decode websocket2 38086)
	"$${reader[@]}" -Y 'http2.type==0' -T fields -e tcp.srcport -e http2.type -e http2.streamid -e http2.data.data >"$$dir/envelopes"
	"$${reader[@]}" -Y http2.headers.method -T fields -e http2.headers.method | tr ',' '\n' | grep -c '^CONNECT$$' | grep -x 3
	"$${reader[@]}" -Y http2.headers.status -T fields -e http2.headers.status | tr ',' '\n' | cmp - <(printf '%s\n' 200 200 200 403)
	# TShark can decode the extracted WebSocket octets separately.
	# Compare every frame's opcode, length, FIN and masking by sender.
	: >"$$dir/expected"
	for stream in 1 3; do
		for client in 0 1; do
			awk -v stream="$$stream" -v client="$$client" -f $(PEER)/data.awk "$$dir/envelopes" >"$$dir/stream.hex"
			timeout 10 $(TEXT2PCAP) -q -T 49000,38086 "$$dir/stream.hex" "$$dir/stream.pcapng"
			timeout 10 $(TSHARK) -n -r "$$dir/stream.pcapng" -d tcp.port==38086,websocket \
				-T fields -e websocket.opcode -e websocket.payload_length -e websocket.fin -e websocket.mask |
				awk -F '\t' -v stream="$$stream" -v client="$$client" 'BEGIN { OFS="\t" }
				{
					count=split($$1,opcode,",")
					if (split($$2,size,",")!=count || split($$3,final,",")!=count || split($$4,mask,",")!=count) exit 1
					for (position=1;position<=count;position++)
						print stream,client,opcode[position],size[position],(tolower(final[position])=="true"),(tolower(mask[position])=="true")
				}' >>"$$dir/expected"
		done
	done
	test "$$(wc -l <"$$dir/expected")" = 11
	"$${decode[@]}" --tsv http2.streamid,websocket.client,websocket.opcode,websocket.payload_length,websocket.fin,websocket.mask --where websocket.opcode |
		tail -n+2 | cut -f2- | sort -s -k1,1n -k2,2n | diff -u "$$dir/expected" -
	"$${decode[@]}" | jq -es '.[-1].offers==3 and .[-1].established==2 and .[-1].rejected==1 and .[-1].frames==11 and
		.[-1].closed==2 and .[-1].active_tunnels==0 and .[-1].messages==4 and .[-1].controls==6 and
		.[-1].stream_invalid==0 and .[-1].stream_partial==0 and .[-1].interrupted==0 and
		([.[]|select(.kind=="websocket2_open")|."http2.streamid"]==[1,3]) and
		all(.[]|select(.kind=="websocket2_frame");."websocket.request_in">."websocket2.enabled_in" and ."websocket.response_in">."websocket.request_in") and
		(tostring|test("hello|/first|/second|/refused|127.0.0.1")|not)'
	"$${decode[@]}" --where 'http2.streamid=1 && websocket.message.complete=true && websocket.client=true' |
		jq -es 'length==2 and .[0]."websocket.message.length"==10 and .[0]."websocket.opcode"==0 and .[-1].selected==1'
	"$${decode[@]}" --where 'http2.headers.status=403 && websocket2.kind=4' |
		jq -es 'length==2 and .[0]."http2.streamid"==7'
	for command in '--decode websocket 38086 --where websocket2.kind' '--decode http2 38086 --where websocket.opcode' '--follow 1 --large --decode websocket2'; do
		status=0
		timeout 10 $(INSPECT) "$$peer" $$command >"$$dir/refused" 2>/dev/null || status=$$?
		test "$$status" = 2
		test ! -s "$$dir/refused"
	done

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p "$(DIR)"
	export dir=$$(mktemp -d "$(DIR)/isolated.XXXXXXXX")
	export NODE="$(NODE)"
	timeout 14 unshare --user --map-root-user --net bash -eu -o pipefail <<'LAB'
	ip link set lo up
	build/capture/capture --loopback 38086 128 4 >"$$dir/peer.pcap" 2>"$$dir/stats" &
	monitor=$$!
	sleep .6
	timeout 7 "$$NODE" $(PEER)/peer.cjs
	wait "$$monitor"
	jq -e '.written>0 and .written<128 and .dropped==0 and .interface_dropped==0' "$$dir/stats"
	LAB
	$(MAKE) -s -f $(PEER)/Makefile compare DIR="$$dir"
	echo "Verified $$dir/peer.pcap"
