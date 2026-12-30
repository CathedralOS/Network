# Curl against nghttpd's cleartext echo service. Only live enters a
# fresh network namespace. Default comparisons replay checked-in bytes.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
CAPTURE ?= build/capture/capture
TSHARK ?= tshark
EDITCAP ?= editcap
NGHTTPD ?= nghttpd
CURL ?= curl
export NGHTTPD CURL CAPTURE
D ?= build/differential
.PHONY: offline live verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d "$(D)/h2-upload.XXXXXXXX")
	gzip -dc tests/differential/http2-upload.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/http2-upload.mk verify DIR="$$dir"

# Build the optional Linux capture tool before using this target.
live:
	mkdir -p $(D)
	export dir=$$(mktemp -d "$(D)/h2-upload-live.XXXXXXXX")
	mkdir "$$dir/public"
	printf 'head only\n' >"$$dir/public/info"
	head -c 24209 /dev/zero | tr '\000' P >"$$dir/post"
	head -c 49301 /dev/zero | tr '\000' U >"$$dir/put"
	timeout 15 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo mtu 1500 up
	ip link set lo gso_max_size 32768 gro_max_size 32768
	"$$NGHTTPD" --no-tls --echo-upload -a 127.0.0.1 -d "$$dir/public" 38084 >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 8 "$$CAPTURE" --loopback 38084 4096 3 >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .3
	origin=http://127.0.0.1:38084
	opts=(--noproxy '*' -sS --max-time 4 --http2-prior-knowledge -w '%{http_version} %{response_code} %{method} %{num_connects}\n')
	timeout 7 "$$CURL" -q "$${opts[@]}" --data-binary @"$$dir/post" "$$origin/create?fixture=local" -o "$$dir/post.reply" \
	  --next "$${opts[@]}" -T "$$dir/put" "$$origin/replace?fixture=local" -o "$$dir/put.reply" \
	  --next "$${opts[@]}" -I "$$origin/info" -o "$$dir/head.reply" \
	  --next "$${opts[@]}" "$$origin/absent" -o "$$dir/get.reply" >"$$dir/requests"
	wait "$$recorder"
	LAB
	printf '2 200 POST 1\n2 200 PUT 0\n2 200 HEAD 0\n2 404 GET 0\n' | cmp - "$$dir/requests"
	jq -e '.written>0 and .dropped==0 and .interface_dropped==0 and .failed_packets==0' "$$dir/capture.log"
	cmp "$$dir/post" "$$dir/post.reply"
	cmp "$$dir/put" "$$dir/put.reply"
	$(MAKE) -s -f tests/differential/http2-upload.mk verify DIR="$$dir"
	cmp "$$dir/get.reply" "$$dir/body-4"
	echo "Peer and capture logs in $$dir"

verify:
	ulimit -s 4096
	dir="$(DIR)"
	peer="$$dir/peer.pcap"
	read_capture=(timeout 15 $(TSHARK) -n -2 -r "$$peer" -d tcp.port==38084,http2)
	"$${read_capture[@]}" -Y 'http2.headers.method' -E occurrence=l -T fields \
		-e frame.number -e http2.streamid -e http2.headers.method -e http2.headers.path |
		sed 's/?.*//' >"$$dir/requests.reference"
	test "$$(wc -l <"$$dir/requests.reference")" = 4
	"$${read_capture[@]}" -Y 'http2.headers.status' -E occurrence=l -T fields \
		-e http2.streamid -e http2.request_in -e http2.headers.status >"$$dir/status.reference"
	for mode in '--decode http2 38084' '--follow 1 --large --decode http2'; do
		timeout 10 $(INSPECT) "$$peer" $$mode --tsv http2.streamid,http2.headers.method,http2.headers.path --where http2.headers.method |
			tail -n+2 | diff -u "$$dir/requests.reference" -
		timeout 10 $(INSPECT) "$$peer" $$mode --tsv http2.streamid,http2.request_in,http2.response.status --where 'http2.complete=true' |
			tail -n+2 | cut -f2- | diff -u "$$dir/status.reference" -
	done
	timeout 10 $(INSPECT) "$$peer" --decode http2 38084 --where 'http2.complete=true' |
		jq -es '.[-1].conversations==1 and .[-1].requests==4 and .[-1].complete==4 and .[-1].pending==0 and
			[.[]|.["http2.response.request_method"]//empty]==["POST","PUT","HEAD","GET"] and
			.[0]["http2.response_bytes"]==24209 and .[1]["http2.response_bytes"]==49301 and
			.[2]["http2.response_bytes"]==0 and .[3]["http2.response.status"]==404 and
			(tostring|test("fixture=|/create|/replace")|not)'
	ordinal=0
	while read -r packet stream method path; do
		((++ordinal))
		# On this connection a packet's application frames refer to
		# a single request. Pure window updates stay out of the subset.
		"$${read_capture[@]}" -Y "http2.streamid==$$stream && http2.type in {0,1,9}" -T fields -e frame.number -e tcp.segment |
			tr ',\t' '\n' | sed '/^$$/d' | sort -nu >"$$dir/ids"
		timeout 10 $(EDITCAP) -F pcap -r "$$peer" "$$dir/expected" $$(cat "$$dir/ids")
		timeout 10 $(INSPECT) "$$peer" --decode http2 38084 --capture-exchanges \
			--where "http2.complete=true && http2.response.request_method=$$method && http2.response.request_path=$$path" |
			cmp - "$$dir/expected"
		timeout 10 $(INSPECT) "$$peer" --follow 1 --large --http2 --object "$$ordinal" >"$$dir/body-$$ordinal"
		if test "$$method" = HEAD; then
			test ! -s "$$dir/body-$$ordinal"
			continue
		fi
		# TShark exports the reassembled body on the final DATA frame.
		od -An -v -tx1 "$$dir/body-$$ordinal" | tr -d ' \n' >"$$dir/body.hex"
		test -s "$$dir/body.hex"
		for side in srcport dstport; do
			if test "$$side" = dstport && test "$$method" = GET; then continue; fi
			"$${read_capture[@]}" -Y "tcp.$$side==38084 && http2.streamid==$$stream && http2.flags.end_stream==1 && http2.data.data" \
				-T fields -E occurrence=l -e http2.data.data | tr -d ':\n\r' | cmp - "$$dir/body.hex"
		done
	done <"$$dir/requests.reference"
