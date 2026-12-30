# A local nginx stream exercises the same fixture as the Cathedral guest.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
NGINX_BIN ?= nginx
export NGINX_BIN
D := build/differential
.PHONY: offline live verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/sse-peer.XXXXXXXX)
	gzip -dc tests/differential/sse-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -C "$$dir" -f "$$PWD/examples/events/peer.mk" prepare MODE=allowed
	$(MAKE) -s -f tests/differential/sse-peer.mk verify DIR="$$dir"

# Only the newly created network namespace can carry fixture traffic.
live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d $(D)/sse-live.XXXXXXXX)
	$(MAKE) -s -C "$$dir" -f "$$PWD/examples/events/peer.mk" prepare MODE=allowed
	cp examples/events/nginx.conf "$$dir/nginx.conf"
	timeout 16 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo mtu 1500 up
	"$$NGINX_BIN" -g "user root;" -p "$$PWD/$$dir/" -c nginx.conf -e stderr >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 10 build/capture/capture --loopback 18181 128 7 >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .4
	kill -0 "$$peer"
	kill -0 "$$recorder"
	for prior in initial second final; do
	  id="Last-Event-ID:"
	  if test "$$prior" != initial; then id="Last-Event-ID: $$prior"; fi
	  timeout 8 curl -q -fsS --noproxy '*' --http1.1 -H 'Host: omega.invalid:18181' -H 'Accept: text/event-stream' -H 'Cache-Control: no-cache' -H "$$id" -o "$$dir/$$prior.body" http://127.0.0.1:18181/events
	done
	wait "$$recorder"
	cmp "$$dir/site/initial.sse" "$$dir/initial.body"
	cmp "$$dir/site/continued.sse" "$$dir/second.body"
	test ! -s "$$dir/final.body"
	LAB
	$(MAKE) -s -f tests/differential/sse-peer.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

verify:
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 >"$(DIR)/events.jsonl"
	timeout 10 $(TSHARK) -n -r "$(DIR)/peer.pcap" -d tcp.port==18181,http -Y http.response -T fields -e tcp.stream -e http.request_in -e frame.number -e http.response.code -e http.content_type -e http.content_length >"$(DIR)/responses.tsv"
	cut -f4,5,6 "$(DIR)/responses.tsv" | cmp - <(printf '200\ttext/event-stream\t6127\n200\ttext/event-stream\t41\n204\t\t\n')
	awk -F '\t' 'BEGIN{OFS="\t"} {print $$3,$$1,$$2,$$4,$$6}' "$(DIR)/responses.tsv" >"$(DIR)/http.reference"
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode http 18181 --tsv tcp.stream,http.request_in,http.response.code,http.content_length --where http.response | tail -n+2 | cmp - "$(DIR)/http.reference"
	mkdir "$(DIR)/objects"
	timeout 10 $(TSHARK) -n -r "$(DIR)/peer.pcap" -d tcp.port==18181,http -q --export-objects http,"$(DIR)/objects" >/dev/null
	cmp "$(DIR)/site/initial.sse" "$(DIR)/objects/events"
	cmp "$(DIR)/site/continued.sse" "$(DIR)/objects/events(1)"
	# The first event arrives while the HTTP response is still open.
	finish=$$(head -1 "$(DIR)/responses.tsv" | cut -f3)
	start=$$(head -1 "$(DIR)/events.jsonl" | jq -e '.packet')
	test "$$start" -lt "$$finish"
	jq -es 'length==4 and .[-1].conversations==3 and .[-1].ended==2 and .[-1].stop_204==1 and .[-1].discarded_tails==1 and .[-1].events==3 and .[-1].data_bytes==24 and .[-1].fin==3 and (tostring|contains("progress") or contains("second") or contains("started") or contains("forgotten")|not)' "$(DIR)/events.jsonl"
	timeout 10 $(EDITCAP) -r "$(DIR)/peer.pcap" "$(DIR)/prefix.pcapng" "1-$$start"
	timeout 10 $(INSPECT) "$(DIR)/prefix.pcapng" --decode sse 18181 | jq -es 'length==2 and .[0]["sse.number"]==1 and .[0]["sse.retry_ms"]==150 and .[1].open==1 and .[1].ended==0'
	ulimit -s 6144
	timeout 10 $(INSPECT) "$(DIR)/prefix.pcapng" --decode sse 18181 --tsv sse.data --where 'sse.event=progress' | tail -n+2 | cut -f2 | cmp - <(echo started)
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --tsv sse.data,sse.id | tail -n+2 | cut -f2- | cmp - <(printf 'started\tfirst\nleft\\x0aright\tsecond\nresumed\tfinal\n')
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.id=second && sse.data=left\x0aright' | jq -es 'length==2 and .[0]["sse.number"]==2 and (.[0]|has("sse.data")|not)'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.data=Started || sse.data=incomplete' | jq -es 'length==1 and .[0].selected==0'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --tsv tcp.stream,sse.number,sse.event,sse.id,sse.data_length,sse.retry_ms | tail -n+2 | cut -f2- | cmp - <(printf '0\t1\tprogress\tfirst\t7\t150\n0\t2\tmessage\tsecond\t10\t150\n1\t1\tcomplete\tfinal\t7\t\n')
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.id endswith "ond" && sse.event startswith "mess"' | jq -es 'length==2 and .[0]["sse.number"]==2 and .[1].selected==1'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.id=second && sse.event=message && sse.data_length>=10' | jq -es 'length==2 and .[0]["sse.number"]==2 and .[1].selected==1'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.id=Second || sse.event=Progress' | jq -es 'length==1 and .[0].selected==0'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --values sse.data_length | jq -es '.[0].value=="7" and .[0].occurrences==2 and .[1].value=="10" and .[1].occurrences==1'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --follow 1 --large --decode sse --tsv sse.event,sse.id | tail -n+2 | cut -f2- | cmp - <(printf 'progress\tfirst\nmessage\tsecond\n')
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.data contains "ft\x0ari" && sse.data endswith "ght"' | jq -es 'length==2 and .[0]["sse.number"]==2'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --decode sse 18181 --where 'sse.data startswith "prog" || sse.data contains "second"' | jq -es 'length==1 and .[0].selected==0'
	for args in '--decode sse 18181 --values sse.data' '--decode http 18181 --tsv sse.data' '--decode sse 18181 --values sse.id' '--decode http 18181 --where sse.event' '--decode sse 18181 --where http.request'; do
	    status=0
	    timeout 10 $(INSPECT) "$(DIR)/peer.pcap" $$args >"$(DIR)/refused" 2>/dev/null || status=$$?
	    test "$$status" = 2 && test ! -s "$(DIR)/refused"
	done

	# The same checks run against a fresh nginx peer in the isolated lab.
	timeout 10 $(INSPECT) "$(DIR)/prefix.pcapng" --timeline sse:18181,mqtt:19883 --where 'sse.event=progress' | \
	  jq -es 'length==2 and .[0].service=="sse" and .[0]."sse.number"==1 and .[-1].sse_streams==1 and .[-1].sse_ended==0'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --timeline sse:18181,mqtt:19883 --reorder --where 'sse.id || mqtt.topic' | \
	  jq -es 'length==4 and .[-1].sse_events==3 and .[-1].sse_data_bytes==24 and .[-1].sse_ended==2 and .[-1].sse_stop_204==1 and .[-1].sse_discarded_tails==1 and (tostring|test("started|resumed|progress|second|forgotten")|not)'
	timeout 10 $(INSPECT) "$(DIR)/peer.pcap" --timeline sse:18181,mqtt:19883 --tsv sse.data,sse.id,mqtt.topic --where sse.number | \
	  tail -n+2 | cut -f7- | cmp - <(printf 'started\tfirst\t\nleft\\x0aright\tsecond\t\nresumed\tfinal\t\n')
