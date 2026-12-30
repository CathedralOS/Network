# Capture the test proxy's CONNECT leg only inside a private network namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
NGINX_BIN ?= nginx
TINYPROXY ?= tinyproxy
D := build/differential
.PHONY: live offline verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/proxy-peer.XXXXXXXX)
	gzip -dc tests/differential/proxy-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -s -f tests/differential/proxy-peer.mk verify DIR="$$dir"

live:
	$(MAKE) -s -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/proxy-live.XXXXXXXX")
	export recorder="$$PWD/build/capture/capture"
	timeout 240 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo mtu 1500 up
	$(MAKE) -s -f tests/proxy/Makefile check NGINX_BIN="$(NGINX_BIN) -g 'user root;'" TINYPROXY="$(TINYPROXY)" TRACE="bash $$PWD/tests/differential/proxy-record.sh"
	LAB
	$(MAKE) -s -f tests/differential/proxy-peer.mk verify DIR="$$dir"
	echo "Verified $$dir/peer.pcap"

verify:
	ulimit -s 6144
	capture="$(DIR)/peer.pcap"
	proxy() { timeout 10 $(INSPECT) "$$capture" --decode proxy 30660 "$$@"; }
	reference() { timeout 15 $(TSHARK) -n -r "$$capture" -d tcp.port==30660,http -o http.desegment_body:FALSE "$$@"; }
	reference -Y 'http.authorization || http.proxy_authorization || http.cookie' -T fields -e frame.number >"$(DIR)/private"
	test ! -s "$(DIR)/private"
	reference -Y http.response -T fields -e frame.number -e tcp.stream -e http.request_in -e http.response.code -e http.request.uri | sed 's/127[.]0[.]0[.]2://' >"$(DIR)/responses"
	test "$$(wc -l <"$(DIR)/responses")" = 9
	cut -f5 "$(DIR)/responses" | cmp - <(cut -d: -f2 tests/proxy/connect.txt)
	proxy --tsv tcp.stream,proxy.request_in,proxy.response.code,proxy.target_port --where proxy.response | tail -n+2 | cmp - "$(DIR)/responses"
	reference -Y 'tls.handshake.type in {1,2}' -T fields -E occurrence=f -e frame.number -e tcp.stream -e tls.handshake.type -e tls.handshake.length -e tls.record.length >"$(DIR)/hellos"
	test "$$(wc -l <"$(DIR)/hellos")" = 16
	proxy --tsv tcp.stream,tls.handshake.type,tls.handshake.length,tls.record.length --where 'proxy.tunnel=true && proxy.response.code=200 && tls.handshake.type' | tail -n+2 | cmp - "$(DIR)/hellos"
	reference -Y tls.record.length -T fields -e frame.number -e tcp.stream -e tls.record.length >"$(DIR)/lengths"
	awk -F '\t' 'BEGIN {OFS="\t"} NR==FNR {requests[$$2]=$$3; responses[$$2]=$$1; ports[$$2]=$$5; next}
	  {count=split($$3,sizes,",");for(record=1;record<=count;record++) print $$1,$$2,requests[$$2],responses[$$2],ports[$$2],sizes[record]}' "$(DIR)/responses" "$(DIR)/lengths" >"$(DIR)/records"
	proxy --tsv tcp.stream,proxy.request_in,proxy.response_in,proxy.target_port,tls.record.length --where tls.record.length | tail -n+2 | cmp - "$(DIR)/records"
	proxy | jq -es '.[-1].kind=="proxy_summary" and .[-1].non_success==1 and .[-1].tunnels==8 and .[-1].hellos==16 and .[-1].invalid==0 and .[-1].gap==0 and .[0]["proxy.response.code"]==403 and .[0]["proxy.tunnel"]==0 and ([.[]|select(."tcp.stream"==0)]|length)==1 and (tostring|contains("127.0.0.2")|not)'
	proxy --values proxy.target_port --where 'tls.handshake.type=1' | jq -es '.[0].value=="30661" and .[0].occurrences==7 and .[1].value=="30662" and .[1].occurrences==1 and .[2].rows==8'
	timeout 10 $(INSPECT) "$$capture" --conversations >"$(DIR)/flows"
	read -r first stream < <(jq -rs '[.[]|select(.kind=="conversation" and .stream>0 and .tcp.fin_a and .tcp.fin_b and (.tcp.reset|not))][0] | [.first,.stream]|@tsv' "$(DIR)/flows")
	test -n "$$first"
	timeout 10 $(INSPECT) "$$capture" --follow "$$first" --large --decode proxy --tsv tcp.stream,proxy.request_in,proxy.response_in,proxy.target_port,tls.record.length --where tls.record.length | tail -n+2 | cmp - <(awk -v stream="$$stream" '$$2==stream' "$(DIR)/records")
	for arguments in '--decode tls 30660 --where proxy.response' '--decode proxy 30660 --where http.request' '--follow 1 --large --decode proxy --tsv sse.event'; do
	  status=0
	  timeout 10 $(INSPECT) "$$capture" $$arguments >"$(DIR)/refused" 2>/dev/null || status=$$?
	  test "$$status" = 2 && test ! -s "$(DIR)/refused"
	done
