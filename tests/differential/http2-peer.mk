# Invoke from the root after make inspect. Default checks are offline.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
EDITCAP ?= editcap
NGHTTP ?= nghttp
NGHTTPD ?= nghttpd
export NGHTTP NGHTTPD
D := build/differential
.PHONY: offline live verify

offline:
	mkdir -p $(D)
	dir=$$(mktemp -d $(D)/h2-peer.XXXXXXXX)
	gzip -dc tests/differential/http2-peer.pcap.gz >"$$dir/peer.pcap"
	$(MAKE) -f tests/differential/http2-peer.mk verify DIR="$$dir"
	# Removing stream 1's final DATA also disqualifies the already
	# completed second object. No output may precede the transport check.
	timeout 10 $(EDITCAP) -F pcapng "$$dir/peer.pcap" "$$dir/gap.pcapng" 970
	rc=0
	timeout 10 $(INSPECT) "$$dir/gap.pcapng" --follow 1 --large --http2 --object 2 >"$$dir/refused" 2>/dev/null || rc=$$?
	test $$rc = 9
	test ! -s "$$dir/refused"

# A fresh user and network namespace owns the loopback interface.
# Fail closed if namespace creation or capture is unavailable.
live:
	$(MAKE) -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d $(D)/h2-live.XXXXXXXX)
	mkdir "$$dir/public"
	head -c 1310720 /dev/zero | tr '\000' A >"$$dir/public/alpha"
	head -c 327719 /dev/zero | tr '\000' B >"$$dir/public/beta"
	timeout 15 unshare --user --map-root-user --net bash -eu <<'LAB'
	ip link set lo mtu 1500 up
	ip link set lo gso_max_size 32768 gro_max_size 32768
	"$$NGHTTPD" --no-tls -a 127.0.0.1 -d "$$dir/public" 38082 >"$$dir/server.log" 2>&1 &
	peer=$$!
	trap 'kill "$$peer" 2>/dev/null || :' EXIT
	timeout 8 build/capture/capture --loopback 38082 4096 3 >"$$dir/peer.pcap" 2>"$$dir/capture.log" &
	recorder=$$!
	sleep .3
	timeout 7 "$$NGHTTP" -w 12 --no-dep -nv http://127.0.0.1:38082/alpha http://127.0.0.1:38082/beta >"$$dir/client.log" 2>&1
	wait "$$recorder"
	LAB
	jq -e '.written>0 and .dropped==0 and .interface_dropped==0 and .failed_packets==0' "$$dir/capture.log"
	$(MAKE) -f tests/differential/http2-peer.mk verify DIR="$$dir"
	cmp "$$dir/public/alpha" "$$dir/first"
	cmp "$$dir/public/beta" "$$dir/second"

verify:
	test -s "$(DIR)/peer.pcap"
	peer="$(DIR)/peer.pcap"
	mkdir "$(DIR)/tshark"
	timeout 20 $(TSHARK) -n -r "$$peer" -d tcp.port==38082,http2 -q --export-objects http,"$(DIR)/tshark"
	timeout 20 $(TSHARK) -n -r "$$peer" -d tcp.port==38082,http2 -Y 'http2.data.data' -T fields -e http2.streamid -e http2.type -e http2.length |
	  awk -F'\t' '{n=split($$1,stream,","); split($$2,type,","); split($$3,size,","); for (i=1;i<=n;i++) if(type[i]=="0" && size[i]>0){parts[stream[i]]++; total[stream[i]]+=size[i]}} END{for(id in parts) print id "\t" parts[id] "\t" total[id]}' | sort -n >"$(DIR)/parts"
	ulimit -s 3072
	timeout 10 $(INSPECT) "$$peer" --follow 1 --large --http2 --objects >"$(DIR)/catalog"
	jq -es 'map([.number,.method,.status,.length])==[[1,"GET",200,1310720],[2,"GET",200,327719]] and all(.[];.parts>64)' "$(DIR)/catalog"
	jq -r '[.stream,.parts,.length]|@tsv' "$(DIR)/catalog" | cmp - "$(DIR)/parts"
	timeout 10 $(INSPECT) "$$peer" --follow 1 --large --http2 --object 1 >"$(DIR)/first"
	timeout 10 $(INSPECT) "$$peer" --follow 1 --large --http2 --object 2 >"$(DIR)/second"
	cmp "$(DIR)/first" "$(DIR)/tshark/alpha"
	cmp "$(DIR)/second" "$(DIR)/tshark/beta"
	head -c 1310720 /dev/zero | tr '\000' A | cmp - "$(DIR)/first"
	head -c 327719 /dev/zero | tr '\000' B | cmp - "$(DIR)/second"

	$(MAKE) -s -f tests/differential/http2-timing.mk compare DIR="$(DIR)"
	timeout 15 $(INSPECT) "$$peer" --decode http2 38082 --where 'http2.complete=true && http2.elapsed && http2.type==0' |
	  jq -es '(map(select(.kind=="http2_frame") | [.["http2.streamid"],.["http2.response_bytes"]]) | sort)==[[1,1310720],[3,327719]] and .[-1].requests==2 and .[-1].complete==2 and .[-1].pending==0'
