# Recreate independent compressed objects in a fresh loopback namespace.
# Run from the repository root after the optional encoded.mk suite.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
NGINX_BIN ?= nginx
NGHTTP ?= nghttp
TSHARK ?= tshark
DECODED ?= build/decoded/inspect_decoded
export NGINX_BIN NGHTTP
D := build/differential
.PHONY: live verify
live:
	$(MAKE) -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/large-coded.XXXXXXXX")
	mkdir "$$dir/public" "$$dir/logs"
	seq 1 400000 >"$$dir/plain"
	gzip -n -c "$$dir/plain" >"$$dir/public/gzip"
	pigz -z -c "$$dir/plain" >"$$dir/public/deflate"
	brotli -q 1 -c "$$dir/plain" >"$$dir/public/brotli"
	for file in "$$dir/public/"*; do test "$$(wc -c <"$$file")" -gt 262144; done
	cat >"$$dir/nginx.conf" <<'CONF'
	daemon off;
	pid logs/peer.pid;
	master_process off;
	error_log stderr;
	events {}
	http {
	    access_log off;
	    client_body_temp_path body;
	    proxy_temp_path proxy;
	    fastcgi_temp_path fastcgi;
	    scgi_temp_path scgi;
	    uwsgi_temp_path uwsgi;
	    server {
	        listen 127.0.0.1:18288;
	        listen 127.0.0.1:18289 http2;
	        root public;
	        limit_rate 2m;
	        location = /gzip { add_header Content-Encoding gzip; }
	        location = /deflate { add_header Content-Encoding deflate; }
	        location = /brotli { add_header Content-Encoding br; }
	    }
	}
	CONF
	timeout 22 unshare --user --map-root-user --net bash -eu <<'LAB'
	test "$$(ip -o link show | awk '{print $$2}')" = 'lo:'
	ip link set lo mtu 8192 up
	ip link set lo gso_max_size 32768 gro_max_size 32768
	"$$NGINX_BIN" -p "$$dir/" -g 'user root;' -c nginx.conf >"$$dir/server.log" 2>&1 &
	server=$$!
	trap 'kill "$$server" 2>/dev/null || :' EXIT
	for port in 18288 18289; do
	    timeout 9 build/capture/capture --loopback "$$port" 4096 6 >"$$dir/$$port.pcap" 2>"$$dir/$$port.log" &
	    recorder=$$!
	    sleep .4
	    kill -0 "$$server"
	    kill -0 "$$recorder"
	    base="http://127.0.0.1:$$port"
	    if test "$$port" = 18288; then
	        timeout 5 curl --noproxy '*' -fsS --http1.1 "$$base/gzip" "$$base/deflate" "$$base/brotli" >/dev/null
	    else
	        timeout 5 "$$NGHTTP" --no-dep -nv "$$base/gzip" "$$base/deflate" "$$base/brotli" >"$$dir/client.log" 2>&1
	    fi
	    wait "$$recorder"
	done
	LAB
	$(MAKE) -f tests/differential/large-coded.mk verify DIR="$$dir"

verify:
	dir="$(DIR)"
	test -s "$$dir/plain"
	size=$$(wc -c <"$$dir/plain")
	for port in 18288 18289; do
	    jq -e '.written>0 and .dropped==0 and .interface_dropped==0 and .failed_packets==0' "$$dir/$$port.log"
	    option=; protocol=http
	    if test "$$port" = 18289; then option=--http2; protocol=http2; fi
	    reference=$$(mktemp -d "$$dir/reference.XXXXXXXX")
	    timeout 30 $(TSHARK) -n -r "$$dir/$$port.pcap" -d tcp.port==$$port,$$protocol -q --export-objects http,"$$reference"
	    follow=("$$dir/$$port.pcap" --follow 1 --large $$option)
	    web=(timeout 10 $(DECODED) "$$dir/$$port.pcap" --decode web "$$port")
	    "$${web[@]}" --transfers | jq -se 'length==4 and .[-1].transfers==3 and .[-1].pending==0 and .[-1].overlap==0'
	    timeout 10 $(DECODED) "$${follow[@]}" --objects >"$$dir/$$port.jsonl"
	    jq -se 'length==3 and all(.[]; .length>262144)' "$$dir/$$port.jsonl"
	    for name in gzip deflate brotli; do
	        coding="$$name"
	        if test "$$name" = brotli; then coding=br; fi
	        number=$$(jq -r --arg coding "$$coding" 'select(.content_encoding==$$coding)|.number' "$$dir/$$port.jsonl")
	        cmp "$$dir/plain" "$$reference/$$name"
	        filter="web.response.request_path=/$$name"
	        "$${web[@]}" --object --where "$$filter" | cmp - "$$dir/public/$$name"
	        "$${web[@]}" --decoded --max-bytes "$$size" --where "$$filter" | cmp - "$$reference/$$name"
	        status=0
	        "$${web[@]}" --decoded --max-bytes "$$((size - 1))" --where "$$filter" >"$$dir/refused" 2>/dev/null || status=$$?
	        test $$status = 4
	        test ! -s "$$dir/refused"
	        timeout 10 $(DECODED) "$${follow[@]}" --object "$$number" | cmp - "$$dir/public/$$name"
	        timeout 10 $(DECODED) "$${follow[@]}" --decoded "$$number" --max-bytes "$$size" | cmp - "$$reference/$$name"
	        status=0
	        timeout 10 $(DECODED) "$${follow[@]}" --decoded "$$number" --max-bytes "$$((size - 1))" >"$$dir/refused" 2>/dev/null || status=$$?
	        test $$status = 4
	        test ! -s "$$dir/refused"
	    done
	done
