# Reproduce the stored captures inside an otherwise empty namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
NGINX_BIN ?= nginx
export NGINX_BIN
FIXTURES ?= tools/inspect/fixtures
DECODED ?= build/decoded/inspect_decoded
D := build/differential
.PHONY: live check
live:
	$(MAKE) -f tools/capture/Makefile build
	mkdir -p $(D)
	export dir=$$(mktemp -d "$$PWD/$(D)/coding-pairs.XXXXXXXX")
	mkdir "$$dir/public" "$$dir/logs"
	printf 'One response, two protocol versions.\n' >"$$dir/source"
	encode() {
	    case "$$1" in
	        gzip) gzip -n -c ;;
	        deflate) pigz -z -c ;;
	        br) brotli -q 1 -c ;;
	    esac
	}
	for first in gzip deflate br; do
	    for second in gzip deflate br; do
	        encode "$$first" <"$$dir/source" | encode "$$second" >"$$dir/public/$$first-$$second"
	        printf 'location = /%s-%s { add_header Content-Encoding "%s, %s"; }\n' "$$first" "$$second" "$$first" "$$second" >>"$$dir/locations"
	    done
	done
	gzip -n -c "$$dir/source" | head -c -2 | encode br >"$$dir/public/damaged"
	cp "$$dir/public/br-gzip" "$$dir/public/reversed"
	cp "$$dir/public/gzip-br" "$$dir/public/triple"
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
	        include locations;
	        location = /damaged { add_header Content-Encoding "gzip, br"; }
	        location = /reversed { add_header Content-Encoding "gzip, br"; }
	        location = /triple { add_header Content-Encoding "gzip, br, gzip"; }
	    }
	}
	CONF
	timeout 22 unshare --user --map-root-user --net bash -eu <<'LAB'
	test "$$(ip -o link show | awk '{print $$2}')" = 'lo:'
	ip link set lo up
	"$$NGINX_BIN" -p "$$dir/" -g 'user root;' -c nginx.conf >"$$dir/server.log" 2>&1 &
	server=$$!
	trap 'kill "$$server" 2>/dev/null || :' EXIT
	for protocol in http http2; do
	    port=18288; version=--http1.1
	    if test "$$protocol" = http2; then port=18289; version=--http2-prior-knowledge; fi
	    base="http://127.0.0.1:$$port"
	    capture="$$dir/pairs-$$protocol.pcap"
	    timeout 7 build/capture/capture --loopback "$$port" 1024 3 >"$$capture" 2>"$$capture.log" &
	    recorder=$$!
	    sleep .4
	    kill -0 "$$server"
	    kill -0 "$$recorder"
	    timeout 3 curl -q --noproxy '*' -fsS "$$version" "$$base"/{gzip,deflate,br}-{gzip,deflate,br} "$$base"/{damaged,reversed,triple} >/dev/null
	    wait "$$recorder"
	    jq -e '.written>0 and .dropped==0 and .interface_dropped==0 and .failed_packets==0' "$$capture.log"
	    for path in {gzip,deflate,br}-{gzip,deflate,br}; do
	        curl -q --noproxy '*' -fsS "$$version" --compressed "$$base/$$path" >"$$dir/reference"
	        cmp "$$dir/source" "$$dir/reference"
	    done
	done
	LAB
	$(MAKE) -f tests/differential/coding-pairs.mk check FIXTURES="$$dir"

check:
	mkdir -p $(D)
	dir=$$(mktemp -d "$(D)/pair-check.XXXXXXXX")
	printf 'One response, two protocol versions.\n' >"$$dir/source"
	ulimit -s 5632
	for protocol in http http2; do
	    option=
	    if test "$$protocol" = http2; then option=--http2; fi
	    follow=("$(FIXTURES)/pairs-$$protocol.pcap" --follow 1)
	    timeout 10 $(DECODED) "$${follow[@]}" $$option --objects >"$$dir/catalog"
	    jq -se 'length==12 and .[11].content_encoding=="unsupported"' "$$dir/catalog"
	    number=0
	    for first in gzip deflate br; do
	        for second in gzip deflate br; do
	            number=$$((number + 1))
	            jq -se --arg coding "$$first, $$second" --argjson row "$$((number - 1))" '.[$$row].content_encoding == $$coding' "$$dir/catalog"
	            for mode in '' --large; do
	                timeout 10 $(DECODED) "$${follow[@]}" $$mode $$option --decoded "$$number" | cmp - "$$dir/source"
	            done
	        done
	    done
	    for refusal in 10:17 11:17 12:16; do
	        number=$${refusal%:*}
	        for mode in '' --large; do
	            status=0
	            timeout 10 $(DECODED) "$${follow[@]}" $$mode $$option --decoded "$$number" >"$$dir/refused" 2>/dev/null || status=$$?
	            test "$$status" = "$${refusal#*:}"; test ! -s "$$dir/refused"
	            timeout 10 $(DECODED) "$${follow[@]}" $$mode $$option --object "$$number" >"$$dir/stored"
	            test -s "$$dir/stored"
	        done
	    done
	    # A 37-byte body needs a 56-byte intermediate after Brotli.
	    status=0
	    timeout 10 $(DECODED) "$${follow[@]}" --large $$option --decoded 3 --max-bytes 55 >"$$dir/refused" 2>/dev/null || status=$$?
	    test "$$status" = 4; test ! -s "$$dir/refused"
	    timeout 10 $(DECODED) "$${follow[@]}" --large $$option --decoded 3 --max-bytes 56 | cmp - "$$dir/source"
	done
