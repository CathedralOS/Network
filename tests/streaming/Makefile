SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
NGHTTPD ?= nghttpd
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/streaming/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/streaming tests/streaming/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/streaming/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/streaming/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; mkfifo public/stall; \
	  head -c 131072 /dev/zero >public/compressed; cp public/compressed public/slow; cp public/compressed public/cancel; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n' >public/chunked; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n999\r\nbad\r\n' >public/broken; \
	  printf 'HTTP/1.1 304 Not Modified\r\nContent-Length: 65535\r\nConnection: close\r\n\r\n' >public/unchanged; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\nshort' >public/short; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: unsupported\r\nConnection: close\r\n\r\nprivate' >public/unsupported; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n' >public/head; \
	  (cat public/head; printf 'plaintext') >public/bad; gzip -nc public/compressed >member; \
	  (cat public/head; head -c -4 member) >public/truncated; (cat public/head member; printf 'extra') >public/trailing; \
	  (cat public/head; head -c -8 member; printf '\000\000\000\000'; tail -c 4 member) >public/corrupt; \
	  (cat public/head; seq 1 10000 | gzip -nc) >public/stored; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(NGHTTPD) -a 127.0.0.1 -d public 30673 peer.key peer.pem >h2.log 2>&1 & peers+=($$!); \
	  (cd public; exec openssl s_server -quiet -HTTP -accept 127.0.0.1:30672 -key ../peer.key -cert ../peer.pem) >legacy.log 2>&1 & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 30 ../streaming "$$PWD/peer.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log legacy.log; exit "$$code"; fi; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  diff -u expected.txt observed.log; printf '\000\377\001\000' | cmp - public/save
