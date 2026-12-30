SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
GTLSSERVER ?= gtlsserver
NGINX_BIN ?= nginx
.PHONY: check
check:
	timeout 150 $(OMEGA) --check --verify tests/alt_svc/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/alt_svc tests/alt_svc/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/alt_svc/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/alt_svc/peer.conf "$$d/"; cd "$$d"; mkdir public; \
	  printf 'alternate h3!' >public/asset.html; printf 'text/html\thtml\n' >types; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=localhost -addext subjectAltName=DNS:localhost -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(GTLSSERVER) --mime-types-file=types -d public 127.0.0.1 35447 peer.key peer.pem >quic.log 2>&1 & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; \
	  timeout 20 $(TRACE) ../alt_svc "$$PWD/peer.pem" </dev/null || { code=$$?; cat access.log; tail -8 quic.log; exit "$$code"; }; \
	  printf 'localhost localhost:35446 /discover 200\n' | cmp - access.log; \
	  test "$$(grep -Fc '[:method: GET]' quic.log)" = 1; \
	  grep -Fq '[:authority: localhost:35446]' quic.log; \
	  grep -Fq '[:path: /asset.html]' quic.log; \
	  grep -Fq '[alt-used: localhost:35447]' quic.log
