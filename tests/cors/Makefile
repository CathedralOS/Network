SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/cors/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/live-cors tests/cors/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/live-cors/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/cors/{peer.conf,expected.txt} "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; code=0; timeout 30 ../cors "$$PWD/peer.pem" </dev/null || code=$$?; \
	  diff -u expected.txt observed.log; exit "$$code"
