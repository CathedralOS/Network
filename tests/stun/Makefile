SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
TURNSERVER ?= turnserver
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/stun/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/stun-peer tests/stun/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/stun-peer/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; \
	  $(TURNSERVER) -n --stun-only --no-cli --no-tcp --no-tls --no-dtls --no-rfc5780 --fingerprint \
	    --listening-ip 127.0.0.1 --listening-ip ::1 --relay-ip 127.0.0.1 --relay-ip ::1 --listening-port 30630 \
	    --relay-threads 1 --pidfile "$$PWD/peer.pid" --userdb "$$PWD/peer.db" --log-file stdout >peer.log 2>&1 & peer=$$!; \
	  sleep .4; kill -0 "$$peer" || { cat peer.log; exit 1; }; timeout 10 ../stun </dev/null
