SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
WEBSOCKETD ?= websocketd
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/websocket/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/ws tests/websocket/build.omg </dev/null
	@$(WEBSOCKETD) --address=127.0.0.1 --port=19421 /bin/cat >build/ws-peer.log 2>&1 & peer=$$!; \
	  trap 'kill "$$peer" 2>/dev/null || :; wait "$$peer" || :' EXIT; \
	  sleep .3; kill -0 "$$peer"; timeout 12 build/ws/ws </dev/null
