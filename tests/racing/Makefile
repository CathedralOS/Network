SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/racing/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/live-racing tests/racing/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/live-racing/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/racing/{peer.conf,expected.txt} "$$d"; cd "$$d"; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; code=0; timeout 15 $(TRACE) ../racing </dev/null || code=$$?; \
	  diff -u expected.txt observed.log; exit "$$code"

.PHONY: trace
trace: TRACE = strace -o ../syscalls -e trace=socket,connect,getsockopt,ppoll,close
trace: check
	test "$$(grep -c '^socket(' build/live-racing/syscalls)" = 10
	test "$$(grep -c '^close(' build/live-racing/syscalls)" = 10
	test "$$(grep -c '^connect(.*EINPROGRESS' build/live-racing/syscalls)" = 10
	grep -q 'ppoll(.*POLLOUT.*POLLOUT.*], 2,' build/live-racing/syscalls
	grep -q 'SO_ERROR, \[ECONNREFUSED\]' build/live-racing/syscalls
