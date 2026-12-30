SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
NSS_WRAPPER ?= /usr/lib/x86_64-linux-gnu/libnss_wrapper.so
.PHONY: check
check:
	timeout 150 $(OMEGA) --check --verify tests/strict/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/strict tests/strict/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/strict/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/strict/{peer.conf,expected.txt} "$$d"; cd "$$d"; \
	  test -r "$(NSS_WRAPPER)"; printf '127.0.0.1 fixture.test child.fixture.test badfixture.test\n' >hosts; \
	  NSS_WRAPPER_HOSTS="$$PWD/hosts" LD_PRELOAD="$(NSS_WRAPPER)" getent ahostsv4 child.fixture.test | grep -q '^127\.0\.0\.1 '; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:fixture.test,DNS:child.fixture.test,DNS:badfixture.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; \
	  sleep .3; kill -0 "$$pid"; code=0; \
	  G_DEBUG=fatal-warnings timeout 30 $(TRACE) env NSS_WRAPPER_HOSTS="$$PWD/hosts" LD_PRELOAD="$(NSS_WRAPPER)" ../strict "$$PWD/peer.pem" </dev/null || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat observed.log; exit "$$code"; fi; \
	  diff -u expected.txt observed.log

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/strict/connect.log)" = 14
	test "$$(grep -c 'sin_port=htons(30720).*inet_addr("127.0.0.1")' build/strict/connect.log)" = 14
