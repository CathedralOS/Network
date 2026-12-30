SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
UNBOUND ?= /usr/sbin/unbound
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/svcb/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/svcb tests/svcb/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/svcb/peer.XXXXXXXX"); \
	  cp tests/svcb/unbound.conf "$$d"; cd "$$d"; \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & pid=$$!; \
	  cleanup() { kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; rm -rf "$$d"; }; \
	  trap cleanup EXIT; sleep .35; kill -0 "$$pid" || { cat unbound.log; exit 1; }; \
	  timeout 10 ../svcb </dev/null || { cat unbound.log; exit 1; }; \
	  sed -n 's/^.*info: 127\.0\.0\.1 \(.* IN\)$$/\1/p' unbound.log | \
	    diff -u <(printf '%s\n' 'svc.fixture.test. HTTPS IN' 'alias.fixture.test. HTTPS IN' 'other.fixture.test. SVCB IN') -
