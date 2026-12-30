SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
BROTLI ?= brotli
.PHONY: check
check:
	timeout 150 $(OMEGA) --check --verify tests/resources/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/resources tests/resources/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/resources/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/resources/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir -p public/styles; \
	  printf '.first{}.other{}' | $(BROTLI) -q 5 -c >public/styles/packed.css; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; \
	  sleep .3; kill -0 "$$pid"; code=0; G_DEBUG=fatal-warnings timeout 30 ../resources "$$PWD/peer.pem" </dev/null || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat observed.log; exit "$$code"; fi; \
	  cut -d ' ' -f 2- observed.log | LC_ALL=C sort >requests; diff -u expected.txt requests; \
	  test "$$(sed -n '2,7p' observed.log | cut -d ' ' -f 1 | sort -u | wc -l)" = 1; \
	  test "$$(sed -n '9,10p' observed.log | cut -d ' ' -f 1 | sort -u | wc -l)" = 1
