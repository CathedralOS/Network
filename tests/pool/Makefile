SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check
check:
	timeout 150 $(OMEGA) --check --verify tests/pool/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/pool tests/pool/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/pool/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/pool/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; \
	  head -c 65536 /dev/zero >public/slow; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; \
	  sleep .3; kill -0 "$$pid"; code=0; G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../pool "$$PWD/peer.pem" </dev/null || code=$$?; \
	  for attempt in {1..30}; do grep -q ' /slow ' observed.log && break; sleep .1; done; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat observed.log; exit "$$code"; fi; \
	  awk '{ if (!seen[$$1]) seen[$$1]=++n; $$1=seen[$$1]; print }' observed.log >requests; awk 'BEGIN { for (round_number=1; round_number<=1024; round_number++) print "19", round_number, ". HTTP/2.0 /big 200 -" }' >>expected.txt; \
	  printf '%s\n' '20 1 . HTTP/2.0 /start 200 -' '20 2 . HTTP/2.0 /slow 200 user=alice' >>expected.txt; \
	  diff -u expected.txt requests

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/pool/connect.log)" = 21
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 21) }' build/pool/connect.log
