SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/scheduled/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/scheduled tests/scheduled/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/scheduled/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/scheduled/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; \
	  head -c 65536 /dev/zero >public/cancel; cp public/cancel public/expire; head -c 8192 /dev/zero >public/survive; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:pool.fixture.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; sleep .3; kill -0 "$$pid"; code=0; \
	  G_DEBUG=fatal-warnings timeout 25 $(TRACE) ../scheduled "$$PWD/peer.pem" </dev/null || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat seen.log; exit "$$code"; fi; \
	  cut -d ' ' -f2- seen.log | LC_ALL=C sort | diff -u expected.txt -; \
	  test "$$(grep -vE ' /(start|check) ' seen.log | cut -d ' ' -f1 | sort -u | wc -l)" = 1

trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/scheduled/connect.log)" = 3
	test "$$(grep -c 'sin_port=htons(30786).*inet_addr("127.0.0.2")' build/scheduled/connect.log)" = 3
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 3) }' build/scheduled/connect.log
