SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/http_retry/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/http_retry tests/http_retry/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/http_retry/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/http_retry/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; \
	  printf '%0131072d' 1 >public/large; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; sleep .3; kill -0 "$$pid"; code=0; \
	  G_DEBUG=fatal-warnings timeout 25 $(TRACE) ../http_retry "$$PWD/peer.pem" </dev/null || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat seen.log; exit "$$code"; fi; diff -u expected.txt seen.log

trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/http_retry/connect.log)" = 7
	test "$$(grep -c 'sin_port=htons(30783).*inet_addr("127.0.0.1")' build/http_retry/connect.log)" = 7
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 7) }' build/http_retry/connect.log
