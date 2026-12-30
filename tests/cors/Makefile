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
	  trap cleanup EXIT; cp tests/cors/{peer.conf,expected.txt,pinned.txt} "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1,DNS:fixture.test,DNS:xn--bcher-kva.fixture.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; code=0; HTTPS_PROXY=http://127.0.0.1:30572 ALL_PROXY=http://127.0.0.1:30572 NO_PROXY= G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../cors "$$PWD/peer.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log pinned.log; exit "$$code"; fi; \
	  diff -u expected.txt observed.log; diff -u pinned.txt pinned.log

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/live-cors/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/live-cors/connect.log)" = 26
	test "$$(grep -c 'sin_port=htons(30570).*inet_addr("127.0.0.1")' build/live-cors/connect.log)" = 14
	test "$$(grep -c 'sin_port=htons(30571).*inet_addr("127.0.0.2")' build/live-cors/connect.log)" = 12
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 26) }' build/live-cors/connect.log
