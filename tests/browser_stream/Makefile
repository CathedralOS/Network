SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/browser_stream/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/browser_stream tests/browser_stream/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/browser_stream/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/browser_stream/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; \
	  printf '%0131072d' 1 >public/large; printf '%04096d' 1 >public/stalled; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:xn--bcher-kva.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; sleep .3; kill -0 "$$pid"; code=0; \
	  G_DEBUG=fatal-warnings timeout 25 $(TRACE) ../browser_stream "$$PWD/peer.pem" </dev/null >transcript || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat seen.log; exit "$$code"; fi; diff -u expected.txt seen.log; printf 'typed upload\n' | cmp - public/save; \
	  printf 'first\nsecond\nhead\nscope\nbinary\n' | cmp - transcript; printf 'scope\nbinary\n' | cmp - public/channel

trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/browser_stream/connect.log)" = 13
	test "$$(grep -c 'sin_port=htons(30782).*inet_addr("127.0.0.2")' build/browser_stream/connect.log)" = 13
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 13) }' build/browser_stream/connect.log
