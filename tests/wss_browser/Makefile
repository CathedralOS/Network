SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
WEBSOCKETD ?= websocketd
.PHONY: check
check:
	timeout 150 $(OMEGA) --check --verify tests/wss_browser/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/wss_browser tests/wss_browser/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/wss_browser/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/wss_browser/{peer.conf,expected.txt} "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:xn--bcher-kva.fixture.test,DNS:sibling.fixture.test -keyout peer.key -out peer.pem; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=sibling.fixture.test -addext subjectAltName=DNS:sibling.fixture.test -keyout sibling.key -out sibling.pem; \
	  cat peer.pem sibling.pem >ca.pem; \
	  printf 'add_header X-Overflow "%s" always;\n' {1..65} >overflow.conf; \
	  $(WEBSOCKETD) --sameorigin --address=127.0.0.1 --port=30788 /bin/cat >socket.log 2>&1 & peers+=($$!); \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat socket.log; exit 1; }; done; \
	  HTTPS_PROXY=http://127.0.0.1:30789 ALL_PROXY=http://127.0.0.1:30789 NO_PROXY= G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../wss_browser "$$PWD/ca.pem" </dev/null >echoed || { code=$$?; cat observed.log socket.log; exit "$$code"; }; \
	  printf echo | cmp - echoed; diff -u expected.txt observed.log

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/wss_browser/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/wss_browser/connect.log)" = 20
	test "$$(grep -c 'sin_port=htons(30787).*inet_addr("127.0.0.2")' build/wss_browser/connect.log)" = 19
	test "$$(grep -c 'sin_port=htons(30787).*inet_addr("127.0.0.3")' build/wss_browser/connect.log)" = 1
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 20) }' build/wss_browser/connect.log
