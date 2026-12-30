SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/pinned_pool/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/pinned_pool tests/pinned_pool/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/pinned_pool/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/pinned_pool/{peer.conf,expected.txt} "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for name in app numeric; do \
	    identity="DNS:app.fixture.test,DNS:next.fixture.test,DNS:xn--bcher-kva.app.fixture.test"; if [[ $$name == numeric ]]; then identity=IP:127.0.0.2; fi; \
	    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; \
	  sleep .3; kill -0 "$$pid"; code=0; HTTPS_PROXY=http://127.0.0.3:30771 ALL_PROXY=http://127.0.0.3:30771 NO_PROXY= G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../pinned_pool "$$PWD/ca.pem" </dev/null || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  awk '{ if (!seen[$$1]) seen[$$1]=++n; $$1=seen[$$1]; print }' observed.log >requests; \
	  if [[ $$code != 0 ]]; then cat requests; exit "$$code"; fi; diff -u expected.txt requests

trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/pinned_pool/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/pinned_pool/connect.log)" = 98
	test "$$(grep -c 'sin_port=htons(30771).*inet_addr("127.0.0.2")' build/pinned_pool/connect.log)" = 85
	test "$$(grep -c 'sin_port=htons(30773).*inet_addr("127.0.0.2")' build/pinned_pool/connect.log)" = 1
	test "$$(grep -c 'sin6_port=htons(30772).*inet_pton(AF_INET6, "::1"' build/pinned_pool/connect.log)" = 12
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 98) }' build/pinned_pool/connect.log
