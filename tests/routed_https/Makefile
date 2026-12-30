SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
UNBOUND ?= /usr/sbin/unbound
.PHONY: check
check:
	$(MAKE) -f tests/routed_https/group/Makefile
	timeout 180 $(OMEGA) --check --verify tests/routed_https/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/routed_https tests/routed_https/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/routed_https/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/routed_https/{unbound.conf,peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir files; \
	  head -c 65536 /dev/zero > files/full; cp files/full files/slow; head -c 1048576 /dev/zero > files/large; printf "*" >> files/large; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for name in peer app edge; do \
	    identity="DNS:$$name.fixture.test"; if [[ $$name == peer ]]; then identity=IP:127.0.0.1,DNS:resolver.fixture.test; fi; \
	    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -www -accept 127.0.0.2:30703 -cert app.pem -key app.key >legacy.log 2>&1 & peers+=($$!); \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n' >files/chunks; \
	  printf 'HTTP/1.1 200 OK\r\nConnection: close\r\n\r\ndone' >files/closed; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 256\r\nConnection: close\r\n\r\nshort' >files/short; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\n\r\n3\r\none\r\n2\r\n\nt\r\n3\r\nwo\n\r\n0\r\nSet-Cookie: invalid\r\n\r\n' >files/records; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\none\r\n5\r\ntwo' >files/partial; \
	  printf 'HTTP/1.1 304 Not Modified\r\nContent-Length: 5000\r\n\r\n' >files/empty; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 2\r\n\r\nxx' >files/malformed; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 0\r\n' >files/oversized; \
	  for i in {1..3}; do printf 'X-Long: %06000d\r\n' "$$i" >>files/oversized; done; printf '\r\n' >>files/oversized; \
	  (cd files; exec openssl s_server -quiet -HTTP -alpn http/1.1 -accept 127.0.0.2:30706 -cert ../app.pem -key ../app.key) >frames.log 2>&1 & peers+=($$!); \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat unbound.log legacy.log frames.log; exit 1; }; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../routed_https "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log unbound.log legacy.log frames.log; exit "$$code"; fi; \
	  for attempt in {1..30}; do [[ $$(grep -c "GET /slow " observed.log) == 3 ]] && break; sleep .1; done; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  diff -u expected.txt observed.log; test "$$(cat wide.log)" = "/wide 8295 200"; \
	  sed -n 's/^.*info: 127\.0\.0\.1 \(.* IN\)$$/\1/p' unbound.log >queries.txt; \
	  LC_ALL=C sort queries.txt | uniq -c | awk '{print $$1,$$2,$$3,$$4}' | diff -u ../../../tests/routed_https/questions.txt -

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/routed_https/connect.log)" = 155
	test "$$(grep -c 'sin_port=htons(30700).*inet_addr("127.0.0.1")' build/routed_https/connect.log)" = 82
	test "$$(grep -c 'sin_port=htons(30707).*inet_addr("127.0.0.1")' build/routed_https/connect.log)" = 14
	test "$$(grep -c 'sin_port=htons(30701).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 31
	test "$$(grep -c 'sin_port=htons(3070[235]).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 4
	test "$$(grep -c 'sin_port=htons(30706).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 11
	test "$$(grep -c 'sin_port=htons(30708).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 2
	test "$$(grep -c 'sin_port=htons(30709).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(30710).*inet_addr("127.0.0.2")' build/routed_https/connect.log)" = 5
	test "$$(grep -c 'sin6_port=htons(3070[14]).*inet_pton(AF_INET6, "::1"' build/routed_https/connect.log)" = 3
	test "$$(grep -c 'sin6_port=htons(30710).*inet_pton(AF_INET6, "::1"' build/routed_https/connect.log)" = 2
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 155) }' build/routed_https/connect.log
