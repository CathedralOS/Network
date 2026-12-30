SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
UNBOUND ?= /usr/sbin/unbound
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/doh/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/doh tests/doh/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/doh/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/doh/{unbound.conf,peer.conf,expected.txt,queries.txt} "$$d"; cd "$$d"; mkdir replies; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for name in peer wrong; do \
	    ip=127.0.0.1; if [[ $$name == wrong ]]; then ip=192.0.2.3; fi; \
	    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$$ip" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  printf '\000\001\000\001\000\000\000\000\004dual\007fixture\004test\000\000\001\000\001\300\014\000\001\000\001\000\000\000\170\000\004\300\000\002\014' >tail; \
	  (printf '\000\000\205\200'; cat tail) >replies/30684; cp replies/30684 replies/30685; \
	  for p in 30750 30751 30752; do cp replies/30684 replies/$$p; done; \
	  (printf '\000\001\205\200'; cat tail) >replies/30686; (printf '\000\000\207\200'; cat tail) >replies/30687; \
	  head -c 65536 /dev/zero >replies/30688; head -c 65535 /dev/zero >replies/30689; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat unbound.log; exit 1; }; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../doh "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log unbound.log; exit "$$code"; fi; \
	  for attempt in {1..30}; do grep -q "^30689 " observed.log && break; sleep .1; done; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  diff -u expected.txt observed.log; \
	  sed -n 's/^.*info: 127\.0\.0\.1 \(.* IN\)$$/\1/p' unbound.log | diff -u queries.txt -

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/doh/connect.log)" = 31
	test "$$(grep -c 'sin_port=htons(\(3068[0-9]\|3075[0-2]\)).*inet_addr("127.0.0.1")' build/doh/connect.log)" = 31
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 31) }' build/doh/connect.log
