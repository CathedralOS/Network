SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
UNBOUND ?= /usr/sbin/unbound
.PHONY: check build-dot
build-dot:
	timeout 180 $(OMEGA) --check --verify tests/dot/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/dot tests/dot/build.omg </dev/null

check: build-dot
	@umask 077; d=$$(mktemp -d "$$PWD/build/dot/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/dot/unbound.conf "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  printf 'subjectAltName=DNS:resolver.fixture.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=wrong.fixture.test -keyout peer.key -out leaf.csr; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out peer.pem; \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -www -accept 127.0.0.1:30741 -cert peer.pem -key peer.key >legacy.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -www -alpn dot -accept 127.0.0.1:30742 -cert peer.pem -key peer.key >slow.log 2>&1 & peers+=($$!); \
	  printf '\x00\x23\x00\x00\x87\x80\x00\x01\x00\x00\x00\x00\x00\x00\x04dual\x07fixture\x04test\x00\x00\x01\x00\x01' >30744.bin; \
	  printf '\x00\x23\x00\x01\x85\x80\x00\x01\x00\x00\x00\x00\x00\x00\x04dual\x07fixture\x04test\x00\x00\x01\x00\x01' >30745.bin; \
	  printf '\x00\x01x' >30746.bin; printf '\x00\x80partial' >30747.bin; \
	  for p in 30744 30745 30746 30747; do \
	    openssl s_server -quiet -no_ign_eof -alpn dot -accept "127.0.0.1:$$p" -cert peer.pem -key peer.key <"$$p.bin" >"$$p.req" 2>"$$p.log" & peers+=($$!); \
	  done; \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat *.log; exit 1; }; done; \
	  code=0; timeout 25 $(TRACE) ../dot "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat *.log; wc -c *.req; exit "$$code"; fi; \
	  sed -n 's/^.*info: \(127\.0\.0\.1\|::1\) \(.* IN\)$$/\1 \2/p' unbound.log >queries.txt; \
	  diff -u ../../../tests/dot/expected.txt queries.txt

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=socket,connect,close -o ../connect.log
trace: check
	test "$$(grep -c "socket(AF_INET" build/dot/connect.log)" = 24
	test "$$(grep -c "SOCK_DGRAM" build/dot/connect.log)" = 0
	test "$$(grep -c 'sa_family=AF_INET' build/dot/connect.log)" = 24
	test "$$(grep -c 'sin_port=htons(30740).*inet_addr("127.0.0.1")' build/dot/connect.log)" = 15
	test "$$(grep -c 'sin6_port=htons(30740).*inet_pton(AF_INET6, "::1"' build/dot/connect.log)" = 2
	for port in 30741 30742 30743 30744 30745 30746 30747; do \
	  test "$$(grep -c "sin_port=htons($$port).*inet_addr(\"127.0.0.1\")" build/dot/connect.log)" = 1; \
	done
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 24) }' build/dot/connect.log
