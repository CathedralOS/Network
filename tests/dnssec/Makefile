SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
UNBOUND ?= /usr/sbin/unbound
.PHONY: check trace
check:
	timeout 120 $(OMEGA) --check --verify tests/dnssec/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/dnssec tests/dnssec/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/dnssec/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/dnssec/{unbound.conf,zone,questions.txt} "$$d"; cd "$$d"; \
	  key=$$(ldns-keygen -a ECDSAP256SHA256 -k signed.example.net.); \
	  ldns-signzone zone "$$key"; ldns-verify-zone zone.signed; \
	  sed -i 's/192\.0\.2\.66$$/192.0.2.67/' zone.signed; grep -q '192\.0\.2\.67' zone.signed; \
	  if ldns-verify-zone zone.signed >invalid.log 2>&1; then exit 1; fi; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=OtherRoot -addext basicConstraints=critical,CA:true -keyout other.key -out other.pem; \
	  printf 'subjectAltName=DNS:resolver.fixture.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout peer.key -out leaf.csr; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out peer.pem; \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  mkfifo silent; exec 9<>silent; openssl s_server -quiet -ign_eof -accept 127.0.0.1:30766 -cert peer.pem -key peer.key <silent >silent.log 2>&1 & peers+=($$!); \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat unbound.log; exit 1; }; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../dnssec "$$PWD/ca.pem" "$$PWD/$$key.key" "$$PWD/other.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat unbound.log; exit "$$code"; fi; \
	  sed -n 's/^.* info: \(.* IN\)$$/\1/p' unbound.log | LC_ALL=C sort | uniq -c | awk '{print $$1,$$2,$$3,$$4,$$5}' | diff -u questions.txt -

trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(' build/dnssec/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/dnssec/connect.log)" = 29
	test "$$(grep -c 'sin_port=htons(30765).*inet_addr("127.0.0.1")' build/dnssec/connect.log)" = 27
	test "$$(grep -c 'sin_port=htons(30766).*inet_addr("127.0.0.1")' build/dnssec/connect.log)" = 1
	test "$$(grep -c 'sin6_port=htons(30765).*inet_pton(AF_INET6, "::1"' build/dnssec/connect.log)" = 1
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 29) }' build/dnssec/connect.log
