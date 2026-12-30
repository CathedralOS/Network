SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
UNBOUND ?= /usr/sbin/unbound
.PHONY: check trace
check:
	timeout 180 $(OMEGA) --check --verify tests/validated_https/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/validated_https tests/validated_https/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/validated_https/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/dnssec/unbound.conf tests/validated_https/{peer.conf,expected.txt,questions.txt} "$$d"; \
	  cat tests/dnssec/zone tests/validated_https/records >"$$d/zone"; cd "$$d"; \
	  key=$$(ldns-keygen -a ECDSAP256SHA256 -k signed.example.net.); \
	  ldns-signzone zone "$$key"; ldns-verify-zone zone.signed; \
	  sed -i 's/2001:db8::66$$/2001:db8::67/' zone.signed; grep -q '2001:db8::67' zone.signed; \
	  if ldns-verify-zone zone.signed >invalid.log 2>&1; then exit 1; fi; \
	  for root in ca other; do \
	    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$$root" -addext basicConstraints=critical,CA:true -keyout "$$root.key" -out "$$root.pem"; \
	  done; \
	  for name in peer app edge; do \
	    identity="$$name.signed.example.net"; if [[ $$name == peer ]]; then identity=resolver.fixture.test; fi; \
	    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  mkfifo silent; exec 9<>silent; openssl s_server -quiet -ign_eof -accept 127.0.0.1:30766 -cert peer.pem -key peer.key <silent >silent.log 2>&1 & peers+=($$!); \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat unbound.log; exit 1; }; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../validated_https "$$PWD/ca.pem" "$$PWD/$$key.key" "$$PWD/other.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log unbound.log; exit "$$code"; fi; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  diff -u expected.txt observed.log; \
	  sed -n 's/^.* info: \(.* IN\)$$/\1/p' unbound.log | LC_ALL=C sort | uniq -c | awk '{print $$1,$$2,$$3,$$4,$$5}' | diff -u questions.txt -

trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/validated_https/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/validated_https/connect.log)" = 34
	test "$$(grep -c 'sin_port=htons(30765).*inet_addr("127.0.0.1")' build/validated_https/connect.log)" = 22
	test "$$(grep -c 'sin_port=htons(30766).*inet_addr("127.0.0.1")' build/validated_https/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(30767).*inet_addr("127.0.0.2")' build/validated_https/connect.log)" = 6
	test "$$(grep -c 'sin_port=htons(30768).*inet_addr("127.0.0.2")' build/validated_https/connect.log)" = 1
	test "$$(grep -c 'sin6_port=htons(30767).*inet_pton(AF_INET6, "::1"' build/validated_https/connect.log)" = 4
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 34) }' build/validated_https/connect.log
