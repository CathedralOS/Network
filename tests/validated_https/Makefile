SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
UNBOUND ?= /usr/sbin/unbound
BINARY := validated_https
BUILD_PROFILE :=
PEER_PREFIX :=
.PHONY: check trace quic quic-trace
check: verify
quic: BUILD_PROFILE := --profile quic
quic: PEER_PREFIX := quic-
quic: BINARY := validated_quic
check quic:
	timeout 180 $(OMEGA) build $(BUILD_PROFILE) --build-dir build/$(BINARY) tests/validated_https/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/$(BINARY)/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/validated_https/groups.awk tests/dnssec/unbound.conf tests/validated_https/$(PEER_PREFIX){peer.conf,expected.txt,questions.txt} "$$d"; \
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
	    if [[ $$name == app ]]; then identity="$$identity,DNS:short.signed.example.net"; fi; \
	    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  mkdir public; printf '%04096d' 1 >public/late; ln public/late public/expiry; head -c 131073 /dev/zero >public/blue; \
	  $(NGINX_BIN) -p "$$PWD/" -c $(PEER_PREFIX)peer.conf -e stderr & peers+=($$!); \
	  $(UNBOUND) -d -c "$$PWD/unbound.conf" >unbound.log 2>&1 & peers+=($$!); \
	  mkfifo silent; exec 9<>silent; openssl s_server -quiet -ign_eof -accept 127.0.0.1:30766 -cert peer.pem -key peer.key <silent >silent.log 2>&1 & peers+=($$!); \
	  sleep .4; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat unbound.log; exit 1; }; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../$(BINARY) "$$PWD/ca.pem" "$$PWD/$$key.key" "$$PWD/other.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log unbound.log; exit "$$code"; fi; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  if [[ -z "$(PEER_PREFIX)" ]]; then awk -f ../../../tests/validated_https/multiplex.awk multiplex.log || { cat multiplex.log; exit 1; }; fi; \
	  awk -f groups.awk groups.log || { cat groups.log; exit 1; }; \
	  if [[ -n "$(PEER_PREFIX)" ]]; then LC_ALL=C sort -o observed.log observed.log; fi; \
	  diff -u $(PEER_PREFIX)expected.txt observed.log; \
	  sed -n 's/^.* info: \(.* IN\)$$/\1/p' unbound.log | LC_ALL=C sort | uniq -c | awk '{print $$1,$$2,$$3,$$4,$$5}' | diff -u $(PEER_PREFIX)questions.txt -

.PHONY: verify
verify:
	timeout 180 $(OMEGA) --check --verify tests/validated_https/build.omg </dev/null

# The next DoT lookup must never start while the previous origin is open,
# even after a refused refill or a callback outliving its signed TTL.
define check_release
awk -F '[(),]' '/connect\(.*htons\(3076[56]\)/ && held { exit 1 } /connect\(.*htons\(3076[78]\)|bind\(.*AF_INET/ { origin[$$2]=1; held++ } /close\(.*= 0$$/ && origin[$$2] { delete origin[$$2]; held-- } END { if (held) exit 1 }' $(1)
endef

trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	$(call check_release,build/validated_https/connect.log)
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/validated_https/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/validated_https/connect.log)" = 92
	test "$$(grep -c 'sin_port=htons(30765).*inet_addr("127.0.0.1")' build/validated_https/connect.log)" = 58
	test "$$(grep -c 'sin_port=htons(30766).*inet_addr("127.0.0.1")' build/validated_https/connect.log)" = 2
	test "$$(grep -c 'sin_port=htons(30767).*inet_addr("127.0.0.2")' build/validated_https/connect.log)" = 26
	test "$$(grep -c 'sin_port=htons(30768).*inet_addr("127.0.0.2")' build/validated_https/connect.log)" = 1
	test "$$(grep -c 'sin6_port=htons(30767).*inet_pton(AF_INET6, "::1"' build/validated_https/connect.log)" = 5
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 92) }' build/validated_https/connect.log

quic-trace: TRACE = strace -f -qq -e trace=connect,bind,close,sendto,sendmsg,sendmmsg -o ../connect.log
quic-trace: quic
	$(call check_release,build/validated_quic/connect.log)
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/validated_quic/connect.log)" = 32
	test "$$(grep -c 'sin_port=htons(30765).*inet_addr("127.0.0.1")' build/validated_quic/connect.log)" = 31
	test "$$(grep -c 'sin_port=htons(30766).*inet_addr("127.0.0.1")' build/validated_quic/connect.log)" = 1
	test "$$(grep -c 'bind(.*sa_family=AF_INET' build/validated_quic/connect.log)" = 20
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/validated_quic/connect.log | grep -Ev 'sin_port=htons\(30767\).*inet_addr\("127.0.0.2"\)|sin6_port=htons\(30767\).*inet_pton\(AF_INET6, "::1"'
	awk -F '[(),]' '/(connect|bind)\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 52) }' build/validated_quic/connect.log
