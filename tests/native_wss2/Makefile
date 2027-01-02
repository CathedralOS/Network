# Live verification of 100% pure-Omega static RFC 8441 WebSocket-over-HTTP/2 + TLS 1.3
# (`hosted/native_wss2`) against independent Node.js (`nghttp2` + `ws`) peers across
# 2-cert ECDSA P-256, ECDSA P-384, and RSA-2048 chains, all three TLS 1.3 AEAD suites,
# IPv4 and IPv6 loopback, multiplexed streams, fragmented UTF-8 + PING/PONG, subprotocol
# negotiation, and every refusal path (zero OpenSSL, zero libsoup, zero libc).
#
# Run from the repository root:
#   make -f tests/native_wss2/Makefile check
#   make -f tests/native_wss2/Makefile trace
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
NODE ?= node
ISOLATED ?= 0
TRACE ?= 0
ifeq ($(ISOLATED),1)
ENTER :=
LOOPBACK := test "$$(awk -F: 'NR>2{gsub(/ /,"",$$1); print $$1}' /proc/net/dev)" = lo
else
ENTER := unshare --user --map-root-user --net
LOOPBACK := ip link set lo up
endif
D := build/native_wss2
BIN := $(D)/native_wss2_fixture

.PHONY: check trace run
check:
	timeout 180 $(OMEGA) --check --verify hosted/native_wss2/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_wss2/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D) tests/native_wss2/build.omg </dev/null
	$(MAKE) -f tests/native_wss2/Makefile ISOLATED=$(ISOLATED) TRACE=$(TRACE) run

trace:
	$(MAKE) -f tests/native_wss2/Makefile ISOLATED=$(ISOLATED) TRACE=1 check

run:
	@echo "=== ELF dynamic libraries (must be 100% static pure-Omega) ==="
	out=$$(ldd $(BIN) 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	export NODE="$(NODE)"
	export NODE_PATH="$${NODE_PATH:-/usr/share/nodejs}"
	export TRACE="$(TRACE)"
	timeout 45 $(ENTER) bash -eu -o pipefail <<'LAB'
	$(LOOPBACK)
	umask 077
	directory=$$(mktemp -d "$$PWD/$(D)/isolated.XXXXXXXX")
	root=$$PWD
	cd "$$directory"
	cleanup() {
	  if [[ -n $${peer:-} ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi
	  rm -rf "$$directory"
	}
	trap cleanup EXIT
	printf 'subjectAltName=DNS:echo.fixture.test\nextendedKeyUsage=serverAuth\n' >san.cnf

	# 1. 2-cert ECDSA P-256 chain (Root CA -> Intermediate CA -> Leaf)
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null
	openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=WSS2P256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null
	openssl req -new -key p256_inter.key -subj /CN=WSS2P256Inter -out p256_inter.csr 2>/dev/null
	openssl x509 -req -in p256_inter.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 2 -extfile <(printf 'basicConstraints=critical,CA:TRUE\n') -out p256_inter.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_leaf.key 2>/dev/null
	openssl req -new -key p256_leaf.key -subj /CN=echo.fixture.test -out p256_leaf.csr 2>/dev/null
	openssl x509 -req -in p256_leaf.csr -CA p256_inter.pem -CAkey p256_inter.key -CAcreateserial -days 1 -extfile san.cnf -out p256_leaf.pem 2>/dev/null
	cat p256_leaf.pem p256_inter.pem >p256_chain.pem
	p256_ca_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong.key 2>/dev/null
	wrong_p256_hex=$$(openssl pkey -in p256_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')

	# 2. 2-cert ECDSA P-384 chain (Root CA -> Intermediate CA -> Leaf)
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null
	openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=WSS2P384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null
	openssl req -new -key p384_inter.key -subj /CN=WSS2P384Inter -out p384_inter.csr 2>/dev/null
	openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile <(printf 'basicConstraints=critical,CA:TRUE\n') -out p384_inter.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_leaf.key 2>/dev/null
	openssl req -new -key p384_leaf.key -subj /CN=echo.fixture.test -out p384_leaf.csr 2>/dev/null
	openssl x509 -req -in p384_leaf.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile san.cnf -out p384_leaf.pem 2>/dev/null
	cat p384_leaf.pem p384_inter.pem >p384_chain.pem
	p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')

	# 3. 2-cert RSA-2048 chain (Root CA -> Intermediate CA -> Leaf)
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_ca.key 2>/dev/null
	openssl req -x509 -new -key rsa_ca.key -days 2 -subj /CN=WSS2RSARoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null
	openssl req -new -key rsa_inter.key -subj /CN=WSS2RSAInter -out rsa_inter.csr 2>/dev/null
	openssl x509 -req -in rsa_inter.csr -CA rsa_ca.pem -CAkey rsa_ca.key -CAcreateserial -days 2 -extfile <(printf 'basicConstraints=critical,CA:TRUE\n') -out rsa_inter.pem 2>/dev/null
	openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_leaf.key 2>/dev/null
	openssl req -new -key rsa_leaf.key -subj /CN=echo.fixture.test -out rsa_leaf.csr 2>/dev/null
	openssl x509 -req -in rsa_leaf.csr -CA rsa_inter.pem -CAkey rsa_inter.key -CAcreateserial -days 1 -extfile san.cnf -out rsa_leaf.pem 2>/dev/null
	cat rsa_leaf.pem rsa_inter.pem >rsa_chain.pem
	rsa_mod_hex=$$(openssl rsa -in rsa_ca.key -pubout -modulus -noout 2>/dev/null | sed 's/^Modulus=//' | tr 'A-F' 'a-f')

	now_utc=$$(( $$(date -u +%s) + 10 ))
	: >observed
	"$$NODE" "$$root/tests/native_wss2/peer.cjs" >observed &
	peer=$$!
	for _ in {1..100}; do grep -qx ready observed && break; sleep 0.02; done
	kill -0 "$$peer"
	grep -qx ready observed

	ulimit -s 3072
	if [[ "$$TRACE" == "1" ]]; then
	  timeout 30 strace -f -qq -e trace=socket,connect,close -o sockets "$$root/$(BIN)" "$$p256_ca_hex" "$$p384_ca_hex" "$$rsa_mod_hex" "$$wrong_p256_hex" "$$now_utc" </dev/null
	else
	  timeout 30 "$$root/$(BIN)" "$$p256_ca_hex" "$$p384_ca_hex" "$$rsa_mod_hex" "$$wrong_p256_hex" "$$now_utc" </dev/null
	fi
	sleep 0.15
	cat observed
	kill -0 "$$peer"

	# Verify peer-observed invariants
	grep -qx multiplexed observed
	grep -qx pong observed
	grep -qx 'close p256_v4 /a' observed
	grep -qx 'close p256_v4 /b' observed
	grep -qx 'close p256_v4 /single' observed
	grep -qx 'close p256_v4 /proto' observed
	grep -qx 'close p384_v4 /single' observed
	grep -qx 'close rsa_v4 /single' observed
	grep -qx 'close p256_v6 /single' observed
	grep -qx 'no premature bytes' observed
	grep -qx 'legacy refused' observed
	test "$$(grep -c '^open ' observed)" = 12
	if [[ "$$TRACE" == "1" ]]; then
	  # 17 live TCP connects (cases 4..20), 0 connects for cases 1..3, 17/17 cleanly closed!
	  conns=$$(grep -c 'connect(' sockets)
	  echo "traced_connects=$$conns"
	  test "$$conns" = 17
	  awk -F '[(),]' '/connect\(.*AF_INET/ { live[$$2]=1 } /close\(.*= 0$$/ && live[$$2] { delete live[$$2]; closed++ } END { print "traced_closed=" closed+0; exit (closed != 17) }' sockets
	fi
	echo "PURE-OMEGA STATIC RFC 8441 WSS2 (20 cases, 2-cert P-256/P-384/RSA-2048, IPv4+IPv6, all 3 TLS 1.3 AEAD suites, multiplexed UTF-8+PING/PONG, zero OpenSSL/libsoup/libc) PASSED!"
	LAB
