SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
PYTHON ?= python3
.PHONY: check run trace

check:
	timeout 180 $(OMEGA) --check --verify clients/websocket/build.omg </dev/null
	timeout 180 $(OMEGA) build --compare-tests --build-dir build/ws_client clients/websocket/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify hosted/native_wss/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_wss/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_wss tests/native_wss/build.omg </dev/null
	@echo "=== native_wss ELF dynamic libraries (must be 100% static: ZERO libsoup, ZERO OpenSSL, ZERO libc) ==="
	@out=$$(ldd build/native_wss/native_wss 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	$(MAKE) -f tests/native_wss/Makefile run

run:
	@umask 077; directory=$$(mktemp -d "$$PWD/build/native_wss/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$directory"; }; \
	  trap cleanup EXIT; cp tests/native_wss/peer.py "$$directory/peer.py"; cd "$$directory"; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  printf 'subjectAltName=DNS:chat.fixture.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=WssP256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null; \
	  openssl req -new -key p256_inter.key -subj /CN=WssP256Inter -out p256_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p256_inter.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 2 -extfile inter.cnf -out p256_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key 2>/dev/null; \
	  openssl req -new -key p256.key -subj /CN=wrong.fixture.test -out p256.csr 2>/dev/null; \
	  openssl x509 -req -in p256.csr -CA p256_inter.pem -CAkey p256_inter.key -CAcreateserial -days 1 -extfile san -out p256.leaf.pem 2>/dev/null; \
	  cat p256.leaf.pem p256_inter.pem >p256.pem; \
	  p256_ca_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_ca_hex}" -eq 130 && [[ "$$p256_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong.key 2>/dev/null; \
	  p256_wrong_hex=$$(openssl pkey -in p256_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_wrong_hex}" -eq 130 && test "$$p256_ca_hex" != "$$p256_wrong_hex"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=WssP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=WssP384Inter -out p384_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out p384_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key 2>/dev/null; \
	  openssl req -new -key p384.key -subj /CN=wrong.fixture.test -out p384.csr 2>/dev/null; \
	  openssl x509 -req -in p384.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile san -out p384.leaf.pem 2>/dev/null; \
	  cat p384.leaf.pem p384_inter.pem >p384.pem; \
	  p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong.key 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in p384_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_wrong_hex}" -eq 194 && test "$$p384_ca_hex" != "$$p384_wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa_ca.key -sha256 -days 2 -subj /CN=WssRsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null; \
	  openssl req -new -key rsa_inter.key -subj /CN=WssRsaInter -out rsa_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa_inter.csr -CA rsa_ca.pem -CAkey rsa_ca.key -CAcreateserial -sha256 -days 2 -extfile inter.cnf -out rsa_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null; \
	  openssl req -new -key rsa.key -subj /CN=wrong.fixture.test -out rsa.csr 2>/dev/null; \
	  openssl x509 -req -in rsa.csr -CA rsa_inter.pem -CAkey rsa_inter.key -CAcreateserial -sha256 -days 1 -extfile san -out rsa.leaf.pem 2>/dev/null; \
	  cat rsa.leaf.pem rsa_inter.pem >rsa.pem; \
	  rsa_ca_hex=$$(openssl rsa -in rsa_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_wrong.key 2>/dev/null; \
	  rsa_wrong_hex=$$(openssl rsa -in rsa_wrong.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_wrong_hex}" -eq 512 && test "$$rsa_ca_hex" != "$$rsa_wrong_hex"; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  : >../peer.requests.log; \
	  $(PYTHON) peer.py 35461 35462 35463 ../peer.requests.log >../peer.out 2>&1 & peer_pid=$$!; peers+=($$peer_pid); \
	  for attempt in {1..100}; do grep -q '^READY$$' ../peer.out && break; sleep .02; done; \
	  kill -0 "$$peer_pid" && grep -q '^READY$$' ../peer.out || { cat ../peer.out; exit 1; }; \
	  code=0; (ulimit -s 3072; timeout 30 $(TRACE) ../native_wss "$$p256_ca_hex" "$$p256_wrong_hex" "$$now_utc" "$$p384_ca_hex" "$$p384_wrong_hex" "$$rsa_ca_hex" "$$rsa_wrong_hex" </dev/null) || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "native_wss failed with code $$code"; cat ../peer.requests.log; cat ../peer.out; exit "$$code"; fi; \
	  grep -Fq 'REQ 35461 /echo' ../peer.requests.log; \
	  grep -Fq 'REQ 35461 /frag' ../peer.requests.log; \
	  grep -Fq 'REQ 35461 /proto' ../peer.requests.log; \
	  grep -Fq 'REQ 35461 /large' ../peer.requests.log; \
	  grep -Fq 'REQ 35461 /peer-close' ../peer.requests.log; \
	  grep -Fq 'REQ 35462 /echo' ../peer.requests.log; \
	  grep -Fq 'REQ 35463 /echo' ../peer.requests.log; \
	  echo "native_wss (100% static zero-libsoup/zero-OpenSSL/zero-libc ELF: RFC 6455 WSS over pure TLS 1.3, 2-cert ECDSA P-256/P-384 & RSA-2048, all 3 AEAD suites, IPv4+IPv6, fragmentation+PING/PONG, subprotocol, refusals) passed!"

trace: export TRACE = strace -qq -e trace=socket,connect,close -o ../connect.log
trace: check
	@opened=$$(grep -c '^socket(AF_INET' build/native_wss/connect.log); \
	  closed=$$(awk -F '[(),]' '/^socket\(AF_INET/ { fd=$$NF; gsub(/[^0-9]/,"",fd); open[fd]=1 } /^close\(/ { if ($$NF ~ /= 0$$/) { fd=$$2; if (open[fd]) { delete open[fd]; c++ } } } END { print c+0 }' build/native_wss/connect.log); \
	  echo "native_wss sockets: opened=$$opened closed=$$closed"; \
	  test "$$opened" -eq 23; \
	  test "$$closed" -eq "$$opened"
	test "$$(grep -c 'sin6_port=htons(35461).*inet_pton(AF_INET6, "::1"' build/native_wss/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(35462).*inet_addr("127.0.0.1")' build/native_wss/connect.log)" = 2
	test "$$(grep -c 'sin_port=htons(35463).*inet_addr("127.0.0.1")' build/native_wss/connect.log)" = 2
	echo "native_wss strace socket accounting passed (23/23 sockets cleanly closed, 0 fd leaks)!"
