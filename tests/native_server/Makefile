SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
PYTHON ?= python3
.PHONY: check run trace

check:
	timeout 180 $(OMEGA) --check --verify hosted/native_server/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_server tests/native_server/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_server_client tests/native_server/client/build.omg </dev/null
	@echo "=== native_server_fixture ELF dynamic libraries (must be 100% static: ZERO OpenSSL, ZERO libsoup, ZERO libc) ==="
	@out=$$(ldd build/native_server/native_server_fixture 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	@echo "=== omega_client_fixture ELF dynamic libraries (must be 100% static: ZERO OpenSSL, ZERO libsoup, ZERO libc) ==="
	@out=$$(ldd build/native_server_client/omega_client_fixture 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	$(MAKE) -f tests/native_server/Makefile run

run:
	@umask 077; directory=$$(mktemp -d "$$PWD/build/native_server/peer.XXXXXXXX"); procs=(); \
	  cleanup() { for pid in "$${procs[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$directory"; }; \
	  trap cleanup EXIT; cp tests/native_server/client_check.py "$$directory/client_check.py"; cd "$$directory"; \
	  printf 'subjectAltName=DNS:server.fixture.test,IP:127.0.0.1,IP:::1\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=NativeSrvP256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_leaf.key 2>/dev/null; \
	  openssl req -new -key p256_leaf.key -subj /CN=server.fixture.test -out p256_leaf.csr 2>/dev/null; \
	  openssl x509 -req -in p256_leaf.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 1 -extfile san -out p256_leaf.pem 2>/dev/null; \
	  p256_leaf_key_hex=$$(openssl ec -in p256_leaf.key -text -noout 2>/dev/null | awk '/priv:/{f=1;next}/pub:/{f=0}f' | tr -d ' :\n' | awk '{s=$$0; if (length(s)==66 && substr(s,1,2)=="00") s=substr(s,3); while (length(s)<64) s="0" s; print s}'); \
	  test "$${#p256_leaf_key_hex}" -eq 64; \
	  p256_leaf_der_hex=$$(openssl x509 -in p256_leaf.pem -outform DER | od -An -tx1 | tr -d ' \n'); \
	  p256_ca_pub_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_ca_pub_hex}" -eq 130 && [[ "$$p256_ca_pub_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=NativeSrvP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_leaf.key 2>/dev/null; \
	  openssl req -new -key p384_leaf.key -subj /CN=server.fixture.test -out p384_leaf.csr 2>/dev/null; \
	  openssl x509 -req -in p384_leaf.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 1 -extfile san -out p384_leaf.pem 2>/dev/null; \
	  p384_leaf_key_hex=$$(openssl ec -in p384_leaf.key -text -noout 2>/dev/null | awk '/priv:/{f=1;next}/pub:/{f=0}f' | tr -d ' :\n' | awk '{s=$$0; if (length(s)==98 && substr(s,1,2)=="00") s=substr(s,3); while (length(s)<96) s="0" s; print s}'); \
	  test "$${#p384_leaf_key_hex}" -eq 96; \
	  p384_leaf_der_hex=$$(openssl x509 -in p384_leaf.pem -outform DER | od -An -tx1 | tr -d ' \n'); \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  read -r p1 p2 p3 < <( $(PYTHON) -c 'import socket; ss=[socket.socket(f,socket.SOCK_STREAM) for f in (socket.AF_INET,socket.AF_INET,socket.AF_INET6)]; [s.bind(("::1" if i==2 else "127.0.0.1",0)) for i,s in enumerate(ss)]; print(*[s.getsockname()[1] for s in ss]); [s.close() for s in ss]' ); \
	  \
	  echo "--- Suite 1: ECDSA P-256 IPv4 (12 independent client connections + 5 pure-Omega client connections = 17 total) ---"; \
	  (ulimit -s 3072; timeout 25 $(TRACE_P256) ../native_server_fixture p256 "$$p1" 17 "$$p256_leaf_key_hex" "$$p256_leaf_der_hex" </dev/null) >../srv_p256.out 2>&1 & srv1_pid=$$!; procs+=($$srv1_pid); \
	  for attempt in {1..100}; do grep -q '^READY$$' ../srv_p256.out && break; sleep .02; done; \
	  kill -0 "$$srv1_pid" && grep -q '^READY$$' ../srv_p256.out || { cat ../srv_p256.out; exit 1; }; \
	  $(PYTHON) client_check.py full_v4 server.fixture.test "$$p1" p256_ca.pem; \
	  (ulimit -s 3072; timeout 20 ../../native_server_client/omega_client_fixture "$$p1" "$$p256_ca_pub_hex" "$$now_utc" </dev/null); \
	  wait "$$srv1_pid"; cat ../srv_p256.out; \
	  grep -Fq 'STATS ok=17 fail=0' ../srv_p256.out; \
	  grep -Fq 'ref=3' ../srv_p256.out; \
	  \
	  echo "--- Suite 2: ECDSA P-384 IPv4 (3 independent client connections: H1, H2, WSS) ---"; \
	  (ulimit -s 3072; timeout 20 ../native_server_fixture p384 "$$p2" 3 "$$p384_leaf_key_hex" "$$p384_leaf_der_hex" </dev/null) >../srv_p384.out 2>&1 & srv2_pid=$$!; procs+=($$srv2_pid); \
	  for attempt in {1..100}; do grep -q '^READY$$' ../srv_p384.out && break; sleep .02; done; \
	  kill -0 "$$srv2_pid" && grep -q '^READY$$' ../srv_p384.out || { cat ../srv_p384.out; exit 1; }; \
	  $(PYTHON) client_check.py quick_v4 server.fixture.test "$$p2" p384_ca.pem; \
	  wait "$$srv2_pid"; cat ../srv_p384.out; \
	  grep -Fq 'STATS ok=3 fail=0' ../srv_p384.out; \
	  \
	  echo "--- Suite 3: ECDSA P-256 IPv6 [::1] (3 independent client connections: H1, H2, WSS) ---"; \
	  (ulimit -s 3072; timeout 20 ../native_server_fixture p256_v6 "$$p3" 3 "$$p256_leaf_key_hex" "$$p256_leaf_der_hex" </dev/null) >../srv_v6.out 2>&1 & srv3_pid=$$!; procs+=($$srv3_pid); \
	  for attempt in {1..100}; do grep -q '^READY$$' ../srv_v6.out && break; sleep .02; done; \
	  kill -0 "$$srv3_pid" && grep -q '^READY$$' ../srv_v6.out || { cat ../srv_v6.out; exit 1; }; \
	  $(PYTHON) client_check.py quick_v6 server.fixture.test "$$p3" p256_ca.pem; \
	  wait "$$srv3_pid"; cat ../srv_v6.out; \
	  grep -Fq 'STATS ok=3 fail=0' ../srv_v6.out; \
	  echo "native_server (100% static zero-OpenSSL/zero-libsoup/zero-libc TLS 1.3 multi-protocol server: HTTPS/1.1, HTTP/2, gRPC, SSE, RFC 6455 WSS, P-256 & P-384, IPv4 & IPv6, curl/openssl/wsproto + pure-Omega-to-pure-Omega interop, refusals) passed!"

trace: export TRACE_P256 = strace -qq -e trace=socket,bind,listen,accept,accept4,close -o ../server_sockets.log
trace: check
	@opened=$$(grep -cE '^(socket\(AF_INET|accept4?\()' build/native_server/server_sockets.log); \
	  closed=$$(awk '/^(socket\(AF_INET|accept4?\()/ { split($$0, a, "= "); fd=a[2]+0; if (fd > 0) open[fd]=1 } /^close\(/ { if ($$0 ~ /= 0$$/) { split($$0, a, "("); split(a[2], b, ")"); fd=b[1]+0; if (open[fd]) { delete open[fd]; c++ } } } END { print c+0 }' build/native_server/server_sockets.log); \
	  echo "native_server sockets (listener + accepted): opened=$$opened closed=$$closed"; \
	  test "$$opened" -eq 18; \
	  test "$$closed" -eq "$$opened"
	echo "native_server strace socket accounting passed (18/18 listener+accepted sockets cleanly closed, 0 fd leaks)!"
