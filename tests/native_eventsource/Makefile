SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX ?= /usr/sbin/nginx
PYTHON ?= python3
.PHONY: check run trace

check:
	timeout 180 $(OMEGA) --check --verify hosted/native_eventsource/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_eventsource/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_eventsource tests/native_eventsource/build.omg </dev/null
	@echo "=== native_eventsource ELF dynamic libraries (must be 100% static: ZERO libsoup, ZERO OpenSSL, ZERO libc) ==="
	@out=$$(ldd build/native_eventsource/native_eventsource 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	$(MAKE) -f tests/native_eventsource/Makefile run

run:
	@umask 077; directory=$$(mktemp -d "$$PWD/build/native_eventsource/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$directory"; }; \
	  trap cleanup EXIT; cp tests/native_eventsource/peer.conf tests/native_eventsource/chunked_peer.py "$$directory/"; cd "$$directory"; \
	  mkdir -p tmp_body tmp_proxy tmp_fastcgi tmp_uwsgi tmp_scgi static; \
	  printf '\357\273\277: greeting comment\nid: 1\nevent: notice\ndata: alpha\ndata: beta\n\nretry: 50\nid: 2\ndata: gamma\n\n' >static/events.sse; \
	  printf 'id: r1\nretry: 10\ndata: first\n\n' >static/resume1.sse; \
	  printf 'id: r2\ndata: second\n\n' >static/resume2.sse; \
	  printf 'id: p384\ndata: ok-p384\n\n' >static/p384.sse; \
	  printf 'id: rsa\ndata: ok-rsa\n\n' >static/rsa.sse; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  printf 'subjectAltName=DNS:events.fixture.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=SseP256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null; \
	  openssl req -new -key p256_inter.key -subj /CN=SseP256Inter -out p256_inter.csr 2>/dev/null; \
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
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=SseP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=SseP384Inter -out p384_inter.csr 2>/dev/null; \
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
	  openssl req -x509 -new -key rsa_ca.key -sha256 -days 2 -subj /CN=SseRsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null; \
	  openssl req -new -key rsa_inter.key -subj /CN=SseRsaInter -out rsa_inter.csr 2>/dev/null; \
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
	  $(NGINX) -p "$$PWD/" -c "$$PWD/peer.conf" -g 'daemon off;' >../nginx.out 2>&1 & ngx_pid=$$!; peers+=($$ngx_pid); \
	  : >../chunked.log; \
	  $(PYTHON) chunked_peer.py 35474 ../chunked.log >../chunked.out 2>&1 & chk_pid=$$!; peers+=($$chk_pid); \
	  for attempt in {1..100}; do test -s nginx.pid && grep -q '^READY$$' ../chunked.out && break; sleep .02; done; \
	  kill -0 "$$ngx_pid" && kill -0 "$$chk_pid" || { cat nginx.err ../nginx.out ../chunked.out; exit 1; }; \
	  code=0; (ulimit -s 3072; timeout 30 $(TRACE) ../native_eventsource "$$p256_ca_hex" "$$p256_wrong_hex" "$$now_utc" "$$p384_ca_hex" "$$p384_wrong_hex" "$$rsa_ca_hex" "$$rsa_wrong_hex" </dev/null) || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "native_eventsource failed with code $$code"; cat access.log; cat nginx.err; cat ../chunked.log; exit "$$code"; fi; \
	  grep -Fq 'GET /events HTTP/1.1' access.log; \
	  grep -Fq 'GET /events HTTP/2.0' access.log; \
	  grep -Fq 'GET /resume HTTP/1.1" 204' access.log; \
	  grep -Fq 'GET /resume HTTP/2.0" 204' access.log; \
	  grep -Fq 'CHUNKED /chunked' ../chunked.log; \
	  grep -Fq 'CHUNKED /cancel-live' ../chunked.log; \
	  grep -Fq 'CHUNKED /hang' ../chunked.log; \
	  echo "native_eventsource (100% static zero-libsoup/zero-OpenSSL/zero-libc ELF: HTTP/1.1 & HTTP/2 SSE over pure TLS 1.3, 2-cert ECDSA P-256/P-384 & RSA-2048, all 3 AEAD suites, IPv4+IPv6, Last-Event-ID resume, chunked split, early cancel, refusals) passed!"

trace: export TRACE = strace -qq -e trace=socket,connect,close -o ../connect.log
trace: check
	@opened=$$(grep -c '^socket(AF_INET' build/native_eventsource/connect.log); \
	  closed=$$(awk -F '[(),]' '/^socket\(AF_INET/ { fd=$$NF; gsub(/[^0-9]/,"",fd); open[fd]=1 } /^close\(/ { if ($$NF ~ /= 0$$/) { fd=$$2; if (open[fd]) { delete open[fd]; c++ } } } END { print c+0 }' build/native_eventsource/connect.log); \
	  echo "native_eventsource sockets: opened=$$opened closed=$$closed"; \
	  test "$$opened" -eq 27; \
	  test "$$closed" -eq "$$opened"
	test "$$(grep -c 'sin6_port=htons(35471).*inet_pton(AF_INET6, "::1"' build/native_eventsource/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(35472).*inet_addr("127.0.0.1")' build/native_eventsource/connect.log)" = 2
	test "$$(grep -c 'sin_port=htons(35473).*inet_addr("127.0.0.1")' build/native_eventsource/connect.log)" = 2
	test "$$(grep -c 'sin_port=htons(35474).*inet_addr("127.0.0.1")' build/native_eventsource/connect.log)" = 3
	echo "native_eventsource strace socket accounting passed (27/27 sockets cleanly closed, 0 fd leaks)!"
