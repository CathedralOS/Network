SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
PYTHON ?= python3

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify hosted/native_http3/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_http3/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_http3 tests/native_http3/build.omg </dev/null
	@echo "=== pure_http3 ELF dynamic libraries (must be 100% static: ZERO libquiche, ZERO OpenSSL, ZERO libc) ==="
	@out=$$(ldd build/native_http3/pure_http3 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	@py=""; \
	  for cand in "$(PYTHON)" /usr/bin/python3; do \
	    if command -v "$$cand" >/dev/null 2>&1 && "$$cand" -c "import aioquic" >/dev/null 2>&1; then py="$$cand"; break; fi; \
	  done; \
	  if [[ -z "$$py" ]]; then echo "aioquic not installed; cannot run live native_http3 check" >&2; exit 1; fi; \
	  umask 077; d=$$(mktemp -d "$$PWD/build/native_http3/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" 2>/dev/null || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/ca.key" 2>/dev/null; \
	  openssl req -x509 -new -key "$$d/ca.key" -days 2 -subj /CN=NativeH3Root -addext 'basicConstraints=critical,CA:TRUE' -out "$$d/ca.pem" 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/inter.key" 2>/dev/null; \
	  openssl req -new -key "$$d/inter.key" -subj /CN=NativeH3Inter -out "$$d/inter.csr" 2>/dev/null; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >"$$d/inter.cnf"; \
	  openssl x509 -req -in "$$d/inter.csr" -CA "$$d/ca.pem" -CAkey "$$d/ca.key" -CAcreateserial -days 2 -extfile "$$d/inter.cnf" -out "$$d/inter.pem" 2>/dev/null; \
	  printf 'subjectAltName=DNS:app.native.test\nextendedKeyUsage=serverAuth\n' >"$$d/san.cnf"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/leaf.key" 2>/dev/null; \
	  openssl req -new -key "$$d/leaf.key" -subj /CN=app.native.test -out "$$d/leaf.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/leaf.csr" -CA "$$d/inter.pem" -CAkey "$$d/inter.key" -CAcreateserial -days 1 -extfile "$$d/san.cnf" -out "$$d/leaf.pem" 2>/dev/null; \
	  cat "$$d/leaf.pem" "$$d/inter.pem" >"$$d/chain.pem"; \
	  ca_hex=$$(openssl pkey -in "$$d/ca.key" -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#ca_hex}" -eq 130 && [[ "$$ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/wrong_ca.key" 2>/dev/null; \
	  wrong_hex=$$(openssl pkey -in "$$d/wrong_ca.key" -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#wrong_hex}" -eq 130 && test "$$ca_hex" != "$$wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$$d/rsa_ca.key" 2>/dev/null; \
	  openssl req -x509 -new -key "$$d/rsa_ca.key" -sha256 -days 2 -subj /CN=NativeH3RsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out "$$d/rsa_ca.pem" 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$$d/rsa_inter.key" 2>/dev/null; \
	  openssl req -new -key "$$d/rsa_inter.key" -subj /CN=NativeH3RsaInter -out "$$d/rsa_inter.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/rsa_inter.csr" -CA "$$d/rsa_ca.pem" -CAkey "$$d/rsa_ca.key" -CAcreateserial -sha256 -days 2 -extfile "$$d/inter.cnf" -out "$$d/rsa_inter.pem" 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$$d/rsa_leaf.key" 2>/dev/null; \
	  openssl req -new -key "$$d/rsa_leaf.key" -subj /CN=app.native.test -out "$$d/rsa_leaf.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/rsa_leaf.csr" -CA "$$d/rsa_inter.pem" -CAkey "$$d/rsa_inter.key" -CAcreateserial -sha256 -days 1 -extfile "$$d/san.cnf" -out "$$d/rsa_leaf.pem" 2>/dev/null; \
	  cat "$$d/rsa_leaf.pem" "$$d/rsa_inter.pem" >"$$d/rsa_chain.pem"; \
	  rsa_ca_hex=$$(openssl rsa -in "$$d/rsa_ca.key" -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$$d/rsa_wrong.key" 2>/dev/null; \
	  rsa_wrong_hex=$$(openssl rsa -in "$$d/rsa_wrong.key" -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_wrong_hex}" -eq 512 && test "$$rsa_ca_hex" != "$$rsa_wrong_hex"; \
	  printf 'subjectAltName=DNS:alt.native.test\nextendedKeyUsage=serverAuth\n' >"$$d/alt_san.cnf"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/alt_leaf.key" 2>/dev/null; \
	  openssl req -new -key "$$d/alt_leaf.key" -subj /CN=alt.native.test -out "$$d/alt_leaf.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/alt_leaf.csr" -CA "$$d/inter.pem" -CAkey "$$d/inter.key" -CAcreateserial -days 1 -extfile "$$d/alt_san.cnf" -out "$$d/alt_leaf.pem" 2>/dev/null; \
	  cat "$$d/alt_leaf.pem" "$$d/inter.pem" >"$$d/alt_chain.pem"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_ca.key" 2>/dev/null; \
	  openssl req -x509 -new -key "$$d/p384_ca.key" -sha384 -days 2 -subj /CN=NativeH3P384Root -addext 'basicConstraints=critical,CA:TRUE' -out "$$d/p384_ca.pem" 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_inter.key" 2>/dev/null; \
	  openssl req -new -key "$$d/p384_inter.key" -subj /CN=NativeH3P384Inter -out "$$d/p384_inter.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/p384_inter.csr" -CA "$$d/p384_ca.pem" -CAkey "$$d/p384_ca.key" -CAcreateserial -sha384 -days 2 -extfile "$$d/inter.cnf" -out "$$d/p384_inter.pem" 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_leaf.key" 2>/dev/null; \
	  openssl req -new -key "$$d/p384_leaf.key" -subj /CN=app.native.test -out "$$d/p384_leaf.csr" 2>/dev/null; \
	  openssl x509 -req -in "$$d/p384_leaf.csr" -CA "$$d/p384_inter.pem" -CAkey "$$d/p384_inter.key" -CAcreateserial -sha384 -days 1 -extfile "$$d/san.cnf" -out "$$d/p384_leaf.pem" 2>/dev/null; \
	  cat "$$d/p384_leaf.pem" "$$d/p384_inter.pem" >"$$d/p384_chain.pem"; \
	  p384_ca_hex=$$(openssl pkey -in "$$d/p384_ca.key" -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_wrong.key" 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in "$$d/p384_wrong.key" -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_wrong_hex}" -eq 194 && test "$$p384_ca_hex" != "$$p384_wrong_hex"; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  "$$py" tests/native_http3/aioquic_server.py "$$d/chain.pem" "$$d/leaf.key" "$$d/port_main" --0rtt & peers+=($$!); \
	  "$$py" tests/native_http3/aioquic_server.py "$$d/chain.pem" "$$d/leaf.key" "$$d/port_retry" --v1-only --retry --key-update & peers+=($$!); \
	  "$$py" tests/native_http3/aioquic_server.py "$$d/rsa_chain.pem" "$$d/rsa_leaf.key" "$$d/port_rsa" & peers+=($$!); \
	  "$$py" tests/native_http3/aioquic_server.py "$$d/alt_chain.pem" "$$d/alt_leaf.key" "$$d/port_alt" --0rtt & peers+=($$!); \
	  "$$py" tests/native_http3/aioquic_server.py "$$d/p384_chain.pem" "$$d/p384_leaf.key" "$$d/port_p384" & peers+=($$!); \
	  for pf in "$$d/port_main" "$$d/port_retry" "$$d/port_rsa" "$$d/port_alt" "$$d/port_p384"; do \
	    for _ in $$(seq 1 50); do [[ -s "$$pf" ]] && break; sleep 0.1; done; \
	    test -s "$$pf"; \
	  done; \
	  p_main=$$(cat "$$d/port_main"); p_retry=$$(cat "$$d/port_retry"); p_rsa=$$(cat "$$d/port_rsa"); p_alt=$$(cat "$$d/port_alt"); p_p384=$$(cat "$$d/port_p384"); \
	  code=0; (ulimit -s 3072; timeout 30 build/native_http3/pure_http3 "$$p_main" "$$p_retry" "$$ca_hex" "$$wrong_hex" "$$now_utc" "$$p_rsa" "$$rsa_ca_hex" "$$rsa_wrong_hex" "$$p_alt" "$$p_p384" "$$p384_ca_hex" "$$p384_wrong_hex") </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "pure_http3 failed with code $$code" >&2; exit "$$code"; fi; \
	  echo "pure_http3 (100% static, zero-libquiche, zero-OpenSSL, 2-cert ECDSA P-256, ECDSA P-384 & RSA-2048, 6-stream persistent reuse, 24 KiB streaming download & 16 KiB streaming upload/echo, multi-origin 4-slot pool with LRU eviction & SNI-bound 0-RTT ticket cache, VN+Retry+KeyUpdate, full refusals) live aioquic verification passed!"
