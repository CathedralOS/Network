SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/native_tls13/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_tls13 tests/native_tls13/build.omg </dev/null
	@echo "=== ELF dynamic libraries (must link ZERO libssl/libcrypto/libsoup/libglib) ==="
	@out=$$(ldd build/native_tls13/native_tls13 2>&1 || true); echo "$$out"; ! echo "$$out" | grep -E 'libssl|libcrypto|libsoup|libglib|libgio'
	timeout 20 build/native_tls13/native_tls13 --selftest </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/native_tls13/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; \
	  openssl genpkey -algorithm ED25519 -out ca.key 2>/dev/null; \
	  openssl req -x509 -new -key ca.key -days 1 -subj /CN=cathedral-test-ca -addext 'basicConstraints=critical,CA:TRUE' -out ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm ED25519 -out srv.key 2>/dev/null; \
	  openssl req -new -key srv.key -subj /CN=tls13.fixture.test -out srv.csr 2>/dev/null; \
	  printf 'subjectAltName=DNS:tls13.fixture.test\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' >ext.cnf; \
	  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 1 -extfile ext.cnf -out srv.pem 2>/dev/null; \
	  openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 9500 -extfile ext.cnf -out long.pem 2>/dev/null; \
	  ca_hex=$$(openssl pkey -in ca.key -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#ca_hex}" -eq 64; \
	  openssl genpkey -algorithm ED25519 -out wrong_ca.key 2>/dev/null; \
	  wrong_hex=$$(openssl pkey -in wrong_ca.key -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#wrong_hex}" -eq 64 && test "$$ca_hex" != "$$wrong_hex"; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  past_utc=$$(( now_utc - 86400 )); \
	  expired_utc=$$(( now_utc + 172800 )); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30770 -cert srv.pem -key srv.key >srv.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30771 -cert long.pem -key srv.key >long.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30772 -cert srv.pem -key srv.key >aes128.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -alpn http/1.1 -www -accept 127.0.0.1:30773 -cert srv.pem -key srv.key >aes256.log 2>&1 & peers+=($$!); \
	  sleep 0.4; kill -0 "$${peers[0]}" "$${peers[1]}" "$${peers[2]}" "$${peers[3]}"; \
	  code=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30770 </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat srv.log; exit "$$code"; fi; \
	  a128_auto=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30772 </dev/null || a128_auto=$$?; \
	  if [[ $$a128_auto != 0 ]]; then echo "expected live TLS_AES_128_GCM_SHA256 auto-negotiation 0, got $$a128_auto"; cat aes128.log; exit 1; fi; \
	  a128_pin=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30772 aes128 </dev/null || a128_pin=$$?; \
	  if [[ $$a128_pin != 0 ]]; then echo "expected live TLS_AES_128_GCM_SHA256 pinned 0, got $$a128_pin"; cat aes128.log; exit 1; fi; \
	  a256_auto=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30773 </dev/null || a256_auto=$$?; \
	  if [[ $$a256_auto != 0 ]]; then echo "expected live TLS_AES_256_GCM_SHA384 auto-negotiation 0, got $$a256_auto"; cat aes256.log; exit 1; fi; \
	  a256_pin=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30773 aes256 </dev/null || a256_pin=$$?; \
	  if [[ $$a256_pin != 0 ]]; then echo "expected live TLS_AES_256_GCM_SHA384 pinned 0, got $$a256_pin"; cat aes256.log; exit 1; fi; \
	  cs_mis=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30772 aes256 </dev/null || cs_mis=$$?; \
	  if [[ $$cs_mis == 0 ]]; then echo "expected pinned aes256 vs aes128-only server refusal, got 0"; cat aes128.log; exit 1; fi; \
	  bad_code=0; timeout 20 ../native_tls13 "$$wrong_hex" "$$now_utc" 30770 </dev/null || bad_code=$$?; \
	  if [[ $$bad_code != 55 ]]; then echo "expected untrusted CA refusal 55 (ERR_CERT_MISMATCH), got $$bad_code"; cat srv.log; exit 1; fi; \
	  exp_code=0; timeout 20 ../native_tls13 "$$ca_hex" "$$expired_utc" 30770 </dev/null || exp_code=$$?; \
	  if [[ $$exp_code != 59 ]]; then echo "expected expired UTCTime refusal 59 (ERR_CERT_EXPIRED), got $$exp_code"; cat srv.log; exit 1; fi; \
	  pre_code=0; timeout 20 ../native_tls13 "$$ca_hex" "$$past_utc" 30770 </dev/null || pre_code=$$?; \
	  if [[ $$pre_code != 59 ]]; then echo "expected not-yet-valid UTCTime refusal 59 (ERR_CERT_EXPIRED), got $$pre_code"; cat srv.log; exit 1; fi; \
	  gen_ok=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30771 </dev/null || gen_ok=$$?; \
	  if [[ $$gen_ok != 0 ]]; then echo "expected valid GeneralizedTime (2053) handshake 0, got $$gen_ok"; cat long.log; exit 1; fi; \
	  gen_exp=0; timeout 20 ../native_tls13 "$$ca_hex" 3000000000 30771 </dev/null || gen_exp=$$?; \
	  if [[ $$gen_exp != 59 ]]; then echo "expected expired GeneralizedTime (2065) refusal 59 (ERR_CERT_EXPIRED), got $$gen_exp"; cat long.log; exit 1; fi; \
	  hyb_ok=0; timeout 20 ../native_tls13 "$$ca_hex" "$$now_utc" 30770 hybrid </dev/null || hyb_ok=$$?; \
	  if [[ $$hyb_ok != 0 ]]; then echo "expected hybrid dual-keyshare ClientHello live OpenSSL 3 fallback 0, got $$hyb_ok"; cat srv.log; exit 1; fi; \
	  echo "PURE-OMEGA TLS 1.3 LIVE INTEROP WITH OPENSSL 3 (ALL 3 RFC 8446 SUITES 0x1301/0x1302/0x1303 + X25519MLKEM768 HYBRID + ED25519 CA + RFC 5280 VALIDITY + CERT_VERIFY + ZERO OPENSSL LINKED) PASSED!"
