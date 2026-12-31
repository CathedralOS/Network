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
	  ca_hex=$$(openssl pkey -in ca.key -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#ca_hex}" -eq 64; \
	  openssl genpkey -algorithm ED25519 -out wrong_ca.key 2>/dev/null; \
	  wrong_hex=$$(openssl pkey -in wrong_ca.key -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#wrong_hex}" -eq 64 && test "$$ca_hex" != "$$wrong_hex"; \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30770 -cert srv.pem -key srv.key >srv.log 2>&1 & peers+=($$!); \
	  sleep 0.4; kill -0 "$${peers[0]}"; \
	  code=0; timeout 20 ../native_tls13 "$$ca_hex" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat srv.log; exit "$$code"; fi; \
	  bad_code=0; timeout 20 ../native_tls13 "$$wrong_hex" </dev/null || bad_code=$$?; \
	  if [[ $$bad_code != 55 ]]; then echo "expected untrusted CA refusal 55 (ERR_CERT_MISMATCH), got $$bad_code"; cat srv.log; exit 1; fi; \
	  echo "PURE-OMEGA TLS 1.3 LIVE INTEROP WITH OPENSSL 3 (ED25519 CA + CERT_VERIFY + ZERO OPENSSL LINKED) PASSED!"
