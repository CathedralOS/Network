SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/native_tls13/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_tls13 tests/native_tls13/build.omg </dev/null
	@echo "=== ELF dynamic libraries (must link ZERO libssl/libcrypto/libsoup/libglib) ==="
	@out=$$(ldd build/native_tls13/native_tls13 2>&1 || true); echo "$$out"; ! echo "$$out" | grep -E 'libssl|libcrypto|libsoup|libglib|libgio'
	@umask 077; d=$$(mktemp -d "$$PWD/build/native_tls13/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; \
	  printf 'subjectAltName=DNS:tls13.fixture.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=tls13.fixture.test -addext 'subjectAltName=DNS:tls13.fixture.test' -keyout srv.key -out srv.pem 2>/dev/null; \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30770 -cert srv.pem -key srv.key >srv.log 2>&1 & peers+=($$!); \
	  sleep 0.4; kill -0 "$${peers[0]}"; \
	  code=0; timeout 20 ../native_tls13 </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat srv.log; exit "$$code"; fi; \
	  echo "PURE-OMEGA TLS 1.3 LIVE INTEROP WITH OPENSSL 3 (ZERO OPENSSL LINKED) PASSED!"
