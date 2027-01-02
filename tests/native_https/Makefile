SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/native_https/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_https tests/native_https/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_https/pure/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_https/pure tests/native_https/pure/build.omg </dev/null
	@echo "=== native_https ELF dynamic libraries (must exclude libsoup/glib/gio/gobject) ==="
	ldd build/native_https/native_https
	! ldd build/native_https/native_https | grep -E 'libsoup|libglib|libgio|libgobject'
	@echo "=== pure_https ELF dynamic libraries (must be 100% static: ZERO OpenSSL, ZERO libsoup, ZERO libc) ==="
	@out=$$(ldd build/native_https/pure/pure_https 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	@umask 077; d=$$(mktemp -d "$$PWD/build/native_https/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/native_https/peer.conf "$$d"; cd "$$d"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ca.key 2>/dev/null; \
	  openssl req -x509 -new -key ca.key -days 2 -subj /CN=NativeRoot -addext 'basicConstraints=critical,CA:TRUE' -out ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out inter.key 2>/dev/null; \
	  openssl req -new -key inter.key -subj /CN=NativeInter -out inter.csr 2>/dev/null; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  openssl x509 -req -in inter.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile inter.cnf -out inter.pem 2>/dev/null; \
	  for name in app wrong; do \
	    printf 'subjectAltName=DNS:%s.native.test\nextendedKeyUsage=serverAuth\n' "$$name" >san; \
	    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$name.key" 2>/dev/null; \
	    openssl req -new -key "$$name.key" -subj /CN=native.test -out leaf.csr 2>/dev/null; \
	    openssl x509 -req -in leaf.csr -CA inter.pem -CAkey inter.key -CAcreateserial -days 1 -extfile san -out "$$name.leaf.pem" 2>/dev/null; \
	    cat "$$name.leaf.pem" inter.pem >"$$name.pem"; \
	  done; \
	  ca_hex=$$(openssl pkey -in ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#ca_hex}" -eq 130 && [[ "$$ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out wrong_ca.key 2>/dev/null; \
	  wrong_hex=$$(openssl pkey -in wrong_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#wrong_hex}" -eq 130 && test "$$ca_hex" != "$$wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa_ca.key -sha256 -days 2 -subj /CN=NativeRsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null; \
	  openssl req -new -key rsa_inter.key -subj /CN=NativeRsaInter -out rsa_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa_inter.csr -CA rsa_ca.pem -CAkey rsa_ca.key -CAcreateserial -sha256 -days 2 -extfile inter.cnf -out rsa_inter.pem 2>/dev/null; \
	  printf 'subjectAltName=DNS:app.native.test\nextendedKeyUsage=serverAuth\n' >rsa_san; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null; \
	  openssl req -new -key rsa.key -subj /CN=native.test -out rsa.csr 2>/dev/null; \
	  openssl x509 -req -in rsa.csr -CA rsa_inter.pem -CAkey rsa_inter.key -CAcreateserial -sha256 -days 1 -extfile rsa_san -out rsa.leaf.pem 2>/dev/null; \
	  cat rsa.leaf.pem rsa_inter.pem >rsa.pem; \
	  rsa_ca_hex=$$(openssl rsa -in rsa_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_wrong.key 2>/dev/null; \
	  rsa_wrong_hex=$$(openssl rsa -in rsa_wrong.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_wrong_hex}" -eq 512 && test "$$rsa_ca_hex" != "$$rsa_wrong_hex"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=NativeP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=NativeP384Inter -out p384_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out p384_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key 2>/dev/null; \
	  openssl req -new -key p384.key -subj /CN=native.test -out p384.csr 2>/dev/null; \
	  openssl x509 -req -in p384.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile rsa_san -out p384.leaf.pem 2>/dev/null; \
	  cat p384.leaf.pem p384_inter.pem >p384.pem; \
	  p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong.key 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in p384_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_wrong_hex}" -eq 194 && test "$$p384_ca_hex" != "$$p384_wrong_hex"; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  sleep 0.4; kill -0 "$${peers[0]}"; \
	  code=0; timeout 30 ../native_https "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "native_https failed with code $$code"; cat observed.log; exit "$$code"; fi; \
	  pcode=0; (ulimit -s 3072; timeout 30 ../pure/pure_https "$$ca_hex" "$$wrong_hex" "$$now_utc" "$$rsa_ca_hex" "$$rsa_wrong_hex" "$$p384_ca_hex" "$$p384_wrong_hex") </dev/null || pcode=$$?; \
	  if [[ $$pcode != 0 ]]; then echo "pure_https failed with code $$pcode"; cat observed.log; exit "$$pcode"; fi; \
	  echo "native_https (zero-libsoup) + pure_https (100% static, zero-OpenSSL, 2-cert ECDSA P-256, ECDSA P-384 & RSA-2048, all 3 TLS 1.3 suites, HTTP/1.1 + HTTP/2) live nginx verification passed!"
