SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx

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
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=cathedral-p256-root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null; \
	  openssl req -new -key p256_inter.key -subj /CN=cathedral-p256-inter -out p256_inter.csr 2>/dev/null; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  openssl x509 -req -in p256_inter.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 2 -extfile inter.cnf -out p256_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_srv.key 2>/dev/null; \
	  openssl req -new -key p256_srv.key -subj /CN=tls13.fixture.test -out p256_srv.csr 2>/dev/null; \
	  openssl x509 -req -in p256_srv.csr -CA p256_inter.pem -CAkey p256_inter.key -CAcreateserial -days 1 -extfile ext.cnf -out p256_srv.pem 2>/dev/null; \
	  cat p256_srv.pem p256_inter.pem >p256_chain.pem; \
	  p256_ca_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_ca_hex}" -eq 130 && [[ "$$p256_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong_ca.key 2>/dev/null; \
	  p256_wrong_hex=$$(openssl pkey -in p256_wrong_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_wrong_hex}" -eq 130 && test "$$p256_ca_hex" != "$$p256_wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa2_ca.key -sha256 -days 2 -subj /CN=cathedral-rsa2-root -addext 'basicConstraints=critical,CA:TRUE' -out rsa2_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2_inter.key 2>/dev/null; \
	  openssl req -new -key rsa2_inter.key -subj /CN=cathedral-rsa2-inter -out rsa2_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa2_inter.csr -CA rsa2_ca.pem -CAkey rsa2_ca.key -CAcreateserial -sha256 -days 2 -extfile inter.cnf -out rsa2_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2_srv.key 2>/dev/null; \
	  openssl req -new -key rsa2_srv.key -subj /CN=tls13.fixture.test -out rsa2_srv.csr 2>/dev/null; \
	  openssl x509 -req -in rsa2_srv.csr -CA rsa2_inter.pem -CAkey rsa2_inter.key -CAcreateserial -sha256 -days 1 -extfile ext.cnf -out rsa2_srv.pem 2>/dev/null; \
	  cat rsa2_srv.pem rsa2_inter.pem >rsa2_chain.pem; \
	  rsa2_ca_hex=$$(openssl rsa -in rsa2_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa2_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa2_wrong.key 2>/dev/null; \
	  rsa2_wrong_hex=$$(openssl rsa -in rsa2_wrong.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa2_wrong_hex}" -eq 512 && test "$$rsa2_ca_hex" != "$$rsa2_wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa4_ca.key -sha384 -days 2 -subj /CN=cathedral-rsa4-root -addext 'basicConstraints=critical,CA:TRUE' -out rsa4_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4_inter.key 2>/dev/null; \
	  openssl req -new -key rsa4_inter.key -subj /CN=cathedral-rsa4-inter -out rsa4_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa4_inter.csr -CA rsa4_ca.pem -CAkey rsa4_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out rsa4_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out rsa4_srv.key 2>/dev/null; \
	  openssl req -new -key rsa4_srv.key -subj /CN=tls13.fixture.test -out rsa4_srv.csr 2>/dev/null; \
	  openssl x509 -req -in rsa4_srv.csr -CA rsa4_inter.pem -CAkey rsa4_inter.key -CAcreateserial -sha384 -days 1 -extfile ext.cnf -out rsa4_srv.pem 2>/dev/null; \
	  rsa4_ca_hex=$$(openssl rsa -in rsa4_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa4_ca_hex}" -eq 1024; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=cathedral-p384-root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=cathedral-p384-inter -out p384_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out p384_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_srv.key 2>/dev/null; \
	  openssl req -new -key p384_srv.key -subj /CN=tls13.fixture.test -out p384_srv.csr 2>/dev/null; \
	  openssl x509 -req -in p384_srv.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile ext.cnf -out p384_srv.pem 2>/dev/null; \
	  cat p384_srv.pem p384_inter.pem >p384_chain.pem; \
	  p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong_ca.key 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in p384_wrong_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_wrong_hex}" -eq 194 && test "$$p384_ca_hex" != "$$p384_wrong_hex"; \
	  printf 'daemon off;\nmaster_process off;\npid nginx.pid;\nerror_log nginx-err.log;\nevents {}\nhttp {\n  client_body_temp_path body;\n  proxy_temp_path proxy;\n  fastcgi_temp_path fastcgi;\n  uwsgi_temp_path uwsgi;\n  scgi_temp_path scgi;\n  access_log nginx-access.log;\n  server {\n    listen 127.0.0.1:30777 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n    ssl_certificate p256_chain.pem;\n    ssl_certificate_key p256_srv.key;\n    location = /hello { return 200 "pure-omega-p256-nginx-ok"; }\n  }\n  server {\n    listen 127.0.0.1:30780 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519:prime256v1;\n    ssl_certificate rsa2_chain.pem;\n    ssl_certificate_key rsa2_srv.key;\n    location = /hello { return 200 "pure-omega-p256-nginx-ok"; }\n  }\n  server {\n    listen 127.0.0.1:30782 ssl;\n    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519:secp384r1;\n    ssl_certificate p384_chain.pem;\n    ssl_certificate_key p384_srv.key;\n    location = /hello { return 200 "pure-omega-p256-nginx-ok"; }\n  }\n}\n' >nginx.conf; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  past_utc=$$(( now_utc - 86400 )); \
	  expired_utc=$$(( now_utc + 172800 )); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30770 -cert srv.pem -key srv.key >srv.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30771 -cert long.pem -key srv.key >long.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_AES_128_GCM_SHA256 -alpn http/1.1 -www -accept 127.0.0.1:30772 -cert srv.pem -key srv.key >aes128.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -alpn http/1.1 -www -accept 127.0.0.1:30773 -cert srv.pem -key srv.key >aes256.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -alpn http/1.1 -www -accept 127.0.0.1:30774 -cert p256_srv.pem -cert_chain p256_inter.pem -key p256_srv.key >p256.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -groups P-256 -alpn http/1.1 -www -accept 127.0.0.1:30775 -cert p256_srv.pem -cert_chain p256_inter.pem -key p256_srv.key >p256g.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -groups P-256 -ciphersuites TLS_AES_256_GCM_SHA384 -alpn http/1.1 -www -accept 127.0.0.1:30776 -cert p256_srv.pem -cert_chain p256_inter.pem -key p256_srv.key >p256a256.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -sigalgs rsa_pss_rsae_sha256 -alpn http/1.1 -www -accept 127.0.0.1:30778 -cert rsa2_srv.pem -cert_chain rsa2_inter.pem -key rsa2_srv.key >rsa2.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs rsa_pss_rsae_sha384 -alpn http/1.1 -www -accept 127.0.0.1:30779 -cert rsa4_srv.pem -cert_chain rsa4_inter.pem -key rsa4_srv.key >rsa4.log 2>&1 & peers+=($$!); \
	  openssl s_server -quiet -tls1_3 -groups P-384 -ciphersuites TLS_AES_256_GCM_SHA384 -alpn http/1.1 -www -accept 127.0.0.1:30781 -cert p384_srv.pem -cert_chain p384_inter.pem -key p384_srv.key >p384.log 2>&1 & peers+=($$!); \
	  $(NGINX_BIN) -p "$$PWD/" -c nginx.conf -e stderr & peers+=($$!); \
	  sleep 0.5; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; \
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
	  p256_x=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30774 </dev/null || p256_x=$$?; \
	  if [[ $$p256_x != 0 ]]; then echo "expected live ECDSA P-256 2-cert chain (X25519) 0, got $$p256_x"; cat p256.log; exit 1; fi; \
	  p256_a128=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30774 aes128 </dev/null || p256_a128=$$?; \
	  if [[ $$p256_a128 != 0 ]]; then echo "expected live ECDSA P-256 AES-128-GCM 0, got $$p256_a128"; cat p256.log; exit 1; fi; \
	  p256_a256=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30774 aes256 </dev/null || p256_a256=$$?; \
	  if [[ $$p256_a256 != 0 ]]; then echo "expected live ECDSA P-256 AES-256-GCM-SHA384 0, got $$p256_a256"; cat p256.log; exit 1; fi; \
	  p256_ecdh=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30775 p256 </dev/null || p256_ecdh=$$?; \
	  if [[ $$p256_ecdh != 0 ]]; then echo "expected live secp256r1 ECDHE + ECDSA P-256 0, got $$p256_ecdh"; cat p256g.log; exit 1; fi; \
	  p256_dual=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30775 dual </dev/null || p256_dual=$$?; \
	  if [[ $$p256_dual != 0 ]]; then echo "expected live 1-RTT dual-ECDH vs -groups P-256 0, got $$p256_dual"; cat p256g.log; exit 1; fi; \
	  p256_s384=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30776 p256-aes256 </dev/null || p256_s384=$$?; \
	  if [[ $$p256_s384 != 0 ]]; then echo "expected live secp256r1 + AES-256-GCM-SHA384 + ECDSA P-256 0, got $$p256_s384"; cat p256a256.log; exit 1; fi; \
	  p256_hyb=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30774 hybrid </dev/null || p256_hyb=$$?; \
	  if [[ $$p256_hyb != 0 ]]; then echo "expected live X25519MLKEM768 hybrid + ECDSA P-256 2-cert chain 0, got $$p256_hyb"; cat p256.log; exit 1; fi; \
	  p256_bad=0; timeout 20 ../native_tls13 "$$p256_wrong_hex" "$$now_utc" 30774 </dev/null || p256_bad=$$?; \
	  if [[ $$p256_bad != 55 ]]; then echo "expected untrusted P-256 CA refusal 55 (ERR_CERT_MISMATCH), got $$p256_bad"; cat p256.log; exit 1; fi; \
	  p256_exp=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$expired_utc" 30774 </dev/null || p256_exp=$$?; \
	  if [[ $$p256_exp != 59 ]]; then echo "expected expired P-256 cert refusal 59 (ERR_CERT_EXPIRED), got $$p256_exp"; cat p256.log; exit 1; fi; \
	  ngx_x=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30777 nginx </dev/null || ngx_x=$$?; \
	  if [[ $$ngx_x != 0 ]]; then echo "expected live nginx HTTPS (X25519 + ECDSA P-256 2-cert chain) 0, got $$ngx_x"; cat nginx-err.log nginx-access.log; exit 1; fi; \
	  ngx_p=0; timeout 20 ../native_tls13 "$$p256_ca_hex" "$$now_utc" 30777 nginx-p256 </dev/null || ngx_p=$$?; \
	  if [[ $$ngx_p != 0 ]]; then echo "expected live nginx HTTPS (secp256r1 + ECDSA P-256 2-cert chain) 0, got $$ngx_p"; cat nginx-err.log nginx-access.log; exit 1; fi; \
	  rsa2_ok=0; timeout 20 ../native_tls13 "$$rsa2_ca_hex" "$$now_utc" 30778 </dev/null || rsa2_ok=$$?; \
	  if [[ $$rsa2_ok != 0 ]]; then echo "expected live RSA-2048 2-cert chain (0x0804 PSS-SHA256) 0, got $$rsa2_ok"; cat rsa2.log; exit 1; fi; \
	  rsa2_bad=0; timeout 20 ../native_tls13 "$$rsa2_wrong_hex" "$$now_utc" 30778 </dev/null || rsa2_bad=$$?; \
	  if [[ $$rsa2_bad != 55 ]]; then echo "expected untrusted RSA-2048 CA refusal 55 (ERR_CERT_MISMATCH), got $$rsa2_bad"; cat rsa2.log; exit 1; fi; \
	  rsa2_exp=0; timeout 20 ../native_tls13 "$$rsa2_ca_hex" "$$expired_utc" 30778 </dev/null || rsa2_exp=$$?; \
	  if [[ $$rsa2_exp != 59 ]]; then echo "expected expired RSA-2048 cert refusal 59 (ERR_CERT_EXPIRED), got $$rsa2_exp"; cat rsa2.log; exit 1; fi; \
	  rsa4_ok=0; timeout 20 ../native_tls13 "$$rsa4_ca_hex" "$$now_utc" 30779 aes256 </dev/null || rsa4_ok=$$?; \
	  if [[ $$rsa4_ok != 0 ]]; then echo "expected live RSA-4096 2-cert chain + AES-256-GCM-SHA384 (0x0805 PSS-SHA384) 0, got $$rsa4_ok"; cat rsa4.log; exit 1; fi; \
	  ngx_r=0; timeout 20 ../native_tls13 "$$rsa2_ca_hex" "$$now_utc" 30780 nginx </dev/null || ngx_r=$$?; \
	  if [[ $$ngx_r != 0 ]]; then echo "expected live nginx HTTPS (RSA-2048 2-cert chain) 0, got $$ngx_r"; cat nginx-err.log nginx-access.log; exit 1; fi; \
	  p384_ecdh=0; timeout 20 ../native_tls13 "$$p384_ca_hex" "$$now_utc" 30781 p384-aes256 </dev/null || p384_ecdh=$$?; \
	  if [[ $$p384_ecdh != 0 ]]; then echo "expected live secp384r1 ECDHE + AES-256-GCM-SHA384 + ECDSA P-384 2-cert chain 0, got $$p384_ecdh"; cat p384.log; exit 1; fi; \
	  p384_bad=0; timeout 20 ../native_tls13 "$$p384_wrong_hex" "$$now_utc" 30781 p384-aes256 </dev/null || p384_bad=$$?; \
	  if [[ $$p384_bad != 55 ]]; then echo "expected untrusted P-384 CA refusal 55 (ERR_CERT_MISMATCH), got $$p384_bad"; cat p384.log; exit 1; fi; \
	  p384_exp=0; timeout 20 ../native_tls13 "$$p384_ca_hex" "$$expired_utc" 30781 p384-aes256 </dev/null || p384_exp=$$?; \
	  if [[ $$p384_exp != 59 ]]; then echo "expected expired P-384 cert refusal 59 (ERR_CERT_EXPIRED), got $$p384_exp"; cat p384.log; exit 1; fi; \
	  ngx_p384_x=0; timeout 20 ../native_tls13 "$$p384_ca_hex" "$$now_utc" 30782 nginx </dev/null || ngx_p384_x=$$?; \
	  if [[ $$ngx_p384_x != 0 ]]; then echo "expected live nginx HTTPS (X25519 + ECDSA P-384 2-cert chain) 0, got $$ngx_p384_x"; cat nginx-err.log nginx-access.log; exit 1; fi; \
	  ngx_p384_g=0; timeout 20 ../native_tls13 "$$p384_ca_hex" "$$now_utc" 30782 nginx-p384 </dev/null || ngx_p384_g=$$?; \
	  if [[ $$ngx_p384_g != 0 ]]; then echo "expected live nginx HTTPS (secp384r1 + ECDSA P-384 2-cert chain) 0, got $$ngx_p384_g"; cat nginx-err.log nginx-access.log; exit 1; fi; \
	  echo "PURE-OMEGA TLS 1.3 LIVE INTEROP WITH OPENSSL 3 + NGINX (ALL 3 SUITES + X25519/SECP256R1/SECP384R1/X25519MLKEM768 + ED25519, ECDSA P-256, ECDSA P-384, RSA-2048 & RSA-4096 2-CERT CHAINS + ZERO OPENSSL LINKED) PASSED!"
