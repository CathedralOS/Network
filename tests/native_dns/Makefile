SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
PYTHON ?= python3
DNSMASQ ?= $(shell command -v dnsmasq 2>/dev/null || echo /usr/sbin/dnsmasq)
NGINX ?= nginx
.PHONY: check run trace

check:
	timeout 180 $(OMEGA) --check --verify hosted/native_dns/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_dns/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_dns tests/native_dns/build.omg </dev/null
	@echo "=== native_dns ELF dynamic libraries (must be 100% static: ZERO OpenSSL, ZERO libsoup, ZERO libquiche, ZERO libc) ==="
	@out=$$(ldd build/native_dns/native_dns 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	$(MAKE) -f tests/native_dns/Makefile run

run:
	@py=""; \
	  for cand in "$(PYTHON)" /usr/bin/python3; do \
	    if command -v "$$cand" >/dev/null 2>&1 && "$$cand" -c "import aioquic" >/dev/null 2>&1; then py="$$cand"; break; fi; \
	  done; \
	  if [[ -z "$$py" ]]; then echo "aioquic not installed; cannot run live native_dns check" >&2; exit 1; fi; \
	  umask 077; d=$$(mktemp -d "$$PWD/build/native_dns/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; \
	  cp tests/native_dns/dnsmasq.conf tests/native_dns/nginx.conf tests/native_dns/dns_peers.py "$$d/"; \
	  cd "$$d"; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  printf 'subjectAltName=DNS:resolver.dns.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=DnsP256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null; \
	  openssl req -new -key p256_inter.key -subj /CN=DnsP256Inter -out p256_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p256_inter.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 2 -extfile inter.cnf -out p256_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key 2>/dev/null; \
	  openssl req -new -key p256.key -subj /CN=wrong.dns.test -out p256.csr 2>/dev/null; \
	  openssl x509 -req -in p256.csr -CA p256_inter.pem -CAkey p256_inter.key -CAcreateserial -days 1 -extfile san -out p256.leaf.pem 2>/dev/null; \
	  cat p256.leaf.pem p256_inter.pem >p256.pem; \
	  p256_ca_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_ca_hex}" -eq 130 && [[ "$$p256_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong.key 2>/dev/null; \
	  p256_wrong_hex=$$(openssl pkey -in p256_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=DnsP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=DnsP384Inter -out p384_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out p384_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key 2>/dev/null; \
	  openssl req -new -key p384.key -subj /CN=wrong.dns.test -out p384.csr 2>/dev/null; \
	  openssl x509 -req -in p384.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile san -out p384.leaf.pem 2>/dev/null; \
	  cat p384.leaf.pem p384_inter.pem >p384.pem; \
	  p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong.key 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in p384_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa_ca.key -sha256 -days 2 -subj /CN=DnsRsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null; \
	  openssl req -new -key rsa_inter.key -subj /CN=DnsRsaInter -out rsa_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa_inter.csr -CA rsa_ca.pem -CAkey rsa_ca.key -CAcreateserial -sha256 -days 2 -extfile inter.cnf -out rsa_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null; \
	  openssl req -new -key rsa.key -subj /CN=wrong.dns.test -out rsa.csr 2>/dev/null; \
	  openssl x509 -req -in rsa.csr -CA rsa_inter.pem -CAkey rsa_inter.key -CAcreateserial -sha256 -days 1 -extfile san -out rsa.leaf.pem 2>/dev/null; \
	  cat rsa.leaf.pem rsa_inter.pem >rsa.pem; \
	  rsa_ca_hex=$$(openssl rsa -in rsa_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_wrong.key 2>/dev/null; \
	  rsa_wrong_hex=$$(openssl rsa -in rsa_wrong.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  $(DNSMASQ) -C dnsmasq.conf >dnsmasq.log 2>&1 & peers+=($$!); \
	  "$$py" dns_peers.py >peers.err 2>&1 & peers+=($$!); \
	  for i in {1..100}; do test -f peers.log && grep -q '^READY$$' peers.log && break; sleep .05; done; \
	  grep -q '^READY$$' peers.log || { cat peers.err; exit 1; }; \
	  $(NGINX) -p "$$PWD/" -c nginx.conf -e stderr & peers+=($$!); \
	  sleep 0.3; \
	  code=0; (ulimit -s 3072; timeout 30 $(TRACE) ../native_dns "$$p256_ca_hex" "$$p256_wrong_hex" "$$now_utc" "$$p384_ca_hex" "$$p384_wrong_hex" "$$rsa_ca_hex" "$$rsa_wrong_hex" </dev/null) || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "native_dns failed with code $$code"; cat peers.log; cat peers.err; cat nginx-access.log; exit "$$code"; fi; \
	  grep -q '^DOT p256-v4 ' peers.log; \
	  grep -q '^DOT p256-v6 ' peers.log; \
	  grep -q '^DOT p384-v4 ' peers.log; \
	  grep -q '^DOT rsa-v4 ' peers.log; \
	  grep -q '^DOH POST /dns-query ' peers.log; \
	  grep -q '^DOH GET /dns-query ' peers.log; \
	  grep -q '^DOH POST /wrong-media' peers.log; \
	  grep -q '^DOH POST /not-found' peers.log; \
	  grep -q '^DOQ p256 sid=0 ' peers.log; \
	  grep -q '^DOQ p384 sid=0 ' peers.log; \
	  grep -q '^DOQ badqid sid=0 ' peers.log; \
	  grep -q 'HTTP/2.0" 200' nginx-access.log; \
	  grep -q 'HTTP/1.1" 200' nginx-access.log; \
	  echo "native_dns (100% static zero-OpenSSL/zero-libsoup/zero-libquiche/zero-libc ELF: DoT + DoH HTTP/1.1&2 POST/GET + DoQ RFC 9250 over live dnsmasq/nginx/aioquic, 2-cert P-256/P-384/RSA-2048) passed!"

trace: export TRACE = strace -qq -e trace=socket,connect,bind,close -o ../connect.log
trace: check
	awk -F '[(),]' '/^socket\(AF_INET/ { fd=$$NF; gsub(/[^0-9]/,"",fd); open[fd]=1; opened++ } /^close\(/ && / = 0$$/ { fd=$$2; if (open[fd]) { delete open[fd]; closed++ } } END { printf "native_dns sockets: opened=%d closed=%d\n", opened, closed; exit (opened == 0 || opened != closed) }' build/native_dns/connect.log
