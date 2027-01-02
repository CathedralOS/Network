# Live verification of 100% pure-Omega static `hosted/native_dns_server`
# (UDP RFC 1035, TCP RFC 1035 §4.2.2, DoT RFC 7858 TLS 1.3 ALPN `dot`,
# DoH RFC 8484 HTTP/1.1 & HTTP/2 `POST`/`GET`, and DoQ RFC 9250 QUIC v1 ALPN `doq`)
# against BOTH independent external peers (`curl`, Python `socket`/`ssl`/`aioquic`)
# AND our own 100% pure-Omega static `hosted/native_dns` client (zero C libs on either side).
#
# Run from the repository root:
#   make -f tests/native_dns_server/Makefile check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= /usr/bin/python3
CURL ?= curl
D := build/native_dns_server
SRV := $(D)/native_dns_server_fixture
CLI := $(D)/client/native_dns_client_fixture

.PHONY: check run
check:
	timeout 180 $(OMEGA) --check --verify hosted/native_dns_server/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_dns_server/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_dns_server/client/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D) tests/native_dns_server/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D)/client tests/native_dns_server/client/build.omg </dev/null
	$(MAKE) -f tests/native_dns_server/Makefile run

run:
	@echo "=== ELF dynamic libraries (both server and client must be 100% static pure-Omega) ==="
	out1=$$(ldd $(SRV) 2>&1 || true); echo "server: $$out1"; echo "$$out1" | grep -q 'not a dynamic executable'
	out2=$$(ldd $(CLI) 2>&1 || true); echo "client: $$out2"; echo "$$out2" | grep -q 'not a dynamic executable'
	py="$(PYTHON)"
	if ! "$$py" -c 'import aioquic' 2>/dev/null; then py=python3; fi
	umask 077
	d=$$(mktemp -d "$$PWD/$(D)/run.XXXXXXXX")
	root=$$PWD
	cd "$$d"
	pids=()
	cleanup() {
	  for p in "$${pids[@]}"; do kill "$$p" 2>/dev/null || :; wait "$$p" 2>/dev/null || :; done
	  rm -rf "$$d"
	}
	trap cleanup EXIT

	# 1. Self-signed ECDSA P-256 leaf cert (SAN: dns.omega.test) + raw 32B scalar & 65B pubkey
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key 2>/dev/null
	openssl req -x509 -new -key p256.key -days 2 -subj /CN=dns.omega.test \
	  -addext 'subjectAltName=DNS:dns.omega.test' -addext 'basicConstraints=critical,CA:TRUE' \
	  -addext 'keyUsage=digitalSignature,keyCertSign' -addext 'extendedKeyUsage=serverAuth' \
	  -out p256.pem 2>/dev/null
	openssl x509 -in p256.pem -outform DER -out p256.der
	p256_cert_hex=$$(od -An -tx1 p256.der | tr -d ' \n')
	p256_key_hex=$$("$$py" -c 'import subprocess, re; out=subprocess.check_output(["openssl","ec","-in","p256.key","-text","-noout"],stderr=subprocess.DEVNULL).decode(); m=re.search(r"priv:\n(.*?)\npub:",out,re.S); h=re.sub(r"[^0-9a-fA-F]","",m.group(1)).lstrip("0").rjust(64,"0"); print(h[-64:])')
	p256_pub_hex=$$(openssl pkey -in p256.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong.key 2>/dev/null
	p256_wrong_hex=$$(openssl pkey -in p256_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')

	# 2. Self-signed ECDSA P-384 leaf cert (SAN: dns.omega.test) + raw 48B scalar & 97B pubkey
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key 2>/dev/null
	openssl req -x509 -new -key p384.key -sha384 -days 2 -subj /CN=dns.omega.test \
	  -addext 'subjectAltName=DNS:dns.omega.test' -addext 'basicConstraints=critical,CA:TRUE' \
	  -addext 'keyUsage=digitalSignature,keyCertSign' -addext 'extendedKeyUsage=serverAuth' \
	  -out p384.pem 2>/dev/null
	openssl x509 -in p384.pem -outform DER -out p384.der
	p384_cert_hex=$$(od -An -tx1 p384.der | tr -d ' \n')
	p384_key_hex=$$("$$py" -c 'import subprocess, re; out=subprocess.check_output(["openssl","ec","-in","p384.key","-text","-noout"],stderr=subprocess.DEVNULL).decode(); m=re.search(r"priv:\n(.*?)\npub:",out,re.S); h=re.sub(r"[^0-9a-fA-F]","",m.group(1)).lstrip("0").rjust(96,"0"); print(h[-96:])')
	p384_pub_hex=$$(openssl pkey -in p384.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong.key 2>/dev/null
	p384_wrong_hex=$$(openssl pkey -in p384_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')

	now_utc=$$(( $$(date -u +%s) + 10 ))
	ulimit -s 3072

	# === A. Plain UDP IPv4 (7 queries + short-packet refusal) & IPv6 (2 queries) ===
	"$$root/$(SRV)" udp4 29053 7 >udp4.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" udp4 29053
	wait "$$sp"; cat udp4.log; grep -q 'queries=7 nx=1 err=2 ref=1' udp4.log

	"$$root/$(SRV)" udp6 29054 2 >udp6.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" udp6 29054
	wait "$$sp"; cat udp6.log; grep -q 'queries=2' udp6.log

	# === B. Plain TCP RFC 1035 §4.2.2 (pipelined 2q + invalid length refusal) ===
	"$$root/$(SRV)" tcp4 29055 2 >tcp4.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" tcp4 29055
	wait "$$sp"; cat tcp4.log; grep -q 'conns=2 queries=2 ref=1' tcp4.log

	# === C. DoT TLS 1.3 (ALPN `dot`): external ssl + pure-Omega native_dns (P-256 v4, P-256 v6, P-384 v4) ===
	"$$root/$(SRV)" dot4-p256 29853 4 "$$p256_cert_hex" "$$p256_key_hex" >dot4_p256.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" dot 29853 v4 "$$d/p256.pem" p256_v4
	"$$root/$(CLI)" dot4-p256 29853 "$$p256_pub_hex" "$$p256_wrong_hex" "$$now_utc"
	wait "$$sp"; cat dot4_p256.log; grep -q 'queries=4' dot4_p256.log

	"$$root/$(SRV)" dot6-p256 29854 4 "$$p256_cert_hex" "$$p256_key_hex" >dot6_p256.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" dot 29854 v6 "$$d/p256.pem" p256_v6
	"$$root/$(CLI)" dot6-p256 29854 "$$p256_pub_hex" "$$p256_wrong_hex" "$$now_utc"
	wait "$$sp"; cat dot6_p256.log; grep -q 'queries=4' dot6_p256.log

	"$$root/$(SRV)" dot4-p384 29855 4 "$$p384_cert_hex" "$$p384_key_hex" >dot4_p384.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" dot 29855 v4 "$$d/p384.pem" p384_v4
	"$$root/$(CLI)" dot4-p384 29855 "$$p384_pub_hex" "$$p384_wrong_hex" "$$now_utc"
	wait "$$sp"; cat dot4_p384.log; grep -q 'queries=4' dot4_p384.log

	# === D. DoH RFC 8484 (HTTP/1.1 & HTTP/2 ALPN h2): external curl + refusals + pure-Omega native_dns (P-256 & P-384) ===
	"$$py" "$$root/tests/native_dns_server/external_client.py" emit_q api.omega.test 1 raw >q_a.bin
	q_a_b64=$$("$$py" "$$root/tests/native_dns_server/external_client.py" emit_q api.omega.test 1 b64)

	"$$root/$(SRV)" doh4-p256 29443 11 "$$p256_cert_hex" "$$p256_key_hex" >doh4_p256.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	# External curl: H1 POST, H2 POST, H2 GET, plus 415/404/400/405 refusals
	$(CURL) -sSf --tlsv1.3 --http1.1 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 \
	  -H 'Content-Type: application/dns-message' --data-binary @q_a.bin https://dns.omega.test:29443/dns-query | "$$py" "$$root/tests/native_dns_server/external_client.py" verify_a
	echo "PASS ext_doh_p256_curl_h1_post"
	$(CURL) -sSf --tlsv1.3 --http2 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 \
	  -H 'Content-Type: application/dns-message' --data-binary @q_a.bin https://dns.omega.test:29443/dns-query | "$$py" "$$root/tests/native_dns_server/external_client.py" verify_a
	echo "PASS ext_doh_p256_curl_h2_post"
	$(CURL) -sSf --tlsv1.3 --http2 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 \
	  "https://dns.omega.test:29443/dns-query?dns=$$q_a_b64" | "$$py" "$$root/tests/native_dns_server/external_client.py" verify_a
	echo "PASS ext_doh_p256_curl_h2_get"
	c415=$$($(CURL) -s -o /dev/null -w '%{http_code}' --tlsv1.3 --http2 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 -H 'Content-Type: application/json' --data-binary @q_a.bin https://dns.omega.test:29443/dns-query); test "$$c415" = 415; echo "PASS ext_doh_refuse_415"
	c404=$$($(CURL) -s -o /dev/null -w '%{http_code}' --tlsv1.3 --http2 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 -H 'Content-Type: application/dns-message' --data-binary @q_a.bin https://dns.omega.test:29443/wrong); test "$$c404" = 404; echo "PASS ext_doh_refuse_404"
	c400=$$($(CURL) -s -o /dev/null -w '%{http_code}' --tlsv1.3 --http2 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 'https://dns.omega.test:29443/dns-query?dns=Zg=='); test "$$c400" = 400; echo "PASS ext_doh_refuse_400_padded"
	c405=$$($(CURL) -s -o /dev/null -w '%{http_code}' --tlsv1.3 --http1.1 --cacert p256.pem --resolve dns.omega.test:29443:127.0.0.1 -X PUT https://dns.omega.test:29443/dns-query); test "$$c405" = 405; echo "PASS ext_doh_refuse_405"
	# Pure-Omega native_dns <-> pure-Omega native_dns_server DoH (4 connections)
	"$$root/$(CLI)" doh4-p256 29443 "$$p256_pub_hex" "$$p256_wrong_hex" "$$now_utc"
	wait "$$sp"; cat doh4_p256.log; grep -q 'post=4 get=2 refusals=4' doh4_p256.log

	"$$root/$(SRV)" doh4-p384 29444 5 "$$p384_cert_hex" "$$p384_key_hex" >doh4_p384.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	$(CURL) -sSf --tlsv1.3 --http2 --cacert p384.pem --resolve dns.omega.test:29444:127.0.0.1 \
	  -H 'Content-Type: application/dns-message' --data-binary @q_a.bin https://dns.omega.test:29444/dns-query | "$$py" "$$root/tests/native_dns_server/external_client.py" verify_a
	echo "PASS ext_doh_p384_curl_h2_post"
	"$$root/$(CLI)" doh4-p384 29444 "$$p384_pub_hex" "$$p384_wrong_hex" "$$now_utc"
	wait "$$sp"; cat doh4_p384.log; grep -q 'post=3 get=1' doh4_p384.log

	# === E. DoQ RFC 9250 (QUIC v1 ALPN `doq`): external aioquic + pure-Omega native_dns (P-256 v4, P-256 v6, P-384 v4) ===
	"$$root/$(SRV)" doq4-p256 29856 4 "$$p256_cert_hex" "$$p256_key_hex" >doq4_p256.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" doq 29856 v4 "$$d/p256.pem" p256_v4
	"$$root/$(CLI)" doq4-p256 29856 "$$p256_pub_hex" "$$p256_wrong_hex" "$$now_utc"
	wait "$$sp"; cat doq4_p256.log; grep -q 'conns=4 queries=5 proto_ref=1' doq4_p256.log

	"$$root/$(SRV)" doq6-p256 29857 4 "$$p256_cert_hex" "$$p256_key_hex" >doq6_p256.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" doq 29857 v6 "$$d/p256.pem" p256_v6
	"$$root/$(CLI)" doq6-p256 29857 "$$p256_pub_hex" "$$p256_wrong_hex" "$$now_utc"
	wait "$$sp"; cat doq6_p256.log; grep -q 'conns=4 queries=5 proto_ref=1' doq6_p256.log

	"$$root/$(SRV)" doq4-p384 29858 4 "$$p384_cert_hex" "$$p384_key_hex" >doq4_p384.log 2>&1 &
	sp=$$!; pids+=($$sp); sleep 0.15
	"$$py" "$$root/tests/native_dns_server/external_client.py" doq 29858 v4 "$$d/p384.pem" p384_v4
	"$$root/$(CLI)" doq4-p384 29858 "$$p384_pub_hex" "$$p384_wrong_hex" "$$now_utc"
	wait "$$sp"; cat doq4_p384.log; grep -q 'conns=4 queries=5 proto_ref=1' doq4_p384.log

	echo "PURE-OMEGA STATIC AUTHORITATIVE DNS SERVER (UDP4/6, TCP, DoT ALPN dot, DoH H1+H2 POST/GET, DoQ QUIC v1 ALPN doq; external + pure-Omega static client; ECDSA P-256 & P-384; zero OpenSSL/libsoup/libquiche/libc) PASSED!"
