# Live verification of 100% pure-Omega static HTTP/3 over QUIC v1 server
# (`hosted/native_http3_server`) against BOTH independent external `aioquic`
# AND our 100% pure-Omega static `hosted/native_http3` client (zero C libraries
# on either side!) over ECDSA P-256 IPv4, ECDSA P-384 IPv4, and ECDSA P-256 IPv6.
#
# Run from the repository root:
#   make -f tests/native_http3_server/Makefile check
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= python3
D_SRV := build/native_http3_server
D_CLI := build/native_http3_server_client
SRV_BIN := $(D_SRV)/native_http3_server_fixture
CLI_BIN := $(D_CLI)/omega_h3_client_fixture

.PHONY: check run
check:
	timeout 180 $(OMEGA) --check --verify hosted/native_http3_server/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_http3_server/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_http3_server/client/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D_SRV) tests/native_http3_server/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D_CLI) tests/native_http3_server/client/build.omg </dev/null
	$(MAKE) -f tests/native_http3_server/Makefile run

run:
	@echo "=== ELF dynamic libraries (BOTH server & client must be 100% static pure-Omega) ==="
	out=$$(ldd $(SRV_BIN) 2>&1 || true); echo "server: $$out"; echo "$$out" | grep -q 'not a dynamic executable'
	out=$$(ldd $(CLI_BIN) 2>&1 || true); echo "client: $$out"; echo "$$out" | grep -q 'not a dynamic executable'
	py=""
	for cand in "$(PYTHON)" /usr/bin/python3; do
	  if command -v "$$cand" >/dev/null 2>&1 && "$$cand" -c "import aioquic" >/dev/null 2>&1; then py="$$cand"; break; fi
	done
	if [[ -z "$$py" ]]; then echo "aioquic not installed; cannot run live native_http3_server check" >&2; exit 1; fi
	umask 077
	d=$$(mktemp -d "$$PWD/$(D_SRV)/run.XXXXXXXX")
	pids=()
	cleanup() { for p in "$${pids[@]}"; do kill "$$p" 2>/dev/null || :; wait "$$p" 2>/dev/null || :; done; rm -rf "$$d"; }
	trap cleanup EXIT
	free_udp_port() { "$$py" -c 'import socket,sys; fam=socket.AF_INET6 if sys.argv[1]=="v6" else socket.AF_INET; s=socket.socket(fam,socket.SOCK_DGRAM); s.bind(("::1" if fam==socket.AF_INET6 else "127.0.0.1",0)); print(s.getsockname()[1]); s.close()' "$$1"; }
	extract_ec_priv_hex() { "$$py" -c 'import sys; from cryptography.hazmat.primitives.serialization import load_pem_private_key; k=load_pem_private_key(open(sys.argv[1],"rb").read(),None); n=int(sys.argv[2]); print(k.private_numbers().private_value.to_bytes(n,"big").hex())' "$$1" "$$2"; }
	printf 'subjectAltName=DNS:h3.native.test\nextendedKeyUsage=serverAuth\n' >"$$d/san.cnf"

	# 1. ECDSA P-256 CA + Leaf
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/p256_ca.key" 2>/dev/null
	openssl req -x509 -new -key "$$d/p256_ca.key" -days 2 -subj /CN=H3SrvP256CA -addext 'basicConstraints=critical,CA:TRUE' -out "$$d/p256_ca.pem" 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/p256_leaf.key" 2>/dev/null
	openssl req -new -key "$$d/p256_leaf.key" -subj /CN=h3.native.test -out "$$d/p256_leaf.csr" 2>/dev/null
	openssl x509 -req -in "$$d/p256_leaf.csr" -CA "$$d/p256_ca.pem" -CAkey "$$d/p256_ca.key" -CAcreateserial -days 1 -extfile "$$d/san.cnf" -outform DER -out "$$d/p256_leaf.der" 2>/dev/null
	p256_cert_hex=$$(od -An -tx1 "$$d/p256_leaf.der" | tr -d ' \n')
	p256_priv_hex=$$(extract_ec_priv_hex "$$d/p256_leaf.key" 32)
	p256_ca_hex=$$(openssl pkey -in "$$d/p256_ca.key" -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$$d/p256_wrong.key" 2>/dev/null
	p256_wrong_hex=$$(openssl pkey -in "$$d/p256_wrong.key" -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')

	# 2. ECDSA P-384 CA + Leaf
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_ca.key" 2>/dev/null
	openssl req -x509 -new -key "$$d/p384_ca.key" -sha384 -days 2 -subj /CN=H3SrvP384CA -addext 'basicConstraints=critical,CA:TRUE' -out "$$d/p384_ca.pem" 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_leaf.key" 2>/dev/null
	openssl req -new -key "$$d/p384_leaf.key" -subj /CN=h3.native.test -out "$$d/p384_leaf.csr" 2>/dev/null
	openssl x509 -req -in "$$d/p384_leaf.csr" -CA "$$d/p384_ca.pem" -CAkey "$$d/p384_ca.key" -CAcreateserial -sha384 -days 1 -extfile "$$d/san.cnf" -outform DER -out "$$d/p384_leaf.der" 2>/dev/null
	p384_cert_hex=$$(od -An -tx1 "$$d/p384_leaf.der" | tr -d ' \n')
	p384_priv_hex=$$(extract_ec_priv_hex "$$d/p384_leaf.key" 48)
	p384_ca_hex=$$(openssl pkey -in "$$d/p384_ca.key" -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$$d/p384_wrong.key" 2>/dev/null
	p384_wrong_hex=$$(openssl pkey -in "$$d/p384_wrong.key" -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')

	now_utc=$$(( $$(date -u +%s) + 10 ))
	run_profile() {
	  local name="$$1" fam="$$2" host="$$3" kind="$$4" cert_hex="$$5" priv_hex="$$6" ca_pem="$$7" ca_hex="$$8" bad_hex="$$9" adv="$${10}"
	  local port=$$(free_udp_port "$$fam")
	  local slog="$$d/srv_$${name}.log"
	  (ulimit -s 3072; timeout 25 $(SRV_BIN) "$$fam" "$$port" "$$kind" "$$cert_hex" "$$priv_hex" 2) </dev/null >"$$slog" 2>&1 &
	  local spid=$$!; pids+=("$$spid")
	  for _ in $$(seq 1 40); do grep -q '^READY' "$$slog" && break; kill -0 "$$spid"; sleep 0.05; done
	  sleep 0.05
	  echo "=== [$$name] External aioquic HTTP/3 + gRPC + adversarial verification ==="
	  if [[ "$$adv" == "1" ]]; then
	    "$$py" tests/native_http3_server/aioquic_client.py "$$host" "$$port" "$$ca_pem" --adv
	  else
	    "$$py" tests/native_http3_server/aioquic_client.py "$$host" "$$port" "$$ca_pem"
	  fi
	  echo "=== [$$name] Pure-Omega static hosted/native_http3 <-> hosted/native_http3_server (ZERO C libs!) ==="
	  (ulimit -s 3072; timeout 20 $(CLI_BIN) "$$fam" "$$port" "$$kind" "$$ca_hex" "$$bad_hex" "$$now_utc") </dev/null
	  wait "$$spid"
	  cat "$$slog"
	  grep -q '^SERVED_OK' "$$slog"
	}
	run_profile p256_v4 v4 127.0.0.1 p256 "$$p256_cert_hex" "$$p256_priv_hex" "$$d/p256_ca.pem" "$$p256_ca_hex" "$$p256_wrong_hex" 1
	run_profile p384_v4 v4 127.0.0.1 p384 "$$p384_cert_hex" "$$p384_priv_hex" "$$d/p384_ca.pem" "$$p384_ca_hex" "$$p384_wrong_hex" 0
	run_profile p256_v6 v6 ::1       p256 "$$p256_cert_hex" "$$p256_priv_hex" "$$d/p256_ca.pem" "$$p256_ca_hex" "$$p256_wrong_hex" 0
	echo "PURE-OMEGA STATIC HTTP/3 SERVER (aioquic + pure-Omega client<->server, P-256 IPv4/IPv6 & P-384, gRPC trailers, 6 KiB stream, 2 KiB POST, adversarial refusals) PASSED!"
