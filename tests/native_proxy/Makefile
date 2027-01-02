# Live verification of 100% pure-Omega static `hosted/native_proxy`
# (SOCKS5 NO_AUTH/USERPASS IPv4/Domain/IPv6, plaintext HTTP CONNECT, and true
# nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT with independent proxy & origin CAs)
# against live nginx TLS 1.3 HTTP/1.1 + HTTP/2 and independent proxy peers.
#
# Run from the repository root:
#   make -f tests/native_proxy/Makefile check
#   make -f tests/native_proxy/Makefile trace
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= python3
NGINX ?= nginx
TRACE ?= 0
D := build/native_proxy
BIN := $(D)/native_proxy_fixture

.PHONY: check trace run
check:
	timeout 180 $(OMEGA) --check --verify hosted/native_proxy/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_proxy/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(D) tests/native_proxy/build.omg </dev/null
	$(MAKE) -f tests/native_proxy/Makefile TRACE=$(TRACE) run

trace:
	$(MAKE) -f tests/native_proxy/Makefile TRACE=1 check

run:
	@echo "=== ELF dynamic libraries (must be 100% static pure-Omega) ==="
	out=$$(ldd $(BIN) 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	export TRACE="$(TRACE)"
	export PYTHON="$(PYTHON)"
	nginx_bin="$(NGINX)"
	umask 077
	d=$$(mktemp -d "$$PWD/$(D)/run.XXXXXXXX")
	root=$$PWD
	cd "$$d"
	pids=()
	cleanup() {
	  if [[ -f "$$d/nginx.pid" ]]; then kill "$$(cat "$$d/nginx.pid")" 2>/dev/null || :; fi
	  for p in "$${pids[@]}"; do kill "$$p" 2>/dev/null || :; wait "$$p" 2>/dev/null || :; done
	  rm -rf "$$d"
	}
	trap cleanup EXIT
	mkdir -p tmp_body tmp_proxy tmp_fcgi tmp_uwsgi tmp_scgi

	# 1. Proxy 2-cert ECDSA P-256 chain (SAN: proxy.local.test)
	printf 'subjectAltName=DNS:proxy.local.test\nextendedKeyUsage=serverAuth\n' >proxy_san.cnf
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out proxy_ca.key 2>/dev/null
	openssl req -x509 -new -key proxy_ca.key -days 2 -subj /CN=ProxyP256Root -addext 'basicConstraints=critical,CA:TRUE' -out proxy_ca.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out proxy_inter.key 2>/dev/null
	openssl req -new -key proxy_inter.key -subj /CN=ProxyP256Inter -out proxy_inter.csr 2>/dev/null
	openssl x509 -req -in proxy_inter.csr -CA proxy_ca.pem -CAkey proxy_ca.key -CAcreateserial -days 2 -extfile <(printf 'basicConstraints=critical,CA:TRUE\n') -out proxy_inter.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out proxy_leaf.key 2>/dev/null
	openssl req -new -key proxy_leaf.key -subj /CN=proxy.local.test -out proxy_leaf.csr 2>/dev/null
	openssl x509 -req -in proxy_leaf.csr -CA proxy_inter.pem -CAkey proxy_inter.key -CAcreateserial -days 1 -extfile proxy_san.cnf -out proxy_leaf.pem 2>/dev/null
	cat proxy_leaf.pem proxy_inter.pem >proxy_chain.pem
	proxy_ca_hex=$$(openssl pkey -in proxy_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out proxy_wrong.key 2>/dev/null
	bad_proxy_hex=$$(openssl pkey -in proxy_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n')

	# 2. Origin 2-cert ECDSA P-384 chain (SAN: origin.proxy.test) — independent CA & curve!
	printf 'subjectAltName=DNS:origin.proxy.test\nextendedKeyUsage=serverAuth\n' >origin_san.cnf
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out origin_ca.key 2>/dev/null
	openssl req -x509 -new -key origin_ca.key -sha384 -days 2 -subj /CN=OriginP384Root -addext 'basicConstraints=critical,CA:TRUE' -out origin_ca.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out origin_inter.key 2>/dev/null
	openssl req -new -key origin_inter.key -subj /CN=OriginP384Inter -out origin_inter.csr 2>/dev/null
	openssl x509 -req -in origin_inter.csr -CA origin_ca.pem -CAkey origin_ca.key -CAcreateserial -sha384 -days 2 -extfile <(printf 'basicConstraints=critical,CA:TRUE\n') -out origin_inter.pem 2>/dev/null
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out origin_leaf.key 2>/dev/null
	openssl req -new -key origin_leaf.key -subj /CN=origin.proxy.test -out origin_leaf.csr 2>/dev/null
	openssl x509 -req -in origin_leaf.csr -CA origin_inter.pem -CAkey origin_inter.key -CAcreateserial -sha384 -days 1 -extfile origin_san.cnf -out origin_leaf.pem 2>/dev/null
	cat origin_leaf.pem origin_inter.pem >origin_chain.pem
	origin_ca_hex=$$(openssl pkey -in origin_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')
	openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out origin_wrong.key 2>/dev/null
	bad_origin_hex=$$(openssl pkey -in origin_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n')

	# 3. Launch independent proxy + backend peers
	"$$PYTHON" "$$root/tests/native_proxy/proxy_peers.py" "$$d/proxy_chain.pem" "$$d/proxy_leaf.key" >proxy.log 2>&1 &
	pids+=($$!)
	for _ in $$(seq 1 50); do grep -q '^PROXY_PEERS_READY' proxy.log && break; sleep 0.05; done
	grep -q '^PROXY_PEERS_READY' proxy.log

	# 4. Launch real nginx TLS 1.3 HTTP/1.1 + HTTP/2 origin (IPv4 + IPv6)
	cp "$$root/tests/native_proxy/nginx.conf" "$$d/nginx.conf"
	"$$nginx_bin" -p "$$d/" -c "$$d/nginx.conf" &
	pids+=($$!)
	for _ in $$(seq 1 50); do
	  "$$PYTHON" -c 'import socket; s=socket.create_connection(("127.0.0.1",19443),0.2); s.close()' 2>/dev/null && break
	  sleep 0.05
	done

	now_utc=$$(( $$(date -u +%s) + 10 ))
	ulimit -s 3072
	if [[ "$$TRACE" == "1" ]]; then
	  timeout 30 strace -f -qq -e trace=socket,connect,close -o sockets "$$root/$(BIN)" "$$proxy_ca_hex" "$$origin_ca_hex" "$$bad_proxy_hex" "$$bad_origin_hex" "$$now_utc" </dev/null
	  conns=$$(grep -c 'connect(' sockets)
	  echo "traced_connects=$$conns"
	  test "$$conns" = 17
	  awk -F '[(),]' '/connect\(.*AF_INET/ { live[$$2]=1 } /close\(.*= 0$$/ && live[$$2] { delete live[$$2]; closed++ } END { print "traced_closed=" closed+0; exit (closed != 17) }' sockets
	else
	  timeout 30 "$$root/$(BIN)" "$$proxy_ca_hex" "$$origin_ca_hex" "$$bad_proxy_hex" "$$bad_origin_hex" "$$now_utc" </dev/null
	fi
	echo "PURE-OMEGA STATIC PROXY (18 cases: SOCKS5 IPv4/Domain/IPv6 + USERPASS, HTTP CONNECT, Nested TLS 1.3-in-TLS 1.3 HTTPS CONNECT H1+H2, zero OpenSSL/libsoup/libc) PASSED!"
