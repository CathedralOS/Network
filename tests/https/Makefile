SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGHTTPD ?= nghttpd
.PHONY: check compile peers
check: compile
	$(MAKE) -f tests/https/Makefile peers
compile:
	timeout 120 $(OMEGA) --check --verify tests/https/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/https tests/https/build.omg </dev/null
peers:
	@umask 077; d=$$(mktemp -d "$$PWD/build/https/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; mkdir public; mkfifo public/stall; \
	  printf '<h1>Cathedral</h1>' >public/index.html; head -c 32768 /dev/zero >public/full; head -c 65537 /dev/zero >public/over; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for port in 30443 30444; do \
	    ip=127.0.0.1; if [[ $$port == 30444 ]]; then ip=192.0.2.1; fi; \
	    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$$ip" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$port.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$port.pem"; \
	    $(NGHTTPD) -a 127.0.0.1 -d public "$$port" "$$port.key" "$$port.pem" >"$$port.log" 2>&1 & peers+=($$!); \
	  done; \
	  printf 'HTTP/1.1 304 Not Modified\r\nETag: "v1"\r\nSet-Cookie: first=1; Secure\r\nSet-Cookie: second=2; Secure\r\nConnection: close\r\n\r\n' >public/state; \
	  printf "HTTP/1.1 302 Found\r\nLocation: /index.html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n" > public/redirect; \
	  printf "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n" > public/encoded; gzip -nc public/index.html >> public/encoded; \
	  (cd public; exec openssl s_server -quiet -HTTP -accept 127.0.0.1:30445 -key ../30443.key -cert ../30443.pem) >legacy.log 2>&1 & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; \
	  timeout 30 ../https "$$PWD/ca.pem" </dev/null
