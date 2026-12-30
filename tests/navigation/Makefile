SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/navigation/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/navigation tests/navigation/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/navigation/peer.XXXXXXXX"); peer=""; h2=""; \
	  cleanup() { if [[ -n $$h2 ]]; then kill "$$h2" 2>/dev/null || :; wait "$$h2" || :; fi; if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; mkdir public; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: max-age=600\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncached' >public/save; \
	  printf 'HTTP/1.1 302 Found\r\nSet-Cookie: a=1; Secure; Path=/finish\r\nSet-Cookie: b=2; HttpOnly; Secure; Path=/save\r\nSet-Cookie: c=3; Domain=example.test\r\nLocation: finish#anchor\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' >public/start; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 4\r\nConnection: close\r\n\r\ndone' >public/finish; \
	  printf 'HTTP/1.1 303 Move\r\nLocation: https://127.0.0.1:1/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' >public/cross; \
	  printf 'HTTP/1.1 307 Move\r\nLocation: /loop\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' >public/loop; \
	  for file in a b c d e f; do \
	    control=max-age=600; if [[ $$file == f ]]; then control=no-store; fi; \
	    printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: %s\r\nContent-Length: 1\r\nConnection: close\r\n\r\n%s' "$$control" "$$file" >"public/$$file"; \
	  done; \
	  printf other >public/alternate; printf live >public/item; nghttpd -a 127.0.0.1 -d public 30546 peer.key peer.pem >h2.log 2>&1 & h2=$$!; \
	  (cd public; exec openssl s_server -quiet -HTTP -accept 127.0.0.1:30545 -key ../peer.key -cert ../peer.pem) >peer.log 2>&1 & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; kill -0 "$$h2"; timeout 30 ../navigation "$$PWD/peer.pem" </dev/null
