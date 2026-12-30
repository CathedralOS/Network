SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/hsts/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/hosted-hsts tests/hsts/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/hosted-hsts/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; mkdir public; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:fixture.test,DNS:sub.fixture.test -keyout peer.key -out peer.pem; \
	  printf 'HTTP/1.1 200 OK\r\nStrict-Transport-Security: max-age=600; includeSubDomains\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' >public/start; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok' >public/item; \
	  (cd public; exec openssl s_server -quiet -HTTP -accept 127.0.0.1:30578 -key ../peer.key -cert ../peer.pem) >peer.log 2>&1 & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; touch store; \
	  field=$$(curl -q -fsS --noproxy '*' --hsts store --cacert peer.pem --max-time 5 --resolve fixture.test:30578:127.0.0.1 -o /dev/null -w '%header{strict-transport-security}' https://fixture.test:30578/start); \
	  effective=$$(curl -q -fsS --noproxy '*' --hsts store --cacert peer.pem --max-time 5 --resolve sub.fixture.test:30578:127.0.0.1 -o body -w '%{url_effective}' http://sub.fixture.test:30578/item); \
	  test "$$effective" = 'https://sub.fixture.test:30578/item'; test "$$(cat body)" = ok; \
	  timeout 10 ../hsts "$$field" </dev/null
