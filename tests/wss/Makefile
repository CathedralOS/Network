SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
WEBSOCKETD ?= websocketd
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/wss/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/wss tests/wss/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/wss/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for port in 35451 35452 35453; do \
	    ip=127.0.0.1; if [[ $$port == 35452 ]]; then ip=192.0.2.1; fi; \
	    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$$ip" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$port.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$port.pem"; \
	    extra=(); if [[ $$port == 35453 ]]; then extra+=(--binary); fi; \
	    $(WEBSOCKETD) --sameorigin "$${extra[@]}" --address=127.0.0.1 --port="$$port" --ssl --sslkey="$$port.key" --sslcert="$$port.pem" /bin/cat >"$$port.log" 2>&1 & peers+=($$!); \
	  done; \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat 35451.log; exit 1; }; done; \
	  G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../wss "$$PWD/ca.pem" </dev/null || { code=$$?; tail -n 6 35451.log 35453.log; exit "$$code"; }; \
	  grep -Fq '35451/' 35451.log; \
	  if grep -Fq '/system-trust' 35451.log; then echo 'WSS upgrade reached peer under an untrusted CA' >&2; exit 1; fi
