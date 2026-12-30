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
	  for port in 35451 35452 35453 35454 35455; do \
	    ip=127.0.0.1; if [[ $$port == 35452 ]]; then ip=192.0.2.1; fi; \
	    addr=127.0.0.1; identity=IP:$$ip; if [[ $$port -ge 35454 ]]; then identity=DNS:chat.invalid; fi; if [[ $$port == 35455 ]]; then addr='[::1]'; fi; \
	    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$port.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$port.pem"; \
	    extra=(); if [[ $$port == 35453 ]]; then extra+=(--binary); fi; \
	    $(WEBSOCKETD) --sameorigin "$${extra[@]}" --address="$$addr" --port="$$port" --ssl --sslkey="$$port.key" --sslcert="$$port.pem" /bin/cat >"$$port.log" 2>&1 & peers+=($$!); \
	  done; \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat *.log; exit 1; }; done; \
	  HTTPS_PROXY=http://127.0.0.1:35450 ALL_PROXY=http://127.0.0.1:35450 NO_PROXY= G_DEBUG=fatal-warnings timeout 35 $(TRACE) ../wss "$$PWD/ca.pem" </dev/null || { code=$$?; tail -n 6 *.log; exit "$$code"; }; \
	  grep -Fq 'chat.invalid:35454/pressure' 35454.log; grep -Fq 'chat.invalid:35454/v4' 35454.log; grep -Fq 'chat.invalid:35455/v6' 35455.log; \
	  if grep -E '/(absent|port|unknown|name|literal|numeric|scope)' *.log; then exit 1; fi; \
	  grep -Fq '35451/' 35451.log; \
	  if grep -Fq '/system-trust' 35451.log; then echo 'WSS upgrade reached peer under an untrusted CA' >&2; exit 1; fi

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/wss/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/wss/connect.log)" = 15
	test "$$(grep -c 'sin_port=htons(3545[1-4]).*inet_addr("127.0.0.1")' build/wss/connect.log)" = 14
	test "$$(grep -c 'sin6_port=htons(35455).*inet_pton(AF_INET6, "::1"' build/wss/connect.log)" = 1
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 15) }' build/wss/connect.log
