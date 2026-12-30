SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
TINYPROXY ?= tinyproxy
.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/proxy/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/proxy tests/proxy/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/proxy/peer.XXXXXXXX"); origin=""; proxy=""; \
	  cleanup() { for pid in "$$proxy" "$$origin"; do if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/proxy/{origin.conf,tinyproxy.conf,origin.txt,connect.txt} "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=ProxyTestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for name in site wrong; do \
	    ip=127.0.0.2; if [[ $$name == wrong ]]; then ip=127.0.0.1; fi; \
	    printf 'subjectAltName=IP:%s\nextendedKeyUsage=serverAuth\n' "$$ip" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  printf '^127[.]0[.]0[.]2$$\n' >allow; printf 'Filter "%s/allow"\nPidFile "%s/proxy.pid"\nLogFile "%s/proxy.log"\n' "$$PWD" "$$PWD" "$$PWD" >>tinyproxy.conf; \
	  $(NGINX_BIN) -p "$$PWD/" -c origin.conf -e stderr & origin=$$!; \
	  $(TINYPROXY) -d -c "$$PWD/tinyproxy.conf" >startup.log 2>&1 & proxy=$$!; \
	  sleep .4; kill -0 "$$origin"; kill -0 "$$proxy" || { cat startup.log; exit 1; }; \
	  code=0; G_DEBUG=fatal-warnings NO_PROXY='*' no_proxy='*' https_proxy=http://127.0.0.1:30665 timeout 30 $(TRACE) ../proxy "$$PWD/ca.pem" </dev/null || code=$$?; \
	  grep -Eo 'CONNECT 127[.]0[.]0[.]2:[0-9]+' proxy.log >routes.txt; \
	  diff -u connect.txt routes.txt; diff -u origin.txt observed.log; exit "$$code"

.PHONY: trace
trace: TRACE = strace -f -s 4096 -o ../connect.log -e trace=connect,close,sendmsg,sendto,writev
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/proxy/connect.log)" = 10
	test "$$(grep -c 'sin_port=htons(30660).*inet_addr("127.0.0.1")' build/proxy/connect.log)" = 9
	test "$$(grep -c 'sin_port=htons(30664).*inet_addr("127.0.0.1")' build/proxy/connect.log)" = 1
	test "$$(grep -c 'CONNECT 127' build/proxy/connect.log)" = 9
	! grep -iE 'Cookie:|Authorization:' build/proxy/connect.log
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 10) }' build/proxy/connect.log
