SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
NGINX_BIN ?= nginx
STREAM_MODULE ?= /usr/lib/nginx/modules/ngx_stream_module.so
TINYPROXY ?= tinyproxy
.PHONY: check run trace
check:
	timeout 150 $(OMEGA) --check --verify tests/proxy/secure/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/secure_proxy tests/proxy/secure/build.omg </dev/null
	$(MAKE) -f tests/proxy/secure/Makefile run TRACE="$(TRACE)"
run:
	@umask 077
	d=$$(mktemp -d "$$PWD/build/secure_proxy/peer.XXXXXXXX")
	peers=()
	cleanup() {
	    for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done
	    rm -rf -- "$$d"
	}
	trap cleanup EXIT
	cp tests/proxy/secure/{peer,proxy}.conf "$$d"
	cd "$$d"
	sed -i 's|MODULE_PATH|$(STREAM_MODULE)|' peer.conf
	mkdir public
	head -c 131073 /dev/zero >public/data
	ln public/data public/slow
	ln public/data public/stop
	for name in relay origin; do
	    dns=relay.test
	    if [[ "$$name" == origin ]]; then dns=localhost; fi
	    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=$$name" -addext basicConstraints=critical,CA:true -keyout "$$name-root.key" -out "$$name-ca.pem"
	    printf 'subjectAltName=DNS:%s\nextendedKeyUsage=serverAuth\n' "$$dns" >san
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr
	    openssl x509 -req -in leaf.csr -CA "$$name-ca.pem" -CAkey "$$name-root.key" -days 1 -extfile san -out "$$name.pem"
	done
	printf '^localhost$$\n' >allow
	printf 'Filter "%s/allow"\nPidFile "%s/proxy.pid"\nLogFile "%s/proxy.log"\n' "$$PWD" "$$PWD" "$$PWD" >>proxy.conf
	$(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!)
	$(TINYPROXY) -d -c "$$PWD/proxy.conf" >startup.log 2>&1 & peers+=($$!)
	sleep .4
	for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat startup.log; exit 1; }; done
	result=0
	timeout 30 $(TRACE) ../secure_proxy "$$PWD/relay-ca.pem" "$$PWD/origin-ca.pem" </dev/null || result=$$?
	sleep .3
	if [[ $$result != 0 ]]; then cat startup.log origin.log relay.log proxy.log; exit "$$result"; fi
	printf 'localhost h2 localhost:30672 GET /data HTTP/2.0 200 131073 - -\n%.0s' {1..2} | diff -u - <(head -2 origin.log)
	for path in stop slow; do
	    test "$$(grep -Ec "^localhost h2 localhost:30672 GET /$$path HTTP/2.0 200 [0-9]+ - -$$" origin.log)" = 1
	done
	test "$$(wc -l <origin.log)" = 4
	test "$$(grep -c 'CONNECT localhost:30672' proxy.log)" = 6
	test "$$(grep -c "CONNECT localhost:30673" proxy.log)" = 1
	test "$$(grep -c "Request (" proxy.log)" = 7
	test "$$(grep -c " relay.test http/1.1 200" relay.log)" = 7
trace: TRACE = strace -f -qq -s 4096 -e trace=connect,close,sendmsg,sendto,write,writev -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/secure_proxy/connect.log)" = 9
	test "$$(grep -c 'sin_port=htons(30670).*inet_addr("127.0.0.1")' build/secure_proxy/connect.log)" = 7
	test "$$(grep -c 'sin6_port=htons(30670).*inet_pton(AF_INET6, "::1"' build/secure_proxy/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(30674).*inet_addr("127.0.0.1")' build/secure_proxy/connect.log)" = 1
	if grep -iqE 'CONNECT localhost|Authorization:|local-test|Rml4dHVyZ' build/secure_proxy/connect.log; then exit 1; fi
	awk -F '[(),]' '/connect\(.*AF_INET/ { seen[$$2]=1 } /close\(.*= 0$$/ && seen[$$2] { delete seen[$$2]; closed++ } END { exit (closed != 9) }' build/secure_proxy/connect.log
