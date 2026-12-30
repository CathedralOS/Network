SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
NODE ?= node
ISOLATED ?= 0
ifeq ($(ISOLATED),1)
ENTER :=
LOOPBACK := test "$$(awk -F: 'NR>2{gsub(/ /,"",$$1); print $$1}' /proc/net/dev)" = lo
else
ENTER := unshare --user --map-root-user --net
LOOPBACK := ip link set lo up
endif
.DEFAULT_GOAL := check
CASE ?= wss2
.PHONY: check run browser
browser:
	$(MAKE) -f tests/wss2/Makefile CASE=wss2_browser check

check:
	timeout 120 $(OMEGA) build --build-dir build/$(CASE) tests/$(CASE)/build.omg </dev/null
	$(MAKE) -f tests/wss2/Makefile CASE=$(CASE) run

run:
	@export NODE="$(NODE)"
	timeout 35 $(ENTER) bash -eu -o pipefail <<'LAB'
	$(LOOPBACK)
	umask 077
	directory=$$(mktemp -d "$$PWD/build/$(CASE)/isolated.XXXXXXXX")
	root=$$PWD
	cd "$$directory"
	cleanup() {
	    if [[ -n $${peer:-} ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi
	    rm -f ca.key peer.key ca.pem ca.srl peer.csr peer.pem san
	}
	trap cleanup EXIT
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=Root -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem
	printf 'subjectAltName=DNS:echo.fixture.test\nextendedKeyUsage=serverAuth\n' >san
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=wrong.fixture.test -keyout peer.key -out peer.csr
	openssl x509 -req -in peer.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out peer.pem
	: >observed
	"$$NODE" "$$root/tests/$(CASE)/peer.cjs" >observed &
	peer=$$!
	for attempt in {1..100}; do grep -qx ready observed && break; sleep .02; done
	kill -0 "$$peer"
	grep -qx ready observed
	if test '$(CASE)' = wss2; then ulimit -s 4096; else ulimit -s 8192; fi
	status=0
	timeout 25 strace -f -qq -e trace=socket,connect,close -o sockets ../$(CASE) "$$PWD/ca.pem" >client.out </dev/null || status=$$?
	sleep .2
	cat observed
	echo "client status $$status, evidence $$directory"
	test "$$status" = 0
	kill -0 "$$peer"
	if test '$(CASE)' = wss2_browser; then
		printf echoecho | cmp - client.out
		printf 'ready\npage /visit\nanonymous\necho\nclosed\nanonymous\necho\nclosed\npage /check\nredirect\noversized\nprivate\necho\nverified 2097152\nclosed\nchoice /choice/missing\nchoice /choice/wrong\nchoice /choice/extension\nchoice /choice/anon\nchoice /choice/ok\npage /final\nstalled /blocked\nstalled /flood\n' | diff -u - observed
		test "$$(grep -c 'connect(' sockets)" = 15
		test "$$(grep -c 'sin_port=htons(38091).*inet_addr("127.0.0.1")' sockets)" = 15
		awk -F '[(),]' '/connect\(.*AF_INET/ { live[$$2]=1 } /close\(.*= 0$$/ && live[$$2] { delete live[$$2]; closed++ } END { exit (closed != 15) }' sockets
		exit 0
	fi
	grep -qx multiplexed observed
	grep -qx pong observed
	grep -qx 'close /b' observed
	grep -qx 'end /a' observed
	grep -qx 'no premature bytes' observed
	grep -qx 'legacy refused' observed
	test "$$(grep -c '^open ' observed)" = 7
	test "$$(grep -c '^close ' observed)" = 3
	test "$$(grep -c '^end ' observed)" = 3
	test "$$(grep -c 'connect(' sockets)" = 11
	test "$$(grep -c 'sin_port=htons(38087).*inet_addr("127.0.0.1")' sockets)" = 8
	for port in 38088 38089 38090; do
	    test "$$(grep -c "sin_port=htons($$port).*inet_addr(\"127.0.0.1\")" sockets)" = 1
	done
	awk -F '[(),]' '/connect\(.*AF_INET/ { live[$$2]=1 } /close\(.*= 0$$/ && live[$$2] { delete live[$$2]; closed++ } END { exit (closed != 11) }' sockets
	LAB
