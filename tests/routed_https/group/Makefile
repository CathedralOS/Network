SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
NGINX_BIN ?= nginx
NGHTTPD ?= nghttpd
.PHONY: check run trace
check:
	timeout 150 $(OMEGA) --check --verify tests/routed_https/group/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/group_get tests/routed_https/group/build.omg </dev/null
	$(MAKE) -f tests/routed_https/group/Makefile run TRACE="$(TRACE)"
run:
	@umask 077
	d=$$(mktemp -d "$$PWD/build/group_get/peer.XXXXXXXX")
	peers=()
	cleanup() {
	    for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done
	    rm -rf -- "$$d"
	}
	trap cleanup EXIT
	cp tests/routed_https/group/peer.conf "$$d"
	cd "$$d"
	mkdir files
	head -c 262144 /dev/zero >files/first; printf A >>files/first
	head -c 131072 /dev/zero >files/second; printf B >>files/second
	ln files/first files/slow
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=Root" -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem
	printf 'subjectAltName=DNS:app.fixture.test\nextendedKeyUsage=serverAuth\n' >san
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout app.key -out leaf.csr
	openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out app.pem
	$(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!)
	$(NGHTTPD) -v -m 1 -a ::1 -d files 30712 app.key app.pem >limited.log 2>&1 & peers+=($$!)
	sleep .4
	for pid in "$${peers[@]}"; do kill -0 "$$pid" || { cat limited.log; exit 1; }; done
	result=0
	timeout 35 $(TRACE) ../group_get "$$PWD/ca.pem" </dev/null || result=$$?
	sleep .2
	if [[ $$result != 0 ]]; then cat origin.log; tail -25 limited.log; exit "$$result"; fi
	awk '
	  NR==1 { first=$$1; if ($$4!="/second") exit 1 }
	  $$2!="app.fixture.test" || $$3!="h2" { exit 1 }
	  $$1==first && $$5==200 && $$4=="/first" && $$6==262145 { large++ }
	  $$1==first && $$5==200 && $$4=="/second" && $$6==131073 { small++ }
	  $$4=="/slow" && $$6>0 && $$6<262145 { interrupted++ }
	  { seen[$$1]=1; if ($$1==first) count++ }
	  END { if (length(seen)!=4 || count!=8 || large!=4 || small!=4 || !interrupted) exit 1 }
	' origin.log || { cat origin.log; exit 1; }
	sed -nE 's/^\[id=([0-9]+)\].*recv HEADERS frame .*stream_id=([0-9]+)>.*/\1 \2/p' limited.log | \
	  diff -u <(printf '1 %d\n' {1..15..2}) -
trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/group_get/connect.log)" = 5
	test "$$(grep -c 'sin_port=htons(30711).*inet_addr("127.0.0.1")' build/group_get/connect.log)" = 4
	test "$$(grep -c 'sin6_port=htons(30712).*inet_pton(AF_INET6, "::1"' build/group_get/connect.log)" = 1
	awk -F '[(),]' '/connect\(.*AF_INET/ { seen[$$2]=1 } /close\(.*= 0$$/ && seen[$$2] { delete seen[$$2]; closed++ } END { exit (closed != 5) }' build/group_get/connect.log
