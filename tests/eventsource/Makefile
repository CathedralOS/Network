SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/eventsource/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/eventsource tests/eventsource/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/eventsource/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/eventsource/{peer.conf,expected.txt,routed.txt} "$$d"; cd "$$d"; mkdir public; \
	  printf 'id: accepted\ndata:one\n\ndata:%05000d\n\n' 1 >public/idle; \
	  printf 'id: split\ndata:%03500d\n\n' 1 >public/split; \
	  printf 'data:%05000d\n\n' 1 >public/too; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1,DNS:events.fixture.test,DNS:sibling.fixture.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; sleep .3; kill -0 "$$pid"; code=0; \
	  G_DEBUG=fatal-warnings timeout 25 $(TRACE) ../eventsource "$$PWD/peer.pem" </dev/null >live || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  if [[ $$code != 0 ]]; then cat observed.log routed.log; exit "$$code"; fi; printf one | cmp - live; diff -u expected.txt observed.log; diff -u routed.txt routed.log; printf 'typed upload\n' | cmp - public/save

trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/eventsource/connect.log)" = 36
	test "$$(grep -c 'sin_port=htons(30780).*inet_addr("127.0.0.1")' build/eventsource/connect.log)" = 14
	test "$$(grep -c 'sin_port=htons(30781).*inet_addr("127.0.0.2")' build/eventsource/connect.log)" = 22
	awk -F '[(),]'  '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 36) }' build/eventsource/connect.log
