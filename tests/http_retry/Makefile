SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
SOCAT ?= socat
.PHONY: check trace
check:
	timeout 150 $(OMEGA) --check --verify tests/http_retry/build.omg </dev/null
	timeout 150 $(OMEGA) build --build-dir build/http_retry tests/http_retry/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/http_retry/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" 2>/dev/null || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/http_retry/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; \
	  printf '%0131072d' 1 >public/large; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  mkfifo denied challenge; exec 8<>denied 9<>challenge; \
	  printf 'HTTP/1.1 421 Misdirected Request\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nrefuse' >&8; \
	  printf 'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="fixture"\r\nContent-Length: 6\r\nConnection: keep-alive\r\n\r\nrefuse' >&9; \
	  timeout 35 $(SOCAT) TCP4-LISTEN:30784,bind=127.0.0.1,reuseaddr STDIO <denied >421.log & peers+=($$!); \
	  timeout 35 $(SOCAT) TCP4-LISTEN:30785,bind=127.0.0.1,reuseaddr STDIO <challenge >407.log & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; code=0; \
	  G_DEBUG=fatal-warnings timeout 25 $(TRACE) ../http_retry "$$PWD/peer.pem" </dev/null || code=$$?; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  if [[ $$code != 0 ]]; then cat seen.log 421.log 407.log; exit "$$code"; fi; diff -u expected.txt seen.log; \
	  wait "$${peers[1]}"; unset 'peers[1]'; wait "$${peers[2]}"; unset 'peers[2]'; \
	  for log in 421.log 407.log; do \
	    printf 'CONNECT 127.0.0.1:30783 HTTP/1.1\r\n' | diff -u - <(grep '^CONNECT ' "$$log"); \
	    if grep -qiE '^(Authorization|Proxy-Authorization|Cookie):' "$$log"; then exit 1; fi; \
	  done

trace: TRACE = strace -f -qq -e trace=connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/http_retry/connect.log)" = 9
	test "$$(grep -c 'sin_port=htons(30783).*inet_addr("127.0.0.1")' build/http_retry/connect.log)" = 7
	test "$$(grep -c 'sin_port=htons(30784).*inet_addr("127.0.0.1")' build/http_retry/connect.log)" = 1
	test "$$(grep -c 'sin_port=htons(30785).*inet_addr("127.0.0.1")' build/http_retry/connect.log)" = 1
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 9) }' build/http_retry/connect.log
