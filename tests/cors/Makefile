SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
BROTLI ?= brotli
PIGZ ?= pigz
# Keep the same independent coded entities across all three transports.
define representations
mkdir -p public/stream public/events; \
printf 'retry: 10\nid: 海\ndata: one\n\nid: pending\ndata: partial' > public/events/lost; \
gzip -nc < public/events/lost > public/events/resume; \
cp public/events/lost public/events/changed; cp public/events/lost public/events/private; \
printf 'data: one\n\ndata: two\n\n' > public/events/stop; \
printf 'id: bad\tvalue\ndata: one\n\n' > public/events/identifier; \
printf 'data:%05000d\n\n' 1 > public/events/oversized; \
head -c 131091 /dev/zero > public/stream/slow; \
printf '\0' > public/stream/header; printf private > public/stream/private; \
gzip -nc < public/stream/slow >public/stream/gzip; \
$(PIGZ) -p 1 -nzc < public/stream/slow >public/stream/deflate; \
$(BROTLI) -q 5 -c < public/stream/slow >public/stream/br; \
head -c -1 public/stream/gzip >public/stream/truncated; \
cp public/stream/gzip public/stream/trailing; printf x >>public/stream/trailing
endef

.PHONY: check fetch
check: fetch
	timeout 120 $(OMEGA) --check --verify tests/cors/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/live-cors tests/cors/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/live-cors/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/cors/{peer.conf,expected.txt,pinned.txt,stream.conf,stream-maps.conf,stream.txt,events.conf,events.txt} "$$d"; cd "$$d"; $(representations); \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1,DNS:fixture.test,DNS:xn--bcher-kva.fixture.test -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; code=0; HTTPS_PROXY=http://127.0.0.1:30572 ALL_PROXY=http://127.0.0.1:30572 NO_PROXY= G_DEBUG=fatal-warnings timeout 30 $(TRACE) ../cors "$$PWD/peer.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log pinned.log streaming.log events.log; exit "$$code"; fi; \
	  diff -u expected.txt observed.log; diff -u pinned.txt pinned.log; \
	  sed -e 's/VERSION/HTTP\/2.0/g' -e 's/PORT/30571/g' -e 's/SOURCE/30571/g' events.txt > observed-events.txt; \
	  sed -e 's/VERSION/HTTP\/2.0/g' -e 's/PORT/30571/g' -e 's/SOURCE/30571/g' stream.txt > streams.txt; \
	  sed -e 's/VERSION/HTTP\/1.1/g' -e 's/PORT/30573/g' -e 's/SOURCE/30571/g' events.txt >> observed-events.txt; \
	  sed -e 's/VERSION/HTTP\/1.1/g' -e 's/PORT/30573/g' -e 's/SOURCE/30571/g' stream.txt >> streams.txt; \
	  diff -u observed-events.txt events.log; \
	  diff -u streams.txt streaming.log

.PHONY: trace
trace: TRACE = strace -f -qq -e trace=connect,close,sendto,sendmsg,sendmmsg -o ../connect.log
trace: check
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/live-cors/connect.log
	test "$$(grep -c 'connect(.*sa_family=AF_INET' build/live-cors/connect.log)" = 85
	test "$$(grep -c 'sin_port=htons(30570).*inet_addr("127.0.0.1")' build/live-cors/connect.log)" = 14
	test "$$(grep -c 'sin_port=htons(30571).*inet_addr("127.0.0.2")' build/live-cors/connect.log)" = 42
	test "$$(grep -c 'sin_port=htons(30573).*inet_addr("127.0.0.2")' build/live-cors/connect.log)" = 29
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 85) }' build/live-cors/connect.log

.PHONY: quic
quic:
	timeout 150 $(OMEGA) build --profile quic --build-dir build/quic-cors tests/cors/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/quic-cors/peer.XXXXXXXX"); peer=""; \
	  cleanup() { if [[ -n $$peer ]]; then kill "$$peer" 2>/dev/null || :; wait "$$peer" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/cors/{quic.conf,quic.txt,stream.conf,stream-maps.conf,stream.txt,events.conf,events.txt} "$$d"; cd "$$d"; $(representations); \
	  printf public | gzip -nc >public/gzip; printf public | $(PIGZ) -p 1 -nzc >public/deflate; printf public | $(BROTLI) -q 5 -c >public/br; \
	  head -c -1 public/gzip >public/truncated; cp public/gzip public/trailing; printf x >>public/trailing; cp public/gzip public/stacked; \
	  head -c 65537 /dev/zero | gzip -nc >public/overflow; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  printf 'subjectAltName=DNS:fixture.test,DNS:xn--bcher-kva.fixture.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout peer.key -out leaf.csr; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c quic.conf -e stderr & peer=$$!; \
	  sleep .3; kill -0 "$$peer"; code=0; timeout 30 strace -f -qq -e trace=connect,bind,close,sendto,sendmsg,sendmmsg -o ../connect.log ../quic_cors "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log streaming.log events.log; exit "$$code"; fi; diff -u quic.txt observed.log; \
	  sed -e 's/VERSION/HTTP\/3.0/g' -e 's/PORT/30571/g' -e 's/SOURCE/30570/g' events.txt > observed-events.txt; \
	  sed -e 's/VERSION/HTTP\/3.0/g' -e 's/PORT/30571/g' -e 's/SOURCE/30570/g' stream.txt > streams.txt; \
	  diff -u observed-events.txt events.log; \
	  diff -u streams.txt streaming.log
	! grep -E 'connect\(.*sa_family=AF_INET' build/quic-cors/connect.log
	! grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' build/quic-cors/connect.log | grep -Ev 'sin_port=htons\(30570\).*inet_addr\("127.0.0.1"\)|sin_port=htons\(30571\).*inet_addr\("127.0.0.2"\)'
	test "$$(grep -c 'bind(.*sa_family=AF_INET' build/quic-cors/connect.log)" = 53
	awk -F '[(),]' '/bind\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 53) }' build/quic-cors/connect.log

# Isolate the pure Fetch corpus from the two live provider profiles.
fetch:
	timeout 180 $(OMEGA) build --compare-tests --build-dir build/cors-fetch tests/cors/fetch/build.omg </dev/null
