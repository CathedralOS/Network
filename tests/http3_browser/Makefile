SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
BROTLI ?= brotli
PIGZ ?= pigz
.PHONY: check trace peers
check:
	timeout 180 $(OMEGA) --check --verify tests/http3_browser/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/http3_browser tests/http3_browser/build.omg </dev/null
	$(MAKE) -f tests/http3_browser/Makefile peers CREDIT=128 STREAM_IDS="$(STREAM_IDS)" TRACE="$(TRACE)" LOG="../network-128.log"
	$(MAKE) -f tests/http3_browser/Makefile peers CREDIT=1 STREAM_IDS="$(STREAM_IDS)" TRACE="$(TRACE)" LOG="../network-1.log"

peers:
	@umask 077; d=$$(mktemp -d "$$PWD/build/http3_browser/peer.XXXXXXXX"); pid=""; \
	  cleanup() { if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/http3_browser/{peer.conf,cache.txt,paired.txt,transfer.txt,expected.txt,resources.txt,content.txt,streams.awk,conditions.awk,sites.awk,document.awk,ordered.awk,pool.awk} "$$d"; cd "$$d"; \
	  sed -i '/^http {/a\    http3_max_concurrent_streams $(CREDIT);' peer.conf; \
	  if [[ -n "$(STREAM_IDS)" ]]; then sed -i 's/^error_log stderr;/error_log quic-debug.log debug;/' peer.conf; fi; \
	  printf '0123456789ABCDEF%.0s' {1..8193} >upload; printf 012 >>upload; mkdir -p public/transfer; head -c 131091 /dev/zero >public/transfer/download; \
	  zstd -q --check -c upload >public/transfer/zstd; head -c -1 public/transfer/zstd >public/transfer/zstd-short; gzip -nc upload >public/transfer/gzip; $(PIGZ) -p 1 -0nzc upload >public/transfer/zlib; $(BROTLI) -q 5 -c upload >public/transfer/br; \
	  cp upload public/transfer/plain; (cat public/transfer/br; printf X) >public/transfer/trailing; head -c -1 public/transfer/gzip >public/transfer/truncated; \
	  for name in stacked bomb wire cancel; do cp public/transfer/gzip public/transfer/$$name; done; cp public/transfer/zlib public/transfer/stall; \
	  for name in slow stop limit; do cp public/transfer/download "public/transfer/$$name"; done; \
	  mkdir -p public/cache; printf decoded | gzip -nc >public/cache/doc; \
	  mkdir -p public/data public/time public/page; head -c 16384 /dev/zero >public/time/slow; cp public/time/slow public/page/slow; cp public/time/slow public/cache/delayed; printf '%065536d' 1 | gzip -nc >public/data/gzip; \
	  for name in over wire double; do cp public/data/gzip "public/data/$$name"; done; \
	  seq 1 10000 | $(BROTLI) -q 5 -c >public/data/br; seq 1 10000 | $(PIGZ) -p 1 -nzc >public/data/zlib; \
	  (cat public/data/br; printf 'x') >public/data/tail; head -c -1 public/data/zlib >public/data/short; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  for name in leaf other; do \
	    identity="DNS:xn--bcher-kva.fixture.test"; if [[ $$name == other ]]; then identity=DNS:other.fixture.test; fi; \
	    printf 'subjectAltName=%s\nextendedKeyUsage=serverAuth\n' "$$identity" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout "$$name.key" -out leaf.csr; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem"; \
	  done; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & pid=$$!; sleep .3; kill -0 "$$pid"; \
	  code=0; G_DEBUG=fatal-warnings timeout 30 $(TRACE) $(if $(TRACE),-o $(LOG)) ../http3_browser "$$PWD/ca.pem" </dev/null >events || code=$$?; \
	  kill "$$pid"; wait "$$pid"; pid=""; \
	  debug_log=(); if [[ -n "$(STREAM_IDS)" ]]; then debug_log=(quic-debug.log); fi; \
	  if [[ $$code != 0 ]]; then cat paired.log cache.log pool.log pool-end.log 2>/dev/null || :; cat transfer.log files.log 2>/dev/null || :; cat observed.log sites.log; cat time.log pages.log retire.log 2>/dev/null || :; cat content.log 2>/dev/null || :; exit "$$code"; fi; \
	  normalize() { sed -n '1,3p' "$$1"; sed -n '4,5p' "$$1" | LC_ALL=C sort; sed -n '6,$$p' "$$1"; }; \
	  diff -u cache.txt cache.log; diff -u paired.txt paired.log; \
	  diff -u <(normalize expected.txt) <(normalize observed.log); \
	  LC_ALL=C sort transfer.log | diff -u transfer.txt -; cmp events <(printf createdupdated); test "$$(wc -l <files.log)" = 4; \
	  while read -r body; do cmp upload "$$body"; done <files.log; \
	  awk '$$4 ~ /^\/asset\/[a-h]$$/ { if (seen && seen!=$$1) exit 1; seen=$$1 }' resources.log; \
	  awk 'NR==1 { port=$$1 } NR<=2 { if ($$1!=port) exit 1; paths[$$4]++ } NR==3 && $$4!="/time/slow" {exit 1} END { if (NR!=3 || paths["/time/ready"]!=1 || paths["/time/slow"]!=1) exit 1 }' time.log; \
	  if [[ -n "$(STREAM_IDS)" && "$(CREDIT)" = 1 ]]; then grep -F 'STOP_SENDING id:0x0 err:0x10c' quic-debug.log; fi; \
	  awk -v debug="$(STREAM_IDS)" -f streams.awk -f conditions.awk "$${debug_log[@]}" cache-streams.log; \
	  awk -v debug="$(STREAM_IDS)" -f streams.awk -f document.awk "$${debug_log[@]}" bundle.log; \
	  awk -v debug="$(STREAM_IDS)" -f streams.awk -f sites.awk "$${debug_log[@]}" sites.log; \
	  awk -v debug="$(STREAM_IDS)" -f streams.awk -f ordered.awk "$${debug_log[@]}" pages.log retire.log; \
	  awk -v debug="$(STREAM_IDS)" -f streams.awk -f pool.awk "$${debug_log[@]}" pool.log pool-end.log; \
	  LC_ALL=C sort content.log | diff -u content.txt -; \
	  cut -d' ' -f2- resources.log | LC_ALL=C sort | diff -u resources.txt -; \
	  awk '{print $$5,$$6,$$8}' group.log | LC_ALL=C sort | diff -u <(printf '/batch 200 user=first\n/batch 200 user=other\n') -

trace: TRACE = strace -f -qq -e trace=bind,close,connect,sendto,sendmsg,sendmmsg
trace: check
	for log in build/http3_browser/network-{1,128}.log; do \
	  if grep -E 'connect\(.*sa_family=AF_INET' "$$log"; then exit 1; fi; \
	  if grep -E 'send(to|msg|mmsg)\(.*sa_family=AF_INET' "$$log" | grep -Ev 'sin_port=htons\(3544[89]\).*inet_addr\("127.0.0.[12]"\)'; then exit 1; fi; \
	  test "$$(grep -c 'bind(.*sa_family=AF_INET' "$$log")" = 178; \
	  awk -F '[(),]' '/bind\(.*AF_INET/ { opened[$$2]=1 } /close\(.*= 0$$/ && opened[$$2] { delete opened[$$2]; closed++ } END { exit (closed != 178) }' "$$log"; \
	done

.PHONY: streams
streams: STREAM_IDS := 1
streams: trace
