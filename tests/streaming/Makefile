SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
NGHTTPD ?= nghttpd
BROTLI ?= brotli
PIGZ ?= pigz
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/streaming/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/streaming tests/streaming/build.omg </dev/null
	@umask 077; d=$$(mktemp -d "$$PWD/build/streaming/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill -CONT "$$pid" 2>/dev/null || :; kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/streaming/{peer.conf,expected.txt} "$$d"; cd "$$d"; mkdir public; mkfifo public/stall; printf ready >public/delayed; \
	  head -c 131072 /dev/zero >public/compressed; cp public/compressed public/slow; cp public/compressed public/cancel; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n' >public/chunked; \
	  printf 'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n999\r\nbad\r\n' >public/broken; \
	  printf 'HTTP/1.1 304 Not Modified\r\nContent-Length: 65535\r\nConnection: close\r\n\r\n' >public/unchanged; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\nshort' >public/short; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: unsupported\r\nConnection: close\r\n\r\nprivate' >public/unsupported; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nConnection: close\r\n\r\n' >public/head; \
	  (cat public/head; printf 'plaintext') >public/bad; gzip -nc public/compressed >member; \
	  (cat public/head; head -c -4 member) >public/truncated; (cat public/head member; printf 'extra') >public/trailing; \
	  (cat public/head; head -c -8 member; printf '\000\000\000\000'; tail -c 4 member) >public/corrupt; \
	  (cat public/head; seq 1 10000 | gzip -nc) >public/stored; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: Zstd\r\nConnection: close\r\n\r\n' >zstd-head; \
	  zstd -q --check -c public/compressed >frame; cp frame public/frame; \
	  (cat zstd-head; seq 1 10000 | zstd -q --check -c) >public/zstd-split; \
	  (cat zstd-head; head -c -1 frame) >public/zstd-short; \
	  (cat zstd-head; seq 1 10000 | zstd -q --check -c | head -c -4; printf '\000\000\000\000') >public/zstd-corrupt; \
	  (cat zstd-head frame; printf 'x') >public/zstd-extra; \
	  (cat zstd-head; printf '\050\265\057\375\000\151') >public/zstd-window; \
	  cat zstd-head frame frame >public/zstd-double; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: zstd\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n' >public/zstd; \
	  (printf '1\r\n'; head -c 1 frame; printf '\r\n%x\r\n' "$$(($$(wc -c <frame)-1))"; tail -c +2 frame; printf '\r\n0\r\n\r\n') >>public/zstd; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: Br\r\nConnection: close\r\n\r\n' >br-head; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nConnection: close\r\n\r\n' >z-head; \
	  $(BROTLI) -q 5 -c public/compressed >br; $(PIGZ) -p 1 -nzc public/compressed >z; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n' >chunks; \
	  (cat chunks; printf '1\r\n'; head -c 1 br; printf '\r\n%x\r\n' "$$(($$(wc -c <br)-1))"; tail -c +2 br; printf '\r\n') >pieces; \
	  (cat pieces; printf '0\r\n\r\n') >public/br-chunks; \
	  (cat pieces; printf '1\r\nx\r\n0\r\n\r\n') >public/br-chunk-extra; \
	  cat br-head br >public/br; cat z-head z >public/zlib; \
	  (cat br-head; seq 1 10000 | $(BROTLI) -q 5 -c) >public/br-split; \
	  (cat z-head; seq 1 10000 | $(PIGZ) -p 1 -nzc) >public/z-split; \
	  (cat br-head; head -c -1 br) >public/br-short; (cat z-head; head -c -1 z) >public/z-short; \
	  (cat br-head br; printf 'extra') >public/br-extra; (cat z-head z; printf 'extra') >public/z-extra; \
	  (cat z-head; tail -c +11 member | head -c -8) >public/raw-deflate; \
	  (cat z-head; head -c -4 z; printf '\000\000\000\000') >public/z-invalid; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: br, gzip\r\nConnection: close\r\n\r\n' >public/stacked; \
	  printf 'HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Encoding: deflate\r\nConnection: close\r\n\r\n' >public/twice; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=IP:127.0.0.1 -keyout peer.key -out peer.pem; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  $(NGHTTPD) --echo-upload -a 127.0.0.1 -d public 30673 peer.key peer.pem >h2.log 2>&1 & peers+=($$!); \
	  (cd public; exec openssl s_server -quiet -HTTP -accept 127.0.0.1:30672 -key ../peer.key -cert ../peer.pem) >legacy.log 2>&1 & peers+=($$!); \
	  $(NGHTTPD) -a 127.0.0.1 -d public 30674 peer.key peer.pem >stall.log 2>&1 & stopped=$$!; peers+=("$$stopped"); \
	  sleep .3; kill -STOP "$$stopped"; for pid in "$${peers[@]}"; do kill -0 "$$pid"; done; \
	  code=0; G_DEBUG=fatal-warnings timeout 30 ../streaming "$$PWD/peer.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log legacy.log; exit "$$code"; fi; \
	  kill "$${peers[0]}"; wait "$${peers[0]}"; unset 'peers[0]'; \
	  printf 'HTTP/2.0 GET /delayed\nHTTP/2.0 GET /delayed\n' | cmp - delayed.log; \
	  printf '. GET /frame - - 200 zstd gzip, deflate, br, zstd\n' | cmp - frame.log; \
	  diff -u expected.txt observed.log; printf '\000\377\001\000' | cmp - public/save; echo '9e037498ddbb955fba0752812031c14ba299a4875cb400e8b8c1d77b3962c90e  public/large' | sha256sum -c -
