SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
GTLSSERVER ?= gtlsserver
.PHONY: check peers frames
frames:
	timeout 90 $(OMEGA) --check --verify tests/http3/frames/build.omg </dev/null
	timeout 90 $(OMEGA) build --build-dir build/frame_peer tests/http3/frames/build.omg </dev/null
	timeout 8 build/frame_peer/frame_peer </dev/null

.DEFAULT_GOAL := check
check: frames
	timeout 120 $(OMEGA) --check --verify tests/http3/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/http3 tests/http3/build.omg </dev/null
	timeout 120 $(OMEGA) --check --verify tests/http3/shared/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/shared tests/http3/shared/build.omg </dev/null
	$(MAKE) -f tests/http3/Makefile peers
	$(MAKE) -f tests/http3/rebinding/Makefile
	$(MAKE) -f tests/alt_svc/Makefile
	$(MAKE) -f tests/http3_browser/Makefile
	$(MAKE) -f tests/http3/selection/Makefile
	$(MAKE) -f tests/cors/Makefile quic
	$(MAKE) -f tests/http3/websocket/Makefile
	$(MAKE) -f tests/http3/events/Makefile

peers:
	@umask 077; d=$$(mktemp -d "$$PWD/build/http3/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cd "$$d"; mkdir public; \
	  printf 'text/html\thtml\n' >mime.types; printf '<h1>Cathedral</h1>' >public/index.html; head -c 32768 /dev/zero >public/full; \
	  head -c 1048576 /dev/zero >public/large; printf "finished" >>public/large; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  printf 'subjectAltName=DNS:fixture.test\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout leaf.key -out leaf.csr; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out leaf.pem; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -not_before 20200101000000Z -not_after 20210101000000Z -extfile san -out expired.pem; \
	  $(GTLSSERVER) --mime-types-file=mime.types -d public 127.0.0.1 35445 leaf.key expired.pem >expired.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --mime-types-file=mime.types -d public 127.0.0.1 35443 leaf.key leaf.pem >peer.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --mime-types-file=mime.types -r 1 -d public 127.0.0.1 35444 leaf.key leaf.pem >silent.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --mime-types-file=mime.types -d public ::1 35443 leaf.key leaf.pem >v6.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --no-quic-dump --max-streams-bidi=2 --max-data=16384 --max-stream-data-bidi-remote=8192 --mime-types-file=mime.types -d public 127.0.0.1 35446 leaf.key leaf.pem >upload.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --no-quic-dump --early-response --mime-types-file=mime.types -d public 127.0.0.1 35447 leaf.key leaf.pem >early.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --no-quic-dump --max-streams-bidi=0 --mime-types-file=mime.types -d public 127.0.0.2 35446 leaf.key leaf.pem >zero.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --no-quic-dump --max-stream-data-bidi-remote=1 --mime-types-file=mime.types -d public 127.0.0.2 35447 leaf.key leaf.pem >blocked.log 2>&1 & peers+=($$!); \
	  printf finished >public/end; \
	  $(GTLSSERVER) --no-quic-dump --mime-types-file=mime.types -d public 127.0.0.1 35448 leaf.key leaf.pem >share4.log 2>&1 & peers+=($$!); \
	  $(GTLSSERVER) --no-quic-dump --mime-types-file=mime.types -d public ::1 35448 leaf.key leaf.pem >share6.log 2>&1 & peers+=($$!); \
	  sleep .3; for pid in "$${peers[@]}"; do kill -0 "$$pid" || { tail -n 10 *.log; exit 1; }; done; \
	  timeout 30 $(TRACE) ../http3 "$$PWD/ca.pem" </dev/null || { code=$$?; tail -n 12 *.log; exit "$$code"; }; \
	  timeout 20 $(TRACE) ../../shared/shared "$$PWD/ca.pem" </dev/null; \
	  for peer in share4.log share6.log; do awk -f ../../../tests/http3/shared/peer.awk "$$peer"; done; \
	  if grep -F '[:path: /interrupt]' peer.log; then exit 1; fi; \
	  grep -F 'stream 0x0 [:method: POST]' upload.log >/dev/null; \
	  grep -F 'stream 0x0 [content-length: 1048583]' upload.log >/dev/null; \
	  grep -F 'stream 0x4 [:method: PUT]' upload.log >/dev/null; \
	  grep -F 'stream 0x4 [content-length: 65539]' upload.log >/dev/null; \
	  grep -F 'stream 0x8 [:method: GET]' upload.log >/dev/null; \
	  grep -F 'stream 0xc [content-length: 0]' upload.log >/dev/null; \
	  grep -E 'frm tx .*MAX_STREAM_DATA.*id=0x0 ' upload.log >/dev/null; \
	  grep -E 'frm tx .*MAX_DATA\(' upload.log >/dev/null; \
	  grep -F 'MAX_STREAMS(0x12)' upload.log >/dev/null; \
	  for peer in zero.log blocked.log; do grep -F 'HANDSHAKE_DONE(' "$$peer" >/dev/null; done; \
	  test "$$(grep -cF '[:method:' upload.log)" = 4; \
	  if grep -F '[:method:' zero.log blocked.log; then exit 1; fi; \
	  awk -f ../../../tests/http3/upload.awk upload.log; \
	  grep -E 'frm rx .*STOP_SENDING.*id=0x0 .*0x10c' peer.log >/dev/null; \
	  grep -E 'frm rx .*STOP_SENDING.*id=0x8 .*0x10c' peer.log >/dev/null
