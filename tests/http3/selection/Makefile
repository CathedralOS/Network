SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx
PYTHON ?= python3
MODES ?= invalid success silent http1 redirect offsite noise stall untrusted late
.PHONY: check peers trace

check:
	timeout 120 $(OMEGA) --check --verify tests/http3/selection/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/selection tests/http3/selection/build.omg </dev/null
	$(MAKE) -f tests/http3/selection/Makefile peers

peers:
	@umask 077; fixture="$$PWD/tests/http3/selection"; cd build/selection; \
	  work=$$(mktemp -d "$$PWD/peer.XXXXXXXX"); cd "$$work"; mkdir public; \
	  stop() { for pid in "$$@"; do if [[ -n $$pid ]]; then kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; fi; done; }; \
	  udp=""; tcp=""; trap 'stop "$$udp" "$$tcp"' EXIT; \
	  for name in leaf other; do \
	    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test \
	      -addext subjectAltName=DNS:fixture.test -keyout "$$name.key" -out "$$name.pem"; \
	  done; \
	  for family in 4 6; do \
	    peer=127.0.0.1; if [[ $$family == 6 ]]; then peer=::1; fi; \
	    for mode in $(MODES); do \
	      printf 'Selection IPv%s %s\n' "$$family" "$$mode"; \
	      cp "$$fixture/peer.conf" nginx.conf; printf active >public/page; \
	      if [[ $$mode == http1 ]]; then sed -i 's/http2 on/http2 off/' nginx.conf; fi; \
	      if [[ $$mode == redirect || $$mode == offsite ]]; then target=/next; if [[ $$mode == offsite ]]; then target=https://other.invalid/; fi; cp public/page public/next; sed -i "s|location = /page { root public; }|absolute_redirect off; location = /page { return 302 $$target; } location = /next { root public; }|" nginx.conf; fi; \
	      if [[ $$mode == late ]]; then sed -i 's/root public;/root public; limit_rate 1024;/' nginx.conf; head -c 16384 /dev/zero >public/page; fi; \
	      trust=leaf; if [[ $$mode == untrusted ]]; then trust=other; fi; \
	      : >tcp.log; : >udp.log; \
	      $(PYTHON) "$$fixture/peer.py" "$$peer" "$$mode" >udp.log & udp=$$!; \
	      $(NGINX_BIN) -p "$$PWD/" -c nginx.conf -e stderr & tcp=$$!; \
	      for attempt in {1..250}; do if grep -qx ready udp.log && [[ -s peer.pid ]]; then break; fi; sleep 0.02; done; \
	      grep -qx ready udp.log; kill -0 "$$tcp" "$$udp"; \
	      timeout 12 $(TRACE) ../selection "$$PWD/$$trust.pem" "$$mode" "$$family" </dev/null || { status=$$?; cat udp.log tcp.log; exit "$$status"; }; \
	      stop "$$udp" "$$tcp"; udp=""; tcp=""; \
	      if [[ -f sockets.log ]]; then awk -v mode="$$mode" -f "$$fixture/sockets.awk" sockets.log; mv sockets.log "$$family-$$mode.trace"; fi; \
	      case $$mode in \
	        silent|http1) grep -qx initial udp.log; version=2.0; if [[ $$mode == http1 ]]; then version=1.1; fi; \
	          printf "HTTP/$$version fixture.test fixture.test:35462 GET /page -\n%.0s" 1 2 | diff -u - tcp.log;; \
	        redirect) printf 'HTTP/2.0 fixture.test fixture.test:35462 GET /%s -\n' page next | diff -u - tcp.log;; \
	        offsite|late) grep -qx initial udp.log; test "$$(wc -l <tcp.log)" = 1;; \
	        *) test ! -s tcp.log;; \
	      esac; \
	      case $$mode in \
	        success) printf "GET fixture.test:35462 /page -\n%.0s" 1 2 | diff -u - <(tail -n +2 udp.log);; \
	        stall) grep -qx 'GET fixture.test:35462 /page -' udp.log; test "$$(wc -l <udp.log)" = 2;; \
	        invalid|untrusted) test "$$(wc -l <udp.log)" = 1;; \
	        noise) grep -qx initial udp.log;; \
	      esac; \
	    done; \
	  done

trace:
	$(MAKE) -f tests/http3/selection/Makefile check TRACE="strace -f -e trace=bind,connect,close -o sockets.log"
