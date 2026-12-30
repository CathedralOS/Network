# Only in an isolated namespace, with both loopbacks enabled.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= python3
OUT := build/ws3
SRC := tests/http3/websocket
PROGRAM ?= websocket
EXPECTED_BINDS ?= 1
SCENARIOS ?= ok credit omit zero untrusted redirect declared extension accept silent cancel oversize masked partial utf8 badtext big remote
.PHONY: check compile peers trace
check: compile
	$(MAKE) -f $(SRC)/Makefile browser
	$(MAKE) -f $(SRC)/Makefile peers

compile:
	timeout 180 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(OUT) $(SRC)/build.omg </dev/null

trace: compile
	$(MAKE) -f $(SRC)/Makefile peers TRACE='strace -qq -e bind,close,connect,sendto -o trace.log'

peers:
	@umask 077
	dir=$$(mktemp -d "$$PWD/$(OUT)/local.XXXXXXXX")
	server=
	cleanup() {
	    if [[ -n "$$server" ]]; then kill "$$server" 2>/dev/null || :; wait "$$server" || :; fi
	    rm -rf "$$dir"
	}
	trap cleanup EXIT
	cp $(SRC)/peer.py "$$dir"
	cd "$$dir"
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=fixture.test -addext subjectAltName=DNS:fixture.test -keyout key.pem -out cert.pem
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=other.test -keyout other.key -out other.pem
	for family in 4 6; do
	    address=127.0.0.1
	    if [[ $$family == 6 ]]; then address=::1; fi
	    for mode in $(SCENARIOS); do
	        echo "RFC 9220 IPv$$family $$mode"
	        trust=cert.pem
	        if [[ $$mode == untrusted ]]; then trust=other.pem; fi
	        : >peer.log
	        $(PYTHON) peer.py "$$address" "$$mode" >peer.log 2>&1 &
	        server=$$!
	        for attempt in {1..150}; do
	            if grep -qx ready peer.log; then break; fi
	            kill -0 "$$server" || { cat peer.log; exit 1; }
	            sleep .02
	        done
	        grep -qx ready peer.log || { cat peer.log; exit 1; }
	        timeout 10 $(TRACE) ../$(PROGRAM) "$$PWD/$$trust" "$$family$$mode" </dev/null || { code=$$?; cat peer.log; exit "$$code"; }
	        sleep .03
	        kill "$$server"; wait "$$server" || :
	        server=
	        if [[ -n "$(TRACE)" ]]; then
	            awk -F '[(),]' '
	              /bind\(.*sa_family=AF_INET/ { opened[$$2]=1; bound++ }
	              /close\(.*= 0$$/ && opened[$$2] { delete opened[$$2]; closed++ }
	              /connect\(.*sa_family=AF_INET/ { bad=1 }
	              /sendto\(.*sa_family=AF_INET/ && !/htons\(35461\)/ { bad=1 }
	              END { exit (bad || bound!=$(EXPECTED_BINDS) || closed!=$(EXPECTED_BINDS)) }
	            ' trace.log
	        fi
	        case "$$mode" in
	            browser) printf "ready\nh3\npage\nh3\nconnect\ntext\nclose\nfin\nh3\nconnect\ntext\nclose\nfin\nh3\npage\nh3\npage\nh3\nconnect\nh3\nconnect\nh3\nconnect\nh3\nconnect\nh3\nconnect\nh3\nconnect\ntext\nclose\nfin\nh3\nconnect\ntext\nclose\nfin\nh3\npage\n" | diff -u - peer.log ;;
	            untrusted) if grep -qx connect peer.log; then exit 1; fi ;;
	            remote) printf "ready\nh3\nconnect\ntext\nclose\nfin\n" | diff -u - peer.log ;;
	            omit|zero) printf "ready\nh3\n" | diff -u - peer.log ;;
	            ok|credit) printf "ready\nh3\nconnect\ntext\npong\nbinary\nclose\nfin\n" | diff -u - peer.log ;;
	            masked|oversize|partial|utf8) printf "ready\nh3\nconnect\ntext\n" | diff -u - peer.log ;;
	            *) printf "ready\nh3\nconnect\n" | diff -u - peer.log ;;
	        esac
	    done
	done

.PHONY: browser
browser:
	timeout 180 $(OMEGA) --check --verify $(SRC)/browser/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/browse $(SRC)/browser/build.omg </dev/null
	$(MAKE) -f $(SRC)/Makefile peers SCENARIOS=browser OUT=build/browse PROGRAM=socket_browser EXPECTED_BINDS=13
