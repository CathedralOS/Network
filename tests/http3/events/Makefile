# Run only on two isolated loopbacks. The peer sees all reconnects.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PYTHON ?= python3
OUT := build/events
SRC := tests/http3/events
.PHONY: check compile peers trace
check: compile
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
	$(PYTHON) peer.py >peer.log 2>&1 &
	server=$$!
	for attempt in {1..100}; do
	    grep -qx ready peer.log && break
	    kill -0 "$$server" || break
	    sleep .05
	done
	grep -qx ready peer.log || { cat peer.log; exit 1; }
	timeout 30 $(TRACE) ../events "$$PWD/cert.pem" </dev/null || { code=$$?; cat peer.log; exit "$$code"; }
	kill -0 "$$server"
	{
	    echo ready
	    for host in 127.0.0.1 ::1; do
	        for path in 'feed?q' 'feed?q' refuse decline page events events events omit move invalid cancel idle silent; do
	            echo "$$host /$$path"
	        done
	    done
	} | diff -u - peer.log
	if [[ -n "$(TRACE)" ]]; then
	    awk -F '[(),]' '
	      /bind\(.*sa_family=AF_INET/ { opened[$$2]=1; bound++ }
	      /close\(.*= 0$$/ && opened[$$2] { delete opened[$$2]; closed++ }
	      /connect\(.*sa_family=AF_INET/ { bad=1 }
	      /sendto\(.*sa_family=AF_INET/ && !/htons\(35462\)/ { bad=1 }
	      END { exit (bad || bound!=28 || closed!=28) }
	    ' trace.log
	fi
