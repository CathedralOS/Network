# Use only in a private network namespace with both loopbacks enabled.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
GTLSSERVER ?= gtlsserver
SRC := tests/http3/handoff
OUT := build/handoff
# Optional unmodified quiche example, compiled against the same provider.
DENY_SERVER ?=

.PHONY: check compile after-rebinding peers trace
check:
	$(MAKE) -f tests/http3/rebinding/Makefile compile
	$(MAKE) -f $(SRC)/Makefile after-rebinding

after-rebinding: compile
	$(MAKE) -f $(SRC)/Makefile peers

compile:
	timeout 180 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(OUT) $(SRC)/build.omg </dev/null

trace:
	$(MAKE) -f $(SRC)/Makefile peers TRACE='strace -qq -e bind,close,connect,sendto -o network.log'

peers:
	@umask 077
	dir=$$(mktemp -d "$$PWD/$(OUT)/run.XXXXXXXX")
	programs=()
	cleanup() {
	    for pid in "$${programs[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done
	    rm -rf "$$dir"
	}
	trap cleanup EXIT
	cp $(SRC)/peer.awk "$$dir"
	cd "$$dir"
	mkdir public
	printf '<h1>Cathedral</h1>' >public/index.html
	LC_ALL=C awk 'BEGIN { for (byte_index=0;byte_index<32768;byte_index++) printf "%c", byte_index%251; printf "finished" }' >public/end
	test "$$(wc -c <public/end)" = 32776
	LC_ALL=C awk 'BEGIN { for (offset=0;offset<1048576;offset++) printf "%c", offset%251; printf "finished" }' >public/file
	test "$$(wc -c <public/file)" = 1048584
	printf 'text/html\thtml\n' >mime.types
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem
	printf 'subjectAltName=DNS:fixture.test\nextendedKeyUsage=serverAuth\n' >san
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout cert.key -out leaf.csr
	openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out cert.crt
	scenarios=(during short silent ok loss limit)
	if [[ -n "$(DENY_SERVER)" ]]; then scenarios+=(deny); fi
	for family in 4 6; do
	    address=127.0.0.1
	    if [[ $$family = 6 ]]; then address=::1; fi
	    for scenario in "$${scenarios[@]}"; do
	        port=35441
	        if [[ $$scenario = loss || $$scenario = silent ]]; then port=35442; fi
	        if [[ $$scenario = deny ]]; then
	            "$(DENY_SERVER)" "$$address" "$$port" >peer.log 2>&1 &
	        else
	            $(GTLSSERVER) --no-quic-dump --mime-types-file=mime.types -d public "$$address" "$$port" cert.key cert.crt >peer.log 2>&1 &
	        fi
	        server=$$!
	        programs=("$$server")
	        if [[ $$scenario = loss || $$scenario = silent ]]; then
	            timeout 12 ../../rebind/rebind "$$family" handoff &
	            relay=$$!
	            programs+=("$$relay")
	        fi
	        sleep .3
	        for pid in "$${programs[@]}"; do kill -0 "$$pid"; done
	        echo "HTTP/3 handoff IPv$$family $$scenario"
	        timeout 12 $(TRACE) ../handoff "$$PWD/ca.pem" "$$family$$scenario" </dev/null || { status=$$?; tail -15 peer.log; exit "$$status"; }
	        if [[ -n "$(TRACE)" ]]; then
	            expected=2
	            if [[ $$scenario = deny || $$scenario = short ]]; then expected=1; fi
	            awk -F '[(),]' -v expected="$$expected" '
	              /bind\(.*sa_family=AF_INET/ { opened[$$2]=1; bound++ }
	              /close\(.*= 0$$/ && opened[$$2] { delete opened[$$2]; closed++ }
	              /connect\(.*sa_family=AF_INET/ { bad=1 }
	              /sendto\(.*sa_family=AF_INET/ && !/htons\(35441\)/ { bad=1 }
	              END { exit (bad || bound!=expected || closed!=expected) }
	            ' network.log
	        fi
	        if [[ $$scenario = loss || $$scenario = silent ]]; then wait "$$relay"; unset 'programs[1]'; fi
	        kill "$$server"; wait "$$server" || :
	        programs=()
	        if [[ $$scenario = deny ]]; then
	            grep -F 'got HTTP header: :path=' peer.log | grep -Fx 'got HTTP header: :path=/index.html' >seen
	            test "$$(grep -cF 'got HTTP header: :path=' peer.log)" = 1
	        else
	            awk -v scenario="$$scenario" -v family="$$family" -f peer.awk peer.log || { tail -30 peer.log; exit 1; }
	        fi
	    done
	done
