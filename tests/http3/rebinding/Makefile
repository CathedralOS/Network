# Run only inside a private network namespace with both loopbacks enabled.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
GTLSSERVER ?= gtlsserver
SRC := tests/http3/rebinding
OUT := build/rebind

.PHONY: check compile peers
check: compile
	$(MAKE) -f $(SRC)/Makefile peers
	$(MAKE) -f tests/http3/handoff/Makefile after-rebinding

compile:
	timeout 180 $(OMEGA) --check --verify $(SRC)/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir $(OUT) $(SRC)/build.omg </dev/null

peers:
	umask 077
	dir=$$(mktemp -d "$$PWD/$(OUT)/run.XXXXXXXX")
	programs=()
	cleanup() {
	    for pid in "$${programs[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done
	    rm -rf "$$dir"
	}
	trap cleanup EXIT
	cd "$$dir"
	mkdir public
	LC_ALL=C awk 'BEGIN { for (offset=0;offset<1048576;offset++) printf "%c", offset%251; printf "finished" }' >public/file
	test "$$(wc -c <public/file)" = 1048584
	printf 'text/plain\ttxt\n' >mime.types
	openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=FixtureRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem
	printf 'subjectAltName=DNS:fixture.test\nextendedKeyUsage=serverAuth\n' >san
	openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=fixture.test -keyout leaf.key -out leaf.csr
	openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out leaf.pem
	for family in 4 6; do
	    address=127.0.0.1
	    if test "$$family" = 6; then address=::1; fi
	    for mode in relay drop; do
	        $(GTLSSERVER) --mime-types-file=mime.types -d public "$$address" 35442 leaf.key leaf.pem >server.log 2>&1 &
	        programs=($$!)
	        timeout 15 ../rebind "$$family" "$$mode" &
	        programs+=($$!)
	        sleep .3
	        kill -0 "$${programs[0]}" "$${programs[1]}"
	        status=0
	        timeout 9 ../rebind "$$family" "$$PWD/ca.pem" || status=$$?
	        wait "$${programs[1]}"
	        kill "$${programs[0]}"
	        wait "$${programs[0]}" || :
	        programs=()
	        test "$$(grep -cF '[:method:' server.log)" = 1
	        grep -Fq 'stream 0x0 [:method: GET]' server.log
	        grep -Fq 'stream 0x0 [:path: /file]' server.log
	        for port in 35443 35444; do
	            grep -Fq "Received packet: local=[$$address]:35442 remote=[$$address]:$$port " server.log
	        done
	        grep -Fq '1RTT PATH_CHALLENGE(' server.log
	        if test "$$mode" = relay; then
	            test "$$status" = 0
	            grep -Fq '1RTT PATH_RESPONSE(' server.log
	            grep -Fq "remote:[$$address]:35444} succeeded" server.log
	        else
	            test "$$status" = 25
	            if grep -Fq '1RTT PATH_RESPONSE(' server.log; then exit 1; fi
	        fi
	        echo "IPv$$family $$mode passed"
	    done
	done
