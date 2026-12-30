SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
BROKER ?= /usr/sbin/mosquitto
.PHONY: check run trace
check:
	timeout 120 $(OMEGA) --check --verify tests/mqtt_tls/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/mqtt_tls tests/mqtt_tls/build.omg </dev/null
	$(MAKE) -f tests/mqtt_tls/Makefile run

run:
	@umask 077; directory=$$(mktemp -d "$$PWD/build/mqtt_tls/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; \
	    rm -f "$$directory"/{ca.key,ca.pem,ca.srl,peer.key,leaf.csr,peer.pem,san,broker.conf}; rmdir "$$directory"; }; \
	  trap cleanup EXIT; cp tests/mqtt_tls/loopback.conf "$$directory/broker.conf"; cd "$$directory"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=TestRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem; \
	  printf 'subjectAltName=DNS:broker.fixture.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=wrong.fixture.test -keyout peer.key -out leaf.csr; \
	  openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out peer.pem; \
	  stdbuf -oL $(BROKER) -c broker.conf >../broker.log 2>&1 & broker=$$!; peers+=($$broker); \
	  for attempt in {1..100}; do grep -q ' running' ../broker.log && break; sleep .02; done; \
	  kill -0 "$$broker" && grep -q ' running' ../broker.log || { cat ../broker.log; exit 1; }; \
	  for pair in ok:15000 large:18000 deny:64; do \
	    head -c "$${pair#*:}" /dev/zero | timeout 5 mosquitto_pub -V mqttv311 -h 127.0.0.1 -p 28883 --cafile ca.pem -t "stored/$${pair%:*}" -q 1 -r -s; \
	  done; \
	  timeout 20 mosquitto_sub -V mqttv311 -h 127.0.0.1 -p 28883 --cafile ca.pem -i Witness -q 2 -t local/data -C 12 -F '%q %p' >../observed & observer=$$!; peers+=($$observer); \
	  for attempt in {1..100}; do grep -q 'Sending SUBACK to Witness' ../broker.log && break; sleep .02; done; \
	  grep -q 'Sending SUBACK to Witness' ../broker.log; \
	  timeout 15 $(TRACE) ../mqtt_tls "$$PWD/ca.pem" </dev/null; wait "$$observer"; \
	  printf '0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n' | cmp - ../observed; \
	  for attempt in {1..100}; do [[ $$(grep -c 'Received DISCONNECT from Omega' ../broker.log) == 5 ]] && break; sleep .02; done; \
	  test "$$(grep -c 'Received DISCONNECT from Omega' ../broker.log)" = 5; \
	  test "$$(grep -c 'Received PINGREQ from Omega' ../broker.log)" = 4; \
	  test "$$(grep -c 'Received PUBLISH from Omega' ../broker.log)" = 12; \
	  test "$$(grep -Fc 'as OmegaFive (p5,' ../broker.log)" = 3; \
	  ! grep -q 'denied/data' ../broker.log

trace: export TRACE = strace -f -qq -e trace=socket,connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/mqtt_tls/connect.log)" = 15
	test "$$(grep -c 'sin_port=htons(28883).*inet_addr("127.0.0.1")' build/mqtt_tls/connect.log)" = 9
	test "$$(grep -c 'sin6_port=htons(28883).*inet_pton(AF_INET6, "::1"' build/mqtt_tls/connect.log)" = 6
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 15) }' build/mqtt_tls/connect.log
