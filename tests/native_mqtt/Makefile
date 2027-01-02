SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
BROKER ?= /usr/sbin/mosquitto
.PHONY: check run trace

check:
	timeout 180 $(OMEGA) --check --verify hosted/native_mqtt/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/native_mqtt/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_mqtt tests/native_mqtt/build.omg </dev/null
	@echo "=== native_mqtt ELF dynamic libraries (must be 100% static: ZERO OpenSSL, ZERO libc) ==="
	@out=$$(ldd build/native_mqtt/native_mqtt 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	$(MAKE) -f tests/native_mqtt/Makefile run

run:
	@umask 077; directory=$$(mktemp -d "$$PWD/build/native_mqtt/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$directory"; }; \
	  trap cleanup EXIT; cp tests/native_mqtt/loopback.conf "$$directory/broker.conf"; cd "$$directory"; \
	  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' >inter.cnf; \
	  printf 'subjectAltName=DNS:broker.fixture.test,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n' >san; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p256_ca.key -days 2 -subj /CN=MqttP256Root -addext 'basicConstraints=critical,CA:TRUE' -out p256_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_inter.key 2>/dev/null; \
	  openssl req -new -key p256_inter.key -subj /CN=MqttP256Inter -out p256_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p256_inter.csr -CA p256_ca.pem -CAkey p256_ca.key -CAcreateserial -days 2 -extfile inter.cnf -out p256_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256.key 2>/dev/null; \
	  openssl req -new -key p256.key -subj /CN=wrong.fixture.test -out p256.csr 2>/dev/null; \
	  openssl x509 -req -in p256.csr -CA p256_inter.pem -CAkey p256_inter.key -CAcreateserial -days 1 -extfile san -out p256.leaf.pem 2>/dev/null; \
	  cat p256.leaf.pem p256_inter.pem >p256.pem; \
	  p256_ca_hex=$$(openssl pkey -in p256_ca.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_ca_hex}" -eq 130 && [[ "$$p256_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out p256_wrong.key 2>/dev/null; \
	  p256_wrong_hex=$$(openssl pkey -in p256_wrong.key -pubout -outform DER | tail -c 65 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p256_wrong_hex}" -eq 130 && test "$$p256_ca_hex" != "$$p256_wrong_hex"; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key p384_ca.key -sha384 -days 2 -subj /CN=MqttP384Root -addext 'basicConstraints=critical,CA:TRUE' -out p384_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_inter.key 2>/dev/null; \
	  openssl req -new -key p384_inter.key -subj /CN=MqttP384Inter -out p384_inter.csr 2>/dev/null; \
	  openssl x509 -req -in p384_inter.csr -CA p384_ca.pem -CAkey p384_ca.key -CAcreateserial -sha384 -days 2 -extfile inter.cnf -out p384_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384.key 2>/dev/null; \
	  openssl req -new -key p384.key -subj /CN=wrong.fixture.test -out p384.csr 2>/dev/null; \
	  openssl x509 -req -in p384.csr -CA p384_inter.pem -CAkey p384_inter.key -CAcreateserial -sha384 -days 1 -extfile san -out p384.leaf.pem 2>/dev/null; \
	  cat p384.leaf.pem p384_inter.pem >p384.pem; \
	  p384_ca_hex=$$(openssl pkey -in p384_ca.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_ca_hex}" -eq 194 && [[ "$$p384_ca_hex" == 04* ]]; \
	  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out p384_wrong.key 2>/dev/null; \
	  p384_wrong_hex=$$(openssl pkey -in p384_wrong.key -pubout -outform DER | tail -c 97 | od -An -tx1 | tr -d ' \n'); \
	  test "$${#p384_wrong_hex}" -eq 194 && test "$$p384_ca_hex" != "$$p384_wrong_hex"; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_ca.key 2>/dev/null; \
	  openssl req -x509 -new -key rsa_ca.key -sha256 -days 2 -subj /CN=MqttRsaRoot -addext 'basicConstraints=critical,CA:TRUE' -out rsa_ca.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_inter.key 2>/dev/null; \
	  openssl req -new -key rsa_inter.key -subj /CN=MqttRsaInter -out rsa_inter.csr 2>/dev/null; \
	  openssl x509 -req -in rsa_inter.csr -CA rsa_ca.pem -CAkey rsa_ca.key -CAcreateserial -sha256 -days 2 -extfile inter.cnf -out rsa_inter.pem 2>/dev/null; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.key 2>/dev/null; \
	  openssl req -new -key rsa.key -subj /CN=wrong.fixture.test -out rsa.csr 2>/dev/null; \
	  openssl x509 -req -in rsa.csr -CA rsa_inter.pem -CAkey rsa_inter.key -CAcreateserial -sha256 -days 1 -extfile san -out rsa.leaf.pem 2>/dev/null; \
	  cat rsa.leaf.pem rsa_inter.pem >rsa.pem; \
	  rsa_ca_hex=$$(openssl rsa -in rsa_ca.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_ca_hex}" -eq 512; \
	  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa_wrong.key 2>/dev/null; \
	  rsa_wrong_hex=$$(openssl rsa -in rsa_wrong.key -modulus -noout | sed 's/^Modulus=//' | tr 'A-F' 'a-f'); \
	  test "$${#rsa_wrong_hex}" -eq 512 && test "$$rsa_ca_hex" != "$$rsa_wrong_hex"; \
	  now_utc=$$(( $$(date -u +%s) + 10 )); \
	  stdbuf -oL $(BROKER) -c broker.conf >../broker.log 2>&1 & broker=$$!; peers+=($$broker); \
	  for attempt in {1..100}; do grep -q ' running' ../broker.log && break; sleep .02; done; \
	  kill -0 "$$broker" && grep -q ' running' ../broker.log || { cat ../broker.log; exit 1; }; \
	  for pair in ok:15000 large:18000 deny:64; do \
	    head -c "$${pair#*:}" /dev/zero | timeout 5 mosquitto_pub -V mqttv311 -h 127.0.0.1 -p 28884 --cafile p256_ca.pem -t "stored/$${pair%:*}" -q 1 -r -s; \
	  done; \
	  timeout 25 mosquitto_sub -V mqttv311 -h 127.0.0.1 -p 28884 --cafile p256_ca.pem -i Witness -q 2 -t local/data -C 18 -F '%q %p' >../observed & observer=$$!; peers+=($$observer); \
	  for attempt in {1..100}; do grep -q 'Sending SUBACK to Witness' ../broker.log && break; sleep .02; done; \
	  grep -q 'Sending SUBACK to Witness' ../broker.log; \
	  code=0; (ulimit -s 3072; timeout 25 $(TRACE) ../native_mqtt "$$p256_ca_hex" "$$p256_wrong_hex" "$$now_utc" "$$p384_ca_hex" "$$p384_wrong_hex" "$$rsa_ca_hex" "$$rsa_wrong_hex" </dev/null) || code=$$?; \
	  if [[ $$code != 0 ]]; then echo "native_mqtt failed with code $$code"; tail -n 60 ../broker.log; exit "$$code"; fi; \
	  wait "$$observer"; \
	  printf '0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n' | cmp - ../observed; \
	  for attempt in {1..100}; do [[ $$(grep -c 'Received DISCONNECT from Omega' ../broker.log) == 7 ]] && break; sleep .02; done; \
	  test "$$(grep -c 'Received DISCONNECT from Omega' ../broker.log)" = 7; \
	  test "$$(grep -c 'Received PINGREQ from Omega' ../broker.log)" = 6; \
	  test "$$(grep -c 'Received PUBLISH from Omega' ../broker.log)" = 18; \
	  test "$$(grep -Fc 'as OmegaFive (p5,' ../broker.log)" = 4; \
	  ! grep -q 'denied/data' ../broker.log; \
	  echo "native_mqtt (100% static zero-OpenSSL/zero-libc ELF: MQTT 3.1.1 & 5.0 over pure TLS 1.3, 2-cert ECDSA P-256/P-384 & RSA-2048, all 3 AEAD suites, IPv4+IPv6) passed!"

trace: export TRACE = strace -f -qq -e trace=socket,connect,close -o ../connect.log
trace: check
	test "$$(grep -c 'sa_family=AF_INET' build/native_mqtt/connect.log)" = 22
	test "$$(grep -c 'sin_port=htons(28884).*inet_addr("127.0.0.1")' build/native_mqtt/connect.log)" = 10
	test "$$(grep -c 'sin6_port=htons(28884).*inet_pton(AF_INET6, "::1"' build/native_mqtt/connect.log)" = 6
	test "$$(grep -c 'sin_port=htons(28885).*inet_addr("127.0.0.1")' build/native_mqtt/connect.log)" = 3
	test "$$(grep -c 'sin_port=htons(28886).*inet_addr("127.0.0.1")' build/native_mqtt/connect.log)" = 3
	awk -F '[(),]' '/connect\(.*AF_INET/ { open[$$2]=1 } /close\(.*= 0$$/ && open[$$2] { delete open[$$2]; closed++ } END { exit (closed != 22) }' build/native_mqtt/connect.log
	echo "native_mqtt strace socket accounting passed (22/22 sockets cleanly closed, 0 fd leaks)!"
