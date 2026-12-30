SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
BROKER ?= /usr/sbin/mosquitto
CONF ?= tests/mqtt/loopback.conf
.PHONY: check run
.DEFAULT_GOAL := check
include tests/mqtt/handoff.mk
check:
	timeout 120 $(OMEGA) --check --verify tests/mqtt/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/mqtt tests/mqtt/build.omg </dev/null
	timeout 120 $(OMEGA) build --profile worker --build-dir build/handoff tests/mqtt/build.omg </dev/null
	$(MAKE) -f tests/mqtt/Makefile run

run:
	@stdbuf -oL $(BROKER) -c $(CONF) >build/mqtt-broker.log 2>&1 & broker=$$!; \
	  trap 'kill "$$broker" 2>/dev/null || :; wait "$$broker" || :' EXIT; \
	  for i in {1..100}; do grep -q ' running' build/mqtt-broker.log && break; sleep .02; done; \
	  kill -0 "$$broker"; grep -q ' running' build/mqtt-broker.log; \
	  timeout 12 mosquitto_sub -V mqttv311 -h 127.0.0.1 -p 19883 -i Witness -q 2 -t local/data -C 10 -F '%q %p' >build/mqtt-observed & observer=$$!; \
	  trap 'kill "$$observer" "$$broker" 2>/dev/null || :; wait "$$observer" || :; wait "$$broker" || :' EXIT; \
	  for i in {1..100}; do grep -q 'Sending SUBACK to Witness' build/mqtt-broker.log && break; sleep .02; done; \
	  grep -q 'Sending SUBACK to Witness' build/mqtt-broker.log; \
	  timeout 10 build/mqtt/mqtt </dev/null; $(MAKE) -f tests/mqtt/Makefile handoff; wait "$$observer"; \
	  trap 'kill "$$broker" 2>/dev/null || :; wait "$$broker" || :' EXIT; \
	  printf '0 zero\n1 one\n2 two\n0 zero\n1 one\n2 two\n2 resumed\n2 resumed\n2 resumed\n2 resumed\n' | cmp - build/mqtt-observed; \
	  for i in {1..100}; do grep -q "Received DISCONNECT from OmegaFive" build/mqtt-broker.log && break; sleep .02; done; \
	  grep -q 'Received DISCONNECT from OmegaFive' build/mqtt-broker.log
	grep -Fq 'as OmegaFive (p5,' build/mqtt-broker.log
	@for client in Continuity4 Continuity5 Handoff4 Handoff5; do \
	  test "$$(grep -Fc "Sending CONNACK to $$client (0, 0)" build/mqtt-broker.log)" = 1; \
	  test "$$(grep -Fc "Sending CONNACK to $$client (1, 0)" build/mqtt-broker.log)" = 2; \
	  test "$$(grep -Fc "Received PUBLISH from $$client " build/mqtt-broker.log)" = 1; \
	  grep -Fq "Received PUBLISH from $$client (d1, q2, r0, m47," build/mqtt-broker.log; \
	  test "$$(grep -Fc "Received PUBREL from $$client " build/mqtt-broker.log)" = 1; \
	  grep -Fq "Sending PUBCOMP to $$client (m47)" build/mqtt-broker.log; \
	done
