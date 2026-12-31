# Differential verification of pure X.509 DER certificate dissection and
# JA3 / JA3S / JA4 / JA4S TLS fingerprinting against TShark and OpenSSL.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
D := build/differential/x509-ja4
.PHONY: check
check:
	mkdir -p $(D)
	ulimit -s 3072; \
	  python3 tests/differential/x509_ja4_verify.py "$(INSPECT)" "$(TSHARK)" "$(D)"
	@status=0; timeout 10 $(INSPECT) $(D)/tls_x509_ja4.pcap --fingerprints extra >$(D)/rejected 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/rejected
