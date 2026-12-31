# Differential verification of pure L2-L3 tunneling, VPN, control-plane, and
# 802.11 Radiotap dissectors (`inspect FILE --tunnels`) against TShark.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
INSPECT ?= build/inspect/inspect
TSHARK ?= tshark
D := build/differential/tunnels-infra
.PHONY: check
check:
	mkdir -p $(D)
	ulimit -s 3072; \
	  python3 tests/differential/tunnels_infra_verify.py "$(INSPECT)" "$(TSHARK)" "$(D)"
	@status=0; timeout 10 $(INSPECT) $(D)/tunnels_eth.pcap --tunnels extra >$(D)/rejected 2>/dev/null || status=$$?; \
	  test $$status = 2; test ! -s $(D)/rejected
