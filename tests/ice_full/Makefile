OMEGA ?= omega
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/ice_full/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/ice_full tests/ice_full/build.omg </dev/null
	timeout 30 python3 tests/ice_full/run_peers.py build/ice_full/ice_full </dev/null
