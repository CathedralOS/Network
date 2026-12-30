OMEGA ?= omega
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/ice/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/ice tests/ice/build.omg </dev/null
	timeout 10 build/ice/ice </dev/null
