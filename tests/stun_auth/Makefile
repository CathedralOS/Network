OMEGA ?= omega
.PHONY: check
check:
	timeout 120 $(OMEGA) --check --verify tests/stun_auth/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/stun-auth tests/stun_auth/build.omg </dev/null
	timeout 10 build/stun-auth/authentication </dev/null
