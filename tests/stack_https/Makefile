SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/stack_https/build.omg </dev/null
	timeout 300 $(OMEGA) build --compare-tests --build-dir build/stack_https tests/stack_https/build.omg </dev/null
	timeout 180 $(OMEGA) --check --verify tests/stack_https/guest_bin/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/stack_https/guest_bin tests/stack_https/guest_bin/build.omg </dev/null
	@echo "=== stack_https_guest ELF linkage (must be 100% static, zero libc/OpenSSL) ==="
	@out=$$(ldd build/stack_https/guest_bin/stack_https_guest 2>&1 || true); echo "$$out"; echo "$$out" | grep -q 'not a dynamic executable'
	@echo "=== stack_https_guest ELF program headers (RW segment must be 0 bytes: zero .data, zero .bss) ==="
	@ph=$$(readelf -lW build/stack_https/guest_bin/stack_https_guest); echo "$$ph"; echo "$$ph" | grep -E 'LOAD[[:space:]]+0x[0-9a-f]+[[:space:]]+0x[0-9a-f]+[[:space:]]+0x[0-9a-f]+[[:space:]]+0x000000[[:space:]]+0x000000[[:space:]]+RW' >/dev/null
	@(ulimit -s 3072; timeout 20 build/stack_https/guest_bin/stack_https_guest) </dev/null
	@echo "stack_https (reaches none Native+Psi TCP+TLS1.3+HTTP/1.1+HTTP/2, SACK loss repair, MITM tamper refusal, 0-byte RW/.data/.bss static ELF) passed!"
