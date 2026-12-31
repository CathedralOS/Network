SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
OMEGA ?= omega
NGINX_BIN ?= nginx

.PHONY: check
check:
	timeout 180 $(OMEGA) --check --verify tests/native_https/build.omg </dev/null
	timeout 180 $(OMEGA) build --build-dir build/native_https tests/native_https/build.omg </dev/null
	@echo "=== ELF dynamic libraries (must exclude libsoup/glib/gio/gobject) ==="
	ldd build/native_https/native_https
	! ldd build/native_https/native_https | grep -E 'libsoup|libglib|libgio|libgobject'
	@umask 077; d=$$(mktemp -d "$$PWD/build/native_https/peer.XXXXXXXX"); peers=(); \
	  cleanup() { for pid in "$${peers[@]}"; do kill "$$pid" 2>/dev/null || :; wait "$$pid" || :; done; rm -rf "$$d"; }; \
	  trap cleanup EXIT; cp tests/native_https/peer.conf "$$d"; cd "$$d"; \
	  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=NativeRoot -addext basicConstraints=critical,CA:true -keyout ca.key -out ca.pem 2>/dev/null; \
	  for name in app wrong; do \
	    printf 'subjectAltName=DNS:%s.native.test\nextendedKeyUsage=serverAuth\n' "$$name" >san; \
	    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=native.test -keyout "$$name.key" -out leaf.csr 2>/dev/null; \
	    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -days 1 -extfile san -out "$$name.pem" 2>/dev/null; \
	  done; \
	  $(NGINX_BIN) -p "$$PWD/" -c peer.conf -e stderr & peers+=($$!); \
	  sleep 0.4; kill -0 "$${peers[0]}"; \
	  code=0; timeout 30 ../native_https "$$PWD/ca.pem" </dev/null || code=$$?; \
	  if [[ $$code != 0 ]]; then cat observed.log; exit "$$code"; fi; \
	  echo "native_https live peer + zero-libsoup verification passed!"
