# Run at the repository root. Only the fetch target accesses GitHub.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
PIN ?=
export PIN
.PHONY: list local fetch catalog
list:
	@awk -F'"' '/workspace\|::with_member/ {print $$2}' build.omg |
	while read -r member; do
	    name=$$(awk -F'"' '/BuildProduct::Package/ {print $$2}' "$$member/build.omg")
	    test -n "$$name"
	    printf '%s\t%s\n' "$$name" "$$member"
	done

# A missing transitive member works locally but breaks Git consumers.
# These seventeen packages need a sibling Cryptography checkout.
catalog:
	@expected() {
	    git ls-files -- 'core/*build.omg' 'protocols/*build.omg' 'clients/*build.omg' 'hosted/*build.omg' 'analysis/*build.omg' 'stack/*build.omg' 'integrations/omega/build.omg' |
	    sed 's:/build.omg$$::' |
	    grep -Ev '^(clients/(ice_lite|quic_native|stun_auth|tls13|tls13_hybrid|turn)|hosted/(native_dns|native_dns_server|native_eventsource|native_https|native_http3|native_http3_server|native_mqtt|native_proxy|native_server|native_wss|native_wss2))$$' | LC_ALL=C sort
	}
	members=$$($(MAKE) --no-print-directory -f tests/packages/Makefile list)
	diff -u <(expected) <(cut -f2 <<<"$$members" | LC_ALL=C sort)
	cut -f1 <<<"$$members" | awk 'seen[$$0]++ {print "Duplicate package", $$0; exit 1}'
	while read -r member; do
	    test -f "$$member/README.md" || { echo "Missing README.md in $$member" >&2; exit 1; }
	    grep -Fq "../$$member/" docs/packages.md || { echo "Package $$member missing from docs/packages.md" >&2; exit 1; }
	done < <(cut -f2 <<<"$$members")

local: catalog
	timeout 900 $(OMEGA) --check --verify build.omg </dev/null
	timeout 120 $(OMEGA) build --compare-tests --build-dir build/consumer tests/packages/build.omg </dev/null

# Compile the DNS, HTTPS and HTTP/3 applications outside
# the checkout. The selected package name comes from its own build.
fetch:
	@[[ $$PIN =~ ^[0-9a-f]{40}$$ ]] || { echo "Set PIN to a published Network commit" >&2; exit 2; }
	work=$$(mktemp -d)
	echo "Consumer directory $$work"
	for project in packages https http3 http3/shared; do
	    dir="$$work/tests/$$project"
	    mkdir -p "$$dir"
	    cp tests/"$$project"/*.omg "$$dir"
	    awk -f tests/packages/select.awk tests/"$$project"/build.omg >"$$dir/build.omg"
	    ! grep -F 'Source::Path' "$$dir/build.omg" || exit 1
	done
	cp tests/http3/{Makefile,upload.awk} "$$work/tests/http3"
	cp tests/http3/shared/peer.awk "$$work/tests/http3/shared"
	cp tests/https/Makefile "$$work/tests/https"
	cd "$$work"
	timeout 300 $(OMEGA) build --compare-tests --build-dir build/consumer tests/packages/build.omg </dev/null
	timeout 300 $(OMEGA) build --build-dir build/https tests/https/build.omg </dev/null
	timeout 300 $(OMEGA) build --build-dir build/http3 tests/http3/build.omg </dev/null
	timeout 300 $(OMEGA) build --build-dir build/shared tests/http3/shared/build.omg </dev/null
	for project in https http3; do
	    echo "Run make -f tests/$$project/Makefile peers in $$work on isolated loopback"
	done
