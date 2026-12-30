# Invoke at the repository root. Test ingress separately from the guest
# with fresh Linux loopback addresses in each private namespace.
SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
OMEGA ?= omega
NETWORK := $(CURDIR)
NGINX_BIN ?= nginx
SOCAT ?= socat
include examples/resources/gateway/origin.mk
.PHONY: build check
build:
	timeout 240 $(OMEGA) --check --verify examples/resources/gateway/build.omg </dev/null
	timeout 240 $(OMEGA) build --build-dir build/gateway examples/resources/gateway/build.omg </dev/null

check: build
	@export NETWORK="$(NETWORK)" NGINX_BIN="$(NGINX_BIN)" SOCAT="$(SOCAT)"
	parent_namespace=$$(readlink /proc/self/ns/net)
	export parent_namespace
	test -n "$$parent_namespace"
	umask 077
	work=$$(mktemp -d "$$NETWORK/build/gateway/inputs.XXXXXXXX")
	echo "Input evidence $$work"
	cd "$$work"
	for family in 4 6; do
	    for probe in valid path host absolute port redirect short overflow; do
	        mkdir "$$family-$$probe"
	        IP_VERSION="$$family" PROBE="$$probe" unshare --user --map-root-user --net bash <<'NET'
	set -euo pipefail
	export LC_ALL=C
	namespace=$$(readlink /proc/self/ns/net)
	test -n "$$namespace" && test "$$namespace" != "$$parent_namespace" || exit 1
	test "$$(ip -o link show | awk '{print $$2}')" = 'lo:'
	test -z "$$(ip -4 route show)"
	test -z "$$(ip -6 route show)"
	ip link set lo up
	if test "$$IP_VERSION" = 4; then
	    ip -4 addr add 10.0.2.2/32 dev lo
	    ip -4 addr add 10.0.2.15/32 dev lo
	    peer=10.0.2.2
	    guest=10.0.2.15
	else
	    ip -6 addr add 2001:db8:1::2/128 nodad dev lo
	    ip -6 addr add 2001:db8:1::15/128 nodad dev lo
	    peer='[2001:db8:1::2]'
	    guest='[2001:db8:1::15]'
	fi
	cd "$$IP_VERSION-$$PROBE"
	MODE=trusted
	mkdir "$$MODE"
	$(origin_identity)
	case "$$PROBE" in
	    redirect) sed -i 's|location = /asset {}|location = /asset { return 307 https://other.invalid:18443/private; }|' trusted/nginx.conf;;
	    short) printf 'partial' >trusted/site/asset;;
	    overflow) printf 'X' >>trusted/site/asset;;
	esac
	timeout 25 "$$NGINX_BIN" -g 'user root;' -p "$$PWD/trusted/" -e stderr -c "$$PWD/trusted/nginx.conf" >http.log 2>&1 &
	peers=($$!)
	trap 'kill "$${peers[@]}" 2>/dev/null || true' EXIT
	for attempt in {1..50}; do
	    if ss -Htnl 'sport = :18443' | grep -q 18443; then break; fi
	    sleep .06
	done
	ss -Htnl 'sport = :18443' | grep -q 18443
	rm trusted/origin.key
	$(start_gateway)
	host=omega.invalid
	path=/asset
	port=41932
	case "$$PROBE" in
	    valid|redirect|short|overflow) ;;
	    path) path=/other;;
	    host) host=other.invalid;;
	    absolute) path=https://other.invalid:18443/asset;;
	    port) port=41933;;
	    *) exit 1;;
	esac
	printf 'GET %s HTTP/1.1\r\nHost: %s:18184\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n' "$$path" "$$host" >request
	client=0
	timeout 10 "$$SOCAT" -t5 - "TCP$$IP_VERSION:$$peer:18184,bind=$$guest,sourceport=$$port" <request >response 2>client.log || client=$$?
	server=0
	wait "$$gateway" || server=$$?
	kill -0 "$${peers[0]}"
	test -f trusted/access.log
	test -f trusted/connect.log
	if test "$$PROBE" = valid; then
	    test "$$server" = 0
	    test "$$client" = 0
	    test "$$(wc -l <trusted/connect.log)" = 1
	    printf '%s\n' 'omega.invalid|TLSv1.3|GET /asset HTTP/1.1|omega.invalid:18443|200|8192' | cmp - trusted/access.log
	    {
	        printf 'HTTP/1.1 200 OK\r\nContent-Length: 8192\r\nConnection: close\r\n\r\n'
	        printf 'resource%.0s' {1..1024}
	    } | cmp - response
	elif [[ "$$PROBE" = redirect || "$$PROBE" = short || "$$PROBE" = overflow ]]; then
	    test "$$server" = 1
	    test "$$client" = 0
	    test ! -s response
	    test "$$(wc -l <trusted/connect.log)" = 1
	    test "$$(wc -l <trusted/access.log)" = 1
	    grep -Fq 'omega.invalid|TLSv1.3|GET /asset HTTP/1.1|omega.invalid:18443|' trusted/access.log
	    case "$$PROBE" in
	        redirect) grep -Fq '|307|' trusted/access.log;;
	        short) grep -Fq '|200|7' trusted/access.log;;
	        overflow) grep -Fq '|200|8193' trusted/access.log;;
	    esac
	else
	    test "$$server" = 1
	    if test "$$client" != 0; then grep -Fq 'Connection reset by peer' client.log; fi
	    test ! -s response
	    test ! -s trusted/connect.log
	    test ! -s trusted/access.log
	fi
	echo "PASS: IPv$$IP_VERSION gateway input $$PROBE"
	NET
	    done
	done
