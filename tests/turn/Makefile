OMEGA ?= omega
TURNSERVER ?= turnserver
.PHONY: check isolated

check:
	unshare --user --map-root-user --net sh -ec 'ip link set lo up && $(MAKE) -f tests/turn/Makefile isolated'

# Only for a private namespace with no external interfaces, including
# CI's disconnected container. Never enable loopback relay on a public peer.
isolated:
	@test "$$(sed -n 's/^ *\([^:]*\):.*/\1/p' /proc/net/dev)" = lo
	timeout 120 $(OMEGA) --check --verify tests/turn/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/turn tests/turn/build.omg </dev/null
	@set -eu; cd build/turn; umask 077; \
	  $(TURNSERVER) -n --no-cli --no-tcp --no-tcp-relay --no-tls --no-dtls --no-rfc5780 \
	  --fingerprint --allow-loopback-peers --lt-cred-mech --realm relay.test \
	  --user fixture:loopback-test-credential --listening-ip 127.0.0.1 --relay-ip 127.0.0.1 \
	  --listening-port 30635 --min-port 40630 --max-port 40649 --relay-threads 1 \
	  --pidfile "$$PWD/peer.pid" --userdb "$$PWD/peer.db" --log-file stdout -v >peer.log 2>&1 & peer=$$!; \
	  trap 'kill "$$peer" 2>/dev/null || :; wait "$$peer" || :' EXIT; \
	  sleep .5; kill -0 "$$peer"; timeout 15 ./turn </dev/null
