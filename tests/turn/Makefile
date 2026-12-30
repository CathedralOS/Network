OMEGA ?= omega
TURNSERVER ?= turnserver
TSHARK ?= tshark
.PHONY: check isolated program exercise replay

check:
	unshare --user --map-root-user --net sh -ec 'ip link set lo up && $(MAKE) -f tests/turn/Makefile isolated'

# Only for a private namespace with no external interfaces, including
# CI's disconnected container. Never enable loopback relay on a public peer.
isolated: program replay
	$(MAKE) -f tests/turn/Makefile exercise

replay:
	mkdir -p build/turn
	gzip -dc tests/turn/dual.pcap.gz >build/turn/reference.pcap
	timeout 10 $(TSHARK) -n -r build/turn/reference.pcap -d udp.port==30635,stun -T fields \
	  -e frame.number -e udp.srcport -e udp.dstport -e stun.type -e stun.att.family \
	  -e stun.att.ipv4 -e stun.att.ipv6 -e stun.att.port -e stun.att.lifetime >build/turn/fields
	awk -F '\t' -f tests/turn/dual.awk build/turn/fields
	gzip -dc tests/turn/channels.pcap.gz >build/turn/channels.pcap
	timeout 10 $(TSHARK) -n -2 -r build/turn/channels.pcap -d udp.port==30635,stun -T fields \
	  -e frame.number -e udp.srcport -e udp.dstport -e stun.type -e stun.att.channelnum \
	  -e stun.channel -e stun.length -e stun.att.family -e stun.att.port -e udp.payload \
	  -e stun.response-in -e stun.response-to >build/turn/channels.tsv
	awk -F '\t' -f tests/turn/channels.awk build/turn/channels.tsv

	gzip -dc tests/turn/renewal.pcap.gz >build/turn/renewal.pcap
	timeout 10 $(TSHARK) -n -r build/turn/renewal.pcap -2 -d udp.port==30635,stun -Tfields \
	  -e frame.number -e stun.type -e stun.att.type -e stun.att.error.class -e stun.att.error \
	  -e stun.id -e stun.response-to -e stun.att.nonce -e stun.att.port >build/turn/renewal.tsv
	awk -F '\t' -f tests/turn/renewal.awk build/turn/renewal.tsv

program:
	@test "$$(sed -n 's/^ *\([^:]*\):.*/\1/p' /proc/net/dev)" = lo
	timeout 120 $(OMEGA) --check --verify tests/turn/build.omg </dev/null
	timeout 120 $(OMEGA) build --build-dir build/turn tests/turn/build.omg </dev/null
exercise:
	@test "$$(sed -n 's/^ *\([^:]*\):.*/\1/p' /proc/net/dev)" = lo
	@set -eu; cd build/turn; umask 077; \
	  $(TURNSERVER) -n --no-cli --no-tcp --no-tcp-relay --no-tls --no-dtls --no-rfc5780 \
	  --stale-nonce=2 --fingerprint --allow-loopback-peers --lt-cred-mech --realm relay.test \
	  --user fixture:loopback-test-credential --listening-ip 127.0.0.1 --listening-ip ::1 --relay-ip 127.0.0.1 --relay-ip ::1 \
	  --listening-port 30635 --min-port 40630 --max-port 40649 --relay-threads 1 \
	  --pidfile "$$PWD/peer.pid" --userdb "$$PWD/peer.db" --log-file stdout -v >peer.log 2>&1 & peer=$$!; \
	  trap 'kill "$$peer" 2>/dev/null || :; wait "$$peer" || :' EXIT; \
	  sleep .5; kill -0 "$$peer"; timeout 15 ./turn </dev/null
