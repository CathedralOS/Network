# Change a QUIC source port during a download

Run `make -f tests/http3/rebinding/Makefile` from the repository root
inside the [isolated HTTP/3 environment](../../../hosted/http3/). It
needs only loopback, the pinned quiche provider, ngtcp2's gtlsserver,
OpenSSL, awk and the Omega toolchain. Set `GTLSSERVER` to its absolute
path when necessary. Run `peers` to repeat without rebuilding.

[The client](main.omg) grants fixture.test:35441 on IPv4 or IPv6
loopback. The server owns port 35442 and a certificate under an ephemeral
root. A separate [relay](relay.omg) pins the first sender on port 35441.
It has no keys. It uses 35443 until at least 64 KiB of server datagrams
have passed, then uses 35444 for the rest of the connection. It stops
reading the old socket, so in-flight datagrams can be lost.

The make target checks both observed ports, one GET on stream zero, a
PATH_CHALLENGE, the matching path validation result in the independent
server log and every response byte. In the loss case the relay discards
all replacement replies and keeps its sockets open past the five-second
client deadline. Require a challenge without a response, one GET and
the timeout outcome with no published length or HTTP status. A timeout
from the external process guard fails the test.

The translation is local to this fixture. It models a port change from
the server's perspective. It does not test roaming across address families,
client-initiated migration or a production NAT device.
