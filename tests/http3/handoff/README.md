# Move an HTTP/3 connection to a second local socket

Use a private network namespace with only both loopbacks enabled.
Follow the [quiche setup](../../../hosted/http3/README.md#independent-test)
and provide ngtcp2's `gtlsserver` and OpenSSL. Run from the repository root.

```sh
make -f tests/http3/handoff/Makefile
make -f tests/http3/handoff/Makefile trace
```

The ordinary HTTP/3 peer suite runs this after the [NAT relay](../rebinding/).
The client changes the local IPv4 address from 127.0.0.1 to 127.0.0.2 or
changes port on ::1. Each process first tries a disallowed second origin
and a missing replacement address. Neither may open a socket. The trace
target requires strace. It checks matching bind and close counts, a
single destination port and no TCP connection.

- `ok` verifies the entire 32,776-byte response on stream 4 while keeping
  the 18 bytes from stream 0. [The server log](peer.awk) must show two
  distinct client endpoints, the PATH_CHALLENGE and matching PATH_RESPONSE
  before the second request, and successful reverse validation by ngtcp2.
- `loss` uses the relay to drop every datagram from the second source port.
  The relay must actually discard traffic. The client must fail during
  validation and the server must see only the first request.
- `limit` gives stream 4 just three bytes of output. The client must
  report the size failure after switching paths and preserve stream 0.
  Neither GET may be retried.

## Server disables active migration

For the optional `deny` check use the unchanged HTTP/3 server example
from the pinned quiche 0.30.2 source. This checks the same provider's
transport flag, separately from the independent ngtcp2 tests. It requires
a C compiler, libev development headers and uthash. Set QUICHE to the
absolute path of the provider source with its release library built.

```sh
cc -I"$QUICHE/include" "$QUICHE/examples/http3-server.c" \
    -L"$QUICHE/target/release" -lev -lquiche -o build/deny
mkdir -p build/handoff/provider
ln -sf "$QUICHE/target/release/libquiche.so" build/handoff/provider/libquiche.so.0
LD_LIBRARY_PATH="$PWD/build/handoff/provider:$LD_LIBRARY_PATH" \
    make -f tests/http3/handoff/Makefile trace DENY_SERVER="$PWD/build/deny"
```

The first request succeeds. The [client](../../../hosted/http3/handoff.omg)
must refuse at Permission, before binding a new socket. The peer must log
only the first path. With that peer enabled the two families and four
scenarios account for fourteen binds and fourteen closes.
