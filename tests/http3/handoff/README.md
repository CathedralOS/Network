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

- `during` receives at least 65,536 bytes of stream 4 before starting
  validation. Verify all 1,048,584 bytes, including an eight-byte tail
  marker. Require both requests on the initial path, stream 4 data on
  each path, a matching challenge response, reverse validation and
  stream 4 FIN on the replacement. The client also tries zero and
  capacity-sized thresholds before opening a socket.
- `short` ends the response below the threshold. The client refuses to
  switch and the independent server sees no second endpoint.
- `silent` drops every probe during the longer download. The client
  must exit during validation without a completed second result. Both
  requests reached the original path exactly once.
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

## Observe queue pressure

The original implementation tried to empty the old receive queue before
reading the new path. In a traced IPv4 run the server filled all 64
slots. The client returned LIMIT during validation. The probe now yields
after 16 datagrams and takes up to 128 more queued packets without
waiting after validation. An oversized datagram still returns LIMIT.

On isolated Linux loopback with quiche 0.30.2 and ngtcp2, 12 alternating
pairs per family compared the yielding loop with and without that final
read. All 48 downloads matched. For stream 4 count transmitted STREAM
bytes in the server log and subtract the largest offset plus length.
This counts repeated stream bytes including HTTP/3 framing. Measure
elapsed milliseconds from the first to last transmitted STREAM log
entry. Run without strace for these observations.

| Final read | Total repeated bytes IPv4 | Total repeated bytes IPv6 | Median duration, pooled | Maximum repeated bytes per run |
| --- | ---: | ---: | ---: | ---: |
| Skip | 2,194,070 | 644,836 | 52.5 ms | 311,031 |
| Up to 128 datagrams | 1,319,034 | 826,315 | 40 ms | 339,259 |

The final read preserves already delivered bytes in a busy receive
queue. Scheduling affects loss and recovery. The IPv6 total and worst
individual repeat count increased in this sample. These observations
give no general speedup guarantee.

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
only the first path. With that peer enabled the two families and seven
scenarios account for 24 binds and 24 closes.
