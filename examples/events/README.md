# Server-sent events in a Cathedral guest

Run an isolated subscription from userspace with `GUEST=events`. This
entry needs Cathedral and the Network checkout. It uses neither a
browser nor Chromatic. The fixture is cleartext and restricted to a
synthetic origin on a private loopback network. For a single subscription
sharing the device with a stalled reader, see [the sharing guest](../sharing/).

| Event | First decision | Next owner |
| --- | --- | --- |
| The supervisor starts | [main.omg](main.omg) resolves the pinned peer | [The Build](build.omg) selects `LiveEvents` for the application role |
| A connection is due | [claim](subscription/feed.omg) validates the last committed ID and encodes the GET | [The broker](../cathedral/service/broker.omg) checks the exact request, grant and order before TCP |
| A response page arrives | [next](../cathedral/service/client.omg) checks framing and cumulative accounting | [stream](main.omg) checks one Content-Type and feeds only fresh entity bytes |
| An event completes | [The SSE decoder](../../protocols/sse/) publishes its type, data and ID | [consume](subscription/feed.omg) checks the fixture's three events in order |
| Transport ends | [EventSource](../../clients/eventsource/) decides whether a retry is due | [subscribe](main.omg) parks against Cathedral's monotonic clock or stops on 204 |

The first HTTP response starts with a progress event and a 150 ms retry
hint. Two long comments split it across pages. A message with two data
lines follows. The guest checks that the first event arrived before the
response completed. It ignores an unterminated record at EOF and resumes
with `Last-Event-ID: second`. The next response dispatches the final
event. The last GET carries `Last-Event-ID: final`. HTTP 204 ends the
subscription.

Each connection uses fresh broker and TCP handles. The device provider
rejects a stale page and omits the first GET frame to exercise recovery.
The controller allows three attempts within one 60-second deadline. The
guest accepts fixed-length bodies with at most 8448 response bytes
including headers and 64 pages per connection. Prefix delivery within
that limit is incremental. A continuous unbounded HTTP body, chunked
coding and TLS are outside this lab.

## Check without a guest

Use Network's pinned Omega and the [sibling Cathedral checkout](../cathedral/).
The pure subscription tests need only Network and Omega.

```bash
timeout 240 omega build --compare-tests --build-dir build/event-tests examples/events/subscription/build.omg </dev/null
make -f examples/cathedral/Makefile check GUEST=events
```

## Boot with a local peer

Prepare the [guest kernel and host utilities](../cathedral/README.md#build-the-kernel).
Install nginx and TShark on `PATH` or export `NGINX_BIN` with the absolute
path to the nginx executable. Run from the same shell.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=events
```

The [server](nginx.conf) throttles the first body to 1800 bytes per
second. The [peer checks](peer.mk) compare the request log, DNS count,
resume IDs, response types, packet checksums and exact exported bodies.
Find serial logs and captures in `build/network-guest/` under the
printed work directory.

| Boot | Expected result | TCP connections | Return |
| --- | --- | ---: | ---: |
| `allowed` | First event before completion, two scheduled retries, terminal 204 | 3 | 0 |
| `refused` | Unapproved address from DNS | 0 | 12 |
| `media` | Duplicate Content-Type, no dispatch or retry | 1 | 15 |
| `unsafe` | Committed ID starts with a space, no retry | 1 | 15 |

## Verification

The measurements below cover [Network #200](https://github.com/CathedralOS/Network/pull/200).
See [the four-profile run](../concurrent/README.md#build-and-verification)
for the later service with concurrent sockets.

The 290160-byte x86-64 guest passed all four cases under QEMU with
Cathedral 65172782, dnsmasq 2.91 and nginx 1.26.3. The first response
was 6127 bytes. The 41-byte second body arrived after the retry. The
inspector matched all four served bodies across the positive and negative
runs and reported a zero-byte payload on 204. TShark 4.4.19 confirmed
the connection counts, checksums, MIME fields and statuses. Both 120-entry
gate tables and 1046 source-layout edges passed, as did three pure
subscription tests on native and Psi with both compilers.
