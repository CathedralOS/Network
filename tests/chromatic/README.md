# Run a browser against a Network change

The [Network workflow](../../.github/workflows/verify.yml) checks a fixed
Chromatic consumer with the proposed Network checkout. The guest renderer
has its own pin and boot checks. This suite exercises the hosted browser
on Linux x86-64, including a Node process, its Omega workers and real
loopback peers. No desktop or Internet route is required.

## Reproduce it

Use the pinned Omega compiler and Cryptography checkout from the
[verification guide](../../docs/verification.md). Put a clean checkout of
Chromatic at the `BROWSER_REV` in this [Makefile](Makefile) beside
Network and Cryptography. Use a dedicated working directory because
the build writes into Chromatic's normal `build/` tree. The consumer's
own `tools/verify.py` checks the Network pin from its inventory when
testing a Chromatic release. This check deliberately compiles those
workers against the Network change under review. The fixed consumer
specifies the tests, the worker profiles and the browser API.

Install Node 24, Python 3 with aioquic 1.2 and wsproto 1.2, OpenSSL,
the [HTTP/3 provider](../../hosted/http3/) and the
[HTTPS runtime](../../hosted/http/). On isolated IPv4 and IPv6 loopbacks,
from Network, run `make -f tests/chromatic/Makefile`. To repeat the peers
without rebuilding, append `peers`.

| Action | Test in Chromatic | Evidence |
| --- | --- | --- |
| Authorize a page | `tests/origin_grant.mjs` | Startup words, framed permission and excluded combinations before contact |
| Exchange WebSocket messages | `tests/socket_http3.py` | CONNECT settings, cookie omission and rotation, flow control, messages, cancellation, close and later navigation |
| Resume server-sent events | `tests/events_http3.py` | Credential rotation, omitted credentials, compressed data, incomplete ID, 204, refused redirect and cancellation during a live read |
| Choose the first transport | `tests/quic_selection.py` | UDP silence before submission, refusal after any datagram, same-peer TCP requests, redirects and abort |

A passing run covers these direct, explicitly granted profiles. It does
not verify arbitrary sites, real path changes, layered proxies or the
absence of bugs elsewhere in the browser. Refresh the pin only after
verifying a merged consumer commit in a clean checkout.
