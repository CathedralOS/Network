# Independent HTTP/3 WebSocket peer

Use private loopback only. Build [quiche](../../../hosted/http3/README.md#independent-test)
and install the Debian 13 packages python3-aioquic, python3-wsproto
and openssl. Run from the Network root with the provider on the loader
path. The trace target additionally requires strace.

```sh
make -f tests/http3/websocket/Makefile
make -f tests/http3/websocket/Makefile trace
```

[The peer](peer.py) uses aioquic 1.2.0 and wsproto 1.2.0 independently
of quiche and the [Omega client](main.omg). Each scenario runs over
127.0.0.1 and ::1 with a fresh process and synthetic certificate.
The trace checks a single bind and close, no TCP connections and one
UDP destination port even after three invalid grants.

- `ok` and `credit` check the exact CONNECT field list, fragmented text
  delivered one octet per DATA frame, an intervening ping, a pong,
  all 4,096 binary bytes, a close handshake and FIN. The credit variant
  starts at 256 bytes of stream credit. `remote` checks the echoed
  peer close code 1001 and reason.
- `zero`, `omit` and `untrusted` allow no CONNECT. `silent` exhausts
  the deadline after CONNECT. `redirect`, `declared`, `extension` and
  `accept` refuse the opening response without application messages.
- `cancel`, `big` and `badtext` stop before any client DATA.
  `masked`, `oversize`, `utf8` and `partial` check invalid server input
  after the initial valid client frame.

The make target compares the independent event transcript with the
expected ordering. A successful client exit alone is insufficient.

## Browser session

Run `make -f tests/http3/websocket/Makefile browser` to verify both
families in the same isolated namespace. For bind and close evidence
pass `TRACE='strace -qq -e bind,close,connect,sendto -o trace.log'`.
The [client](browser/main.omg) opens thirteen connections per family.
The anonymous page, two tunnels and next page carry no cookies. A credentialed
page seeds a secure HttpOnly cookie and a separate page-only cookie.
The peer checks that only the former reaches CONNECT. A redirect and a
duplicate content type both try to overwrite it and must fail before
Opened. The final tunnel rotates the token. The next page must send the
page-only cookie first and the new token second. Grant refusals, changed
trust, credential mode mismatches and revocation add no connections.

Both credential modes exercise an exact `chat.v2` selection. Three
additional private tunnels present the wrong case, duplicate matching
selections and no selection. They cannot change the next request's
cookie. Empty, comma-separated and unknown-credential grants fail
before binding.
