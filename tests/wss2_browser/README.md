# HTTP/2 WebSocket browser check

Use the [secure HTTP/2 lab prerequisites](../wss2/) plus the existing
[navigation dependencies](../../hosted/navigation/). At the root run

```sh
NODE_PATH="$PWD/build/wspeer/node_modules" make -f tests/wss2/Makefile browser
```

[The application](main.omg) visits an HTTPS site with a Secure cookie
and HSTS. Then it opens an anonymous HTTP/2 WebSocket from a WS request
using the exact normalized WSS grant. The interactive handler waits for
three polls before sending, verifies the echo and writes it to stdout.
A second tunnel uses a handler with no service authority. The subsequent
HTTPS visit verifies the original cookie and HSTS rule still apply.

[The independent peer](peer.cjs) checks that neither anonymous CONNECT receives
credentials and sends conflicting Set-Cookie and Strict-Transport-Security
fields that must be ignored. An inactive or revoked profile, different
partition, changed CA, different query and other origin must fail before
contact.

Three private openings then present the original HttpOnly cookie.
A redirect and a 2,049-byte Content-Type attempt to replace the cookie
and remove HSTS. Both must leave the profile intact and the callback
unopened. A successful tunnel rotates the cookie before the next page.
The peer verifies the new value and another HSTS upgrade. The shared
recipe checks eight loopback connections and all eight closes inside an isolated namespace. No browser or system credentials
are used.
