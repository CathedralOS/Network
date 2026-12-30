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
The peer verifies the new value and another HSTS upgrade.
The credentialed tunnel also exchanges 512 numbered, 4096-byte binary
messages. Both sides check every byte of the 2 MiB echo. Node advertises
1024 bytes of stream credit, checks split delivery and sends a text
message during the first partial send. This exercises connection and
stream updates, mask preservation and the crossed-message queue.

Two final anonymous peers set the stream window to zero before opening.
Neither may receive client DATA or trigger a delivery callback after
Opened. One sends a single message and waits for the client deadline.
The other sends two messages and must hit the one-message queue bound.
The recipe checks fifteen loopback connections and all fifteen closes inside an
isolated namespace. No browser or system credentials are used.

Five extended CONNECT attempts require `chat.v2`. A missing selection,
case mismatch or unsolicited compression refuses the opening before
delivery. Anonymous and credentialed sockets then echo successfully
with the exact token. The final GET retains the expected cookie.
Empty tokens, comma lists and unknown credential modes add no contact.
