# Client opening handshake

For HTTP/2 extended CONNECT see [the pure RFC 8441 client](http2/).

This optional Linux x86-64 package joins HTTP/1.1, the strict transport
URL profile and the OpenSSL 3 provider from [Cryptography](https://github.com/CathedralOS/Cryptography/commit/29a81b9b08873f3cffd2b248bd214ca0c8f909b9159553acaca92db656656f07).
Check out Cryptography beside Network. Admit ForeignCodeExecution at each
dependency edge. The [wire codec](../../protocols/websocket/) stays portable.

1. Authorize a trusted endpoint and establish its transport separately.
   Use authenticated TLS for a secure WebSocket. Pass `request` the
   corresponding HTTP(S) URL for the upgrade and a fresh 16-byte random
   nonce from the OS. Never reuse an Opening. The library does no I/O
   and cannot bind a socket to the requested origin.
2. Fail on zero length. Send exactly the first `length` bytes. Keep
   the Opening unchanged. Call `verify` on the entire retained response
   prefix, extending it on SHORT. Enforce an input cap and a deadline.
   Set eof on actual transport closure.
3. On READY only, advance by `consumed` and feed any suffix directly to
   the message receiver. REFUSED ends the exchange. Do not follow
   redirects, use an unsolicited subprotocol or negotiate extensions.

This native client sends no cookies, Origin or credentials. It requires
101, a single websocket Upgrade, a Connection list containing Upgrade
and no close, and exactly one case-sensitive matching accept value.
The RFC challenge proves protocol participation only. It cannot
authenticate peers. Browser Origin and subprotocol policy are future work.

Run `make -f tests/websocket/Makefile` with websocketd on PATH. The
fixture checks RFC 6455, partial and malformed responses, duplicates,
unsolicited extensions, accept mismatches and trailing frame handoff.
It starts an independent websocketd echo service only on 127.0.0.1:19421,
sends masked fragmented text with an intervening ping, verifies pong and
echo, and exchanges close code 1000. The test limits reads to 13 bytes,
retains at most 4096 inbound bytes and uses an outer 12-second timeout.
