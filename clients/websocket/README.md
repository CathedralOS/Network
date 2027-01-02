# Pure-Omega WebSocket client opening handshake

For HTTP/2 extended CONNECT see [the pure RFC 8441 client](http2/).

`network_ws_client` is a pure, portable Omega (`reaches none`) package with
zero `ForeignCodeExecution` and zero OpenSSL dependencies. It combines HTTP/1.1,
the strict transport URL profile, and a fixed 60-byte RFC 6455 opening challenge
([`challenge.omg`](challenge.omg), strictly scoped to RFC 6455 §4.2.2 protocol
participation — not a cryptographic authenticator).

1. Authorize a trusted endpoint and establish its transport separately.
   Use authenticated TLS for a secure WebSocket (for example
   [`hosted/native_wss`](../../hosted/native_wss/)). Pass `request` (or
   `request_with` for explicit `Origin` and optional single case-sensitive
   `Sec-WebSocket-Protocol`) the corresponding HTTP(S) URL for the upgrade
   and a fresh 16-byte random nonce. Never reuse an `Opening`.
2. Fail on zero length. Send exactly the first `length` bytes. Keep the
   `Opening` unchanged. Call `verify` on the entire retained response prefix,
   extending it on `SHORT`. Enforce an input cap and a deadline. Set `eof` on
   actual transport closure.
3. On `READY` only, advance by `consumed` (`<= prefix.length`) and feed any
   suffix directly to the message receiver. `REFUSED` ends the exchange. Do
   not follow redirects, accept an unsolicited or mismatched subprotocol, or
   negotiate extensions.

Run `omega build --compare-tests --build-dir build/ws_client clients/websocket/build.omg`
for pure Native+Psi unit verification (RFC 6455 §1.3 official vector, `Origin` +
`Sec-WebSocket-Protocol` negotiation, and refusal vectors), or
`make -f tests/native_wss/Makefile trace` for full pure-Omega static WSS over
TLS 1.3 peer verification.
