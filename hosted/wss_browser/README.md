# WebSocket upgrades in an HTTPS browser profile

For anonymous RFC 8441 sessions see [WebSocket over HTTP/2](http2/).

Use [run_to](session.omg) when a trusted application has an active
[HTTPS profile](../navigation/browser.omg), an explicit numeric peer
and an exact canonical WSS URL grant. See [the browser test](../../tests/wss_browser/main.omg)
and its [build graph](../../tests/wss_browser/build.omg).

Pass the browser by exclusive mutable reference, the credential mode
(`SAME_ORIGIN` or `OMIT`), its nonzero partition, the authorized
[endpoint](../../clients/racing/), the grant, the requested address, the
same CA path, a deadline in milliseconds, and handler state. Reuse a
[WSS handler](../wss/session.omg) with `run_to::<State, Handler::step>`.
The result has the ordinary WSS outcome, close code and message counts.

For example, after an HTTPS visit to `https://xn--bcher-kva.fixture.test:30787`
that set HSTS, an application may grant
`wss://xn--bcher-kva.fixture.test:30787/socket?q=caf%C3%A9` and pass
`ws://Bücher.fixture.test:30787/socket?q=café` as the requested address.
The application must choose the grant and peer independently of untrusted
content. Grant the complete normalized path and query, including a slash
on an empty path.

## Interactive applications

Use `interactive_to::<State, Bridge::step>` with the same arguments
when a trusted application must forward messages to a local channel.
Implement [Interactive](../wss/session.omg) with bounded, nonblocking
I/O. Supply StandardInput, StandardOutput and ForeignCodeExecution on
the WSS dependency edges as needed. A short write must cancel the
exchange before another frame can be delivered. The [test bridge](../../tests/wss_browser/main.omg)
checks an echoed message on standard output. An application using a
pure `Handler` can keep the narrower grants.

Both paths verify the same exact grant before contact, commit upgrade
policy before OPEN and use one event loop. The caller owns the browser
exclusively until the socket closes. Do not queue a navigation and wait
for it from inside that callback.

## Before contact

- Accept absolute WS or WSS text up to 4361 bytes without fragments.
  Normalize the HTTP equivalent using the navigation IDNA, path and query
  rules. A WS address requires a live HSTS upgrade. No plaintext is sent.
- Require an active HTTPS origin in the same partition with the same
  replacement or system roots. A profile using additional HTTP/3 roots
  is incompatible. The authority and port must match even for a sibling
  sharing a certificate, registrable domain, numeric address or cookie.
  Revocation or leaving the active origin prevents further upgrades.
- The authorized peer must be unscoped IPv4 or IPv6 at the origin port
  with a nonzero grant. The WSS provider checks the canonical URL again
  and retains the DNS name for SNI, certificate verification, Host and
  the corresponding HTTPS Origin. No ambient proxy, DNS fallback,
  authentication retry or redirect following is enabled.

## Policy and handler lifetime

[Upgrade policy](../navigation/upgrade.omg) selects same-site, same-origin
subresource cookies. This profile assumes the trusted caller represents
the active first-party origin. It cannot represent a cross-site iframe.
`SAME_ORIGIN` includes matching Secure and HttpOnly cookies on the wire.
`OMIT` sends none and ignores Set-Cookie. Both modes apply HSTS.

After TLS verification and a successful 101 handshake, the provider
collects at most 64 fields and 16384 serialized bytes. Names are limited
to 2048 bytes and values to 4096 bytes. These are application retention
limits after libsoup parsing. An oversized head or ambiguous singleton
field prevents OPEN and policy updates. Successful upgrades process
Set-Cookie in order and invalidate cached bodies on mutation. The
handler sees events and message bytes only. Cancellation after OPEN
leaves accepted policy changes in effect. Keep browser state private,
including the cookie jar, and use [the ordinary session limits](../wss/).

Run `make -f tests/wss_browser/Makefile trace` with nginx, websocketd,
OpenSSL, libsoup 3, glib-networking, libidn2, libpsl and strace on Linux
x86-64. The [peer log](../../tests/wss_browser/expected.txt) checks
credentials, Origin, SNI, path and order. Twenty numeric connections close,
including one certificate-name failure before any request. Four anonymous
upgrades also check the [subprotocol contract](../wss/#require-a-subprotocol).
Seven more exercise [compression negotiation](../wss/#require-isolated-compression)
on dedicated anonymous sessions. Refused origins, grants, revoked profiles and disallowed WS URLs make no contact.
