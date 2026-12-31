# TLS over a connected flow

Linux x86-64 host adapter for an authenticated request and its reply or
an ordered exchange with a dedicated MQTT broker or HTTP/2 service.
The [routed HTTPS service](../routed_https/) uses this after choosing
an approved socket. Ordinary applications should start with the service
that owns their protocol and grants.

[channel.omg](channel.omg) owns each private OpenSSL 3 context and session,
two memory BIOs and all temporary buffers. [provider.omg](provider.omg)
declares the foreign calls. A caller lends one fresh, nonblocking
ConnectedFlow exclusively through `exchange`, `mqtt` or `http2`, guarantees permission to
send the supplied bytes and closes the flow on **every** return. The
adapter has no name resolution or contact authority. It never redials.

## Inputs

- Use a canonical lowercase ASCII domain as the authenticated DNS name.
  It controls both SNI and certificate verification. A CA argument is
  either an absolute replacement PEM file path or empty for system roots.
  Protect provider configuration and trust files. The verifier requires
  TLS 1.2 or higher (TLS 1.3 for `http2`) and a matching DNS subject alternative name. It
  disables partial-label wildcards. Revocation and CT are outside scope.
- Use HTTP or DNS mode for exact ALPN `http/1.1` or `dot`. No request
  bytes are sent before verification and protocol agreement.
- Supply 1–4608 DNS or 1–8704 HTTP request bytes and a future deadline in
  milliseconds on the `channel.now()` clock. TLS wire traffic is limited
  to 512 KiB per direction except for the extended HTTP/2 entries
  below. The caller bounds framing and response data.
  The deadline cannot interrupt an in-progress native call or decoder.

## Decoder contract

A statically selected Omega machine of type `Receiver<State, Context>`
receives borrowed plaintext slices of up to 16 KiB each. It can observe
the clock and update protocol and application state. Authenticated
close_notify has an empty slice with `eof` true. A raw FIN is an I/O error.

Return MORE to wait for another slice, OK after framing a complete reply,
or CANCELLED, INVALID, LIMIT or TIMEOUT to abort. MORE at EOF is INVALID.
The driver flushes its local shutdown alert after OK and returns a terminal
status. Any result other than OK invalidates provisional decoder output.

Run the [routed HTTPS lab](../../tests/routed_https/) for the negotiated
HTTP profile and the [DoT lab](../../tests/dot/) for the DNS profile.
Both support independent peers and socket lifetime checks.

## Bidirectional exchanges

[Secure WebSockets over HTTP/2](../wss2/) use `http2`. This profile
requires TLS 1.3 and exactly `h2` via ALPN. The initial write is a
connection preface and SETTINGS. The [isolated lab](../../tests/wss2/)
checks single and concurrent tunnels and rejects legacy negotiation.
The [browser adapter](../wss_browser/http2/) uses `http2_interactive` to
borrow the active profile and its immutable request ticket across the
same driver. Only the selected protocol receiver gets these arguments.
This entry allows 32 MiB of encrypted traffic per direction for
renewable streams. The `http2` and `http2_profile` entries retain
the original 512 KiB ceiling.

The [routed GET adapter](../routed_https/http2.omg) selects
`http2_download` for a single response up to 16 MiB. It has the same
32 MiB wire limit, exact `h2` and TLS 1.3 requirements. Its callback
can observe the clock and has no local input or output grants.

[tunnel.http2](tunnel.omg) adds an outer TLS 1.3 session with
`http/1.1` on the same flow. Only a successful CONNECT approval
starts the inner session. Its SSL filter borrows the outer session.
Release the inner session first, then the outer session and its
socket-facing BIOs. Both layers share the deadline and 32 MiB per
direction. The [proxy caller](../routed_https/proxy.omg) owns the
CONNECT policy and always closes the borrowed flow.

[Broker sessions](../mqtt/) use the same handshake, memory BIOs, trust
policy, direction budgets and closure path. Only the `mqtt` entry point
offers the four-byte ALPN identifier `mqtt`. A dedicated MQTT broker may
omit ALPN. Never use this profile on an endpoint that requires ALPN for
protocol selection. HTTP and DNS continue to require an exact match.

MQTT starts with CONNECT. For both exchanges, after a complete write,
the driver calls the handler with an empty input and `eof=false`.
Nonempty input contains a plaintext read. The handler can request the
next read with MORE and zero output, queue 1–8704 bytes with MORE,
or end the session. OK flushes close_notify. EOF cannot request more
work. No handler receives a TLS handle, socket or filesystem access.

A statically selected HTTP/2 handler can also request `IDLE` with no
output while waiting for input. In that case a short idle wait returns
another empty non-EOF turn. This lets [trusted local bridges](../wss_browser/http2/)
poll without network traffic. The next handler result controls the next
wait. The absolute deadline still applies. Ordinary HTTP, DNS and MQTT
handlers keep their original grants and readiness behavior.

For full-method streaming HTTP/1.1 (`POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`,
`GET`) with arbitrary request and response bodies up to 32 MiB per direction,
use `http11_stream`. It negotiates exact ALPN `http/1.1` over TLS 1.2/1.3 and
invokes the `Conversation` callback after each written chunk so the caller can
stream request body chunks before reading the response.
