# TLS over a connected flow

Linux x86-64 host adapter for one authenticated request and its reply.
The [routed HTTPS service](../routed_https/) uses this after choosing
an approved socket. Ordinary applications should start with the service
that owns their protocol and grants.

[channel.omg](channel.omg) owns each private OpenSSL 3 context and session,
two memory BIOs and all temporary buffers. [provider.omg](provider.omg)
declares the foreign calls. A caller lends one fresh, nonblocking
ConnectedFlow exclusively through `exchange`, guarantees permission to
send the supplied bytes and closes the flow on **every** return. The
adapter has no name resolution or contact authority. It never redials.

## Inputs

- Use a canonical lowercase ASCII domain as the authenticated DNS name.
  It controls both SNI and certificate verification. A CA argument is
  either an absolute replacement PEM file path or empty for system roots.
  Protect provider configuration and trust files. The verifier requires
  TLS 1.2 or higher and a matching DNS subject alternative name. It
  disables partial-label wildcards. Revocation and CT are outside scope.
- Use HTTP or DNS mode for exact ALPN `http/1.1` or `dot`. No request
  bytes are sent before verification and protocol agreement.
- Supply 1–4608 DNS or 1–8704 HTTP request bytes and a future deadline in
  milliseconds on the `channel.now()` clock. TLS wire traffic is limited
  to 512 KiB per direction. The caller bounds framing and response data.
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
