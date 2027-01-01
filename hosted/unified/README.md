# Unified first-party HTTPS client (no libsoup)

[client.omg](client.omg) provides a single, composable HTTPS client API over
Linux `x86_64` built directly from Network's own pure protocol state machines
and [hosted/tls_flow](../tls_flow/) (OpenSSL 3 + memory BIOs), with **zero
`libsoup-3.0`, `libglib-2.0`, `libgio-2.0`, or `libgobject-2.0` linkage**:

- **Grant & URL boundary**: `execute`, `request_http11`, `request_http2`,
  and `get_http2` validate the canonical HTTPS origin grant via
  [protocols/url](../../protocols/url/), explicit numeric endpoint grants
  and target port match via [clients/racing](../../clients/racing/), CA
  bundle path rules, HTTP method token syntax, extra-header framing (with
  RFC 9113 §8.2.2 forbidden header rejection for HTTP/2), and a shared
  monotonic deadline.
- **Dialer**: [hosted/racing](../racing/) races approved IPv4/IPv6 candidates
  and guarantees socket closure on every return path.
- **HTTP/1.1 (`request_http11`)**: Supports arbitrary methods (`GET`, `HEAD`,
  `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`), custom extra headers, and
  multi-chunk streaming uploads (up to 64 KiB) via `hosted/tls_flow::http11_stream`
  and pure [clients/http/streaming.omg](../../clients/http/streaming.omg) +
  [clients/http/server.omg](../../clients/http/server.omg) (handling `1xx`
  interim responses, `HEAD`/204/304 bodyless rules, fixed `Content-Length`,
  and `Transfer-Encoding: chunked`).
- **HTTP/2 (`request_http2`, `get_http2`)**: Drives pure
  [clients/http/http2](../../clients/http/http2/) over TLS 1.3 with exact
  ALPN `h2` via [hosted/tls_flow](../tls_flow/) for arbitrary methods
  (`GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE`, `OPTIONS`), custom
  headers, and flow-controlled multi-frame `DATA` streaming uploads (up to
  64 KiB).

Verify live against local `nginx` (including the ELF `ldd` zero-`libsoup`
assertion) with `make -f tests/native_https/Makefile check`.
