# Authorized HTTPS GET on Linux x86-64

This optional Omega package delegates HTTP/1.1, HTTP/2, HPACK, ALPN,
TLS and content decoding to libsoup 3 and GIO. It deliberately stays
outside the portable wire packages. Install libsoup 3.6, glib-networking,
the system CA bundle and glibc. Keep those libraries updated. Native
bindings and dynamically loaded GIO modules run with process privileges.
The caller trusts the host, environment, resolver and TLS implementation.
See [the application build](../../tests/https/build.omg) for the explicit
network, filesystem and foreign execution services.

Pass `get` the independently granted canonical HTTPS origin, the requested
canonical origin, an absolute path with optional query, a trusted CA file
path, an I/O timeout in seconds (1–300) and a mutable body slice.

- Use normalized ASCII origins including any non-default port and no trailing
  slash. This boundary checks exact equality and rejects syntax that could
  replace the authority. It expects the caller to parse and validate URLs.
  Never derive the grant or trust file from untrusted content. An origin
  grant does not restrict resolved IP ranges or protect against DNS rebinding.
- An empty trust path selects system trust. An absolute PEM bundle replaces
  system trust for the call. No certificate exception callback is installed.
  The host resolves names and connects directly. No proxy, cookie jar, client
  credentials or automatic redirects. Authorize each new origin separately.
- Only OK permits reading the first `length` body bytes. Treat all data as
  untrusted. On failure discard the entire buffer, which may contain a partial
  response. Check HTTP status and content type separately. A redirect is
  returned as a response. Location and Content-Type expose one value each,
  up to 2048 bytes. Do not use this API for duplicate-sensitive header policy.
- HTTP version values 0, 1 and 2 represent 1.0, 1.1 and 2. TLS version uses
  GTlsProtocolVersion. REFUSED is a local argument or grant error. FAILED
  includes connection and handshake failures. TRUST_FAILED indicates a
  trust-store or post-handshake check failed. LIMIT includes overflow
  after decoding. UNAVAILABLE indicates message or session creation failure.

One blocking session per GET, with a 16 KiB read window and an exact-fit EOF
probe. The timeout covers provider socket I/O, not total request duration.
This profile has no pool, cancellation, streaming consumer callback, browser
cache or CORS policy. Bound and supervise it externally for trusted fixture use.

## Independent peers

Run `make -f tests/https/Makefile` from the repository root with nghttpd
(nghttp2-server), OpenSSL 3 and gzip on PATH. The target creates a temporary
CA and two leaves, binds loopback ports 30443–30445 and removes the keys
and peers at exit. It checks HTTP/2 negotiation, expected HTML, exact
capacity and overflow, missing trust, wrong certificate name, grant mismatch,
invalid request target, a non-followed HTTP/1.1 redirect and gzip decoding.
