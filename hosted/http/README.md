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
  The direct GET resolves names on the host. No proxy, cookie jar, client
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

## Concurrent same-origin requests

`batch(grant, origin, trust_file, timeout_ms, jobs)` runs up to eight
independent GET requests on a fresh shared SoupSession. Supply one to eight
zeroed Job slots. Set each path prefix and size (1–4096 bytes), for example
`/style.css`. Use the same canonical origin and trust rules as for get.
The caller waits for the batch. The provider schedules sends and body reads
asynchronously and can multiplex requests on HTTP/2.

The batch status reports setup. Ignore all slots unless this is OK. Check
each response.outcome independently. Only OK makes the first response.length
decoded bytes in job.bytes available. LIMIT means the 64 KiB per-job body
or header budget was exceeded. A refused path does not fail sibling jobs.
Connection IDs are provider observations scoped to the session. They do
not identify origins. No cookies or cached entries cross batches.

A private GLib context owns dispatch. A common one-shot timer (1–300000 ms)
cancels outstanding operations via GCancellable. Jobs already completed
retain their results. Remaining completions drain before the session
is released and report CANCELLED. The timer starts after provider setup
and trust bundle loading. It depends on the event loop and host callbacks
making progress and cannot enforce a process-level deadline. Each pending
operation has one GLib queue holding at most one retained result. Callbacks
hold no borrowed Omega storage. Each body read requests at most 2048 bytes.

The HTTPS suite checks two successful HTTP/2 jobs on one connection, a
65537-byte overflow and an invalid path in one group. An independent
HTTP/1.1 peer stalls on a named pipe to test cancellation. A verbose
nghttpd run on Linux showed streams 1, 3 and 5 on one connection.

## Cookie and cache integration

`exchange` accepts the same first five inputs as get, then a selected
Cookie field value, a conditional validator, a boolean selecting
If-None-Match (true) or If-Modified-Since (false), a mutable Fields and a
mutable body. Empty inputs omit their respective fields. Supply printable
ASCII only, at most 4096 bytes for Cookie and 256 for the validator. Use
a trusted policy engine to select fresh values for each destination, site
and credentials mode, including after a redirect. Do not log the blocks.

On OK, fields.request and fields.response preserve individual field values
exposed by the provider, including separate Set-Cookie lines. Use fields
through count and bytes through length. Each field occupies
`[start..name_end]` and `[value_start..end]` (half-open) in a block of
CRLF-terminated lines. These are provider-normalized values, not the
original compressed HTTP/2 representation. The synchronous APIs enforce
64 fields per block, 16 KiB per block, 2048 bytes per name and 4096 per
value, in addition to the special Location and Content-Type limits.
On refusal or failure discard all fields and body bytes, including
previously written prefixes. Batch jobs have separate metadata limits.

## Typed cross-origin transport

`dispatch` is the low-level operation behind `exchange` and the
[hosted CORS client](../cors). Its Cross record adds fixed Origin,
Accept, Accept-Language and X-Requested-With fields to GET. A preflight
record selects OPTIONS, requires an Origin, supplies
Access-Control-Request-Method GET and optional preflight names, and
refuses cookies, validators and author fields. It cannot select any other
method. This is a trusted transport primitive. The CORS client enforces
the browser policy, origin derivation and independent OPTIONS permission.
Never expose dispatch directly to web content.

## Explicit HTTP CONNECT proxy

Use `fetch.proxy_get` for one HTTPS GET through an explicitly selected
HTTP proxy. The first four arguments are the independent proxy grant,
requested proxy origin, independent target grant and requested HTTPS
origin. Follow with the path, trust file, timeout and output buffer as
for `get`. Both grants must match their corresponding origins byte for
byte. Obtain them from trusted browser or service policy, never from
page content. Grant the proxy authority to open that destination tunnel
only if the caller permits disclosing the host and port to that proxy.

Both origins must be in [canonical form](../../protocols/url), including
a nondefault port and no path, credentials, query, fragment or trailing
slash. Use an HTTP IPv4 or bracketed IPv6 literal for the proxy. This
avoids implicit proxy-name resolution. Use the target's own HTTPS origin
for the URL and target certificate check. The proxy is responsible for
forwarding the CONNECT tunnel and resolving named destinations. Enforce
any destination-address restrictions at the proxy or network boundary.

The provider installs one explicit GSimpleProxyResolver with no bypass
list and checks the selected resolver before sending. There is no PAC,
ambient selection, direct retry, proxy authentication or automatic
redirect. The CONNECT exchange itself is plaintext. Inside the tunnel,
TLS authenticates the requested destination. REFUSED covers invalid or
ungranted choices. UNAVAILABLE includes failure to create the resolver.
Proxy refusals, transport errors and certificate failures can all surface
as FAILED when no stream is returned. Expose body data only for OK.
Direct, concurrent, CORS and navigation entry points remain direct.

### Local verification

Run `make -f tests/proxy/Makefile` with nginx, tinyproxy, OpenSSL 3,
libsoup 3 and GIO. The optional `trace` target also requires strace.
Use absolute `NGINX_BIN` and `TINYPROXY` overrides for other binary
locations.

The [fixture](../../tests/proxy/main.omg) permits tinyproxy on 127.0.0.1
port 30660 and keeps 30664 absent. Loopback nginx serves the destination
on 127.0.0.2 ports 30661–30663. A temporary CA signs one certificate for
the target and one for the proxy IP. The second cannot authenticate the
target. The test checks origin and proxy grants, malformed proxy choices,
denied CONNECT ports, missing proxy, unknown CA, wrong identity,
non-followed redirect and a tunneled GET. The logs agree on five CONNECT
requests and exactly two authorized HTTP requests reaching the origin.
The trace target checks that every client network connection, including
one attempt to the absent proxy, went only to a selected proxy endpoint.
