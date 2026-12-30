# DNS over HTTPS

The Linux x86-64 stub uses [HTTPS streaming](../http/) for RFC 8484
POST requests. It passes complete DNS bodies to the existing [address
resolver](../../clients/dns/). No DNS query is handed to a system
resolver or sent to an alternate peer.

## Contract

Call `resolve(grant, origin, ca, name, kind, timeout_ms)`. The grant
is a trusted decision to disclose the question and any follow-up alias
names to this peer on `/dns-query`. Pass an independently supplied
canonical HTTPS origin including a nondefault port as needed. It must
equal the grant byte for byte and contain a numeric IPv4 or bracketed
IPv6 address. For example, the test uses `https://127.0.0.1:30680`.
The TLS certificate must cover that IP. Numeric resolver configuration
avoids another name lookup to bootstrap this connection. Supply an
absolute trusted PEM path, or the empty slice for system trust.

The requested name must be an ASCII hostname accepted by
[the DNS codec](../../protocols/dns/). Supply A or AAAA. The call blocks
with a shared monotonic budget of 1–300000 ms. Each exchange has at most
the remaining time. Setup and provider cleanup cannot be preempted. The
caller needs the [listed services](../../tests/doh/build.omg), including
the hosted clock and native transport. TLS authenticates the configured
resolver. It can observe and influence DNS results. This profile does
not validate DNSSEC or authorize connecting to returned addresses.

Inspect `result.outcome` first. Only OK publishes an answer. Then check
`answer.status` for DNS OK, NO_DATA or NXDOMAIN. The DNS client bounds
the result to eight addresses, handles at most eight alias hops and
rejects loops. A local matching ID starts at zero and increments for
each follow-up question. A new HTTPS exchange carries each question.
No plaintext retry, automatic redirect, proxy, cookies or TCP fallback
occurs. The returned TTL is zero. No answer is reusable across calls,
including positive or negative responses that might have HTTP Age.
The request sends Cache-Control no-store.

| Outcome | Interpretation |
| --- | --- |
| REFUSED | Local endpoint, grant, name, query type, timeout or request validation failed |
| TRANSPORT | TLS, connection, I/O, decoding or resource failure |
| TIMEOUT | The shared deadline expired |
| HTTP_STATUS | HTTP status other than 200 |
| MEDIA | Missing, repeated or unsupported Content-Type |
| INVALID_REPLY | Malformed, unmatched, truncated or unsupported DNS reply, loop or server error |

The last HTTPS outcome, status and version are diagnostic. The protocol
requires a single application/dns-message response type without parameters
and limits both encoded and decoded bodies to 65,535 bytes. Keep result
data and request logs private. The test fixture intentionally records
only synthetic names.

## Opt-in private answer reuse

For repeated lookups, call `resolve_cached` with a mutable
[DNS session](../../clients/dns/#authenticated-resolver-cache) and Scope
before the ordinary arguments. Include the pure DNS client as a direct
build dependency. See [the application](../../tests/doh/cached.omg).

Keep one session per active trust and site partition. Use a higher policy
epoch when the site, resolver, grant or trust contents change. Revoke the
old epoch on logout, revocation or policy rotation. Reauthorize the exact
resolver on every call and independently check every returned address
against the current contact policy before connecting.

A hit reports `cached`, zero attempts and the remaining TTL. Transport
diagnostics are zero on hits. The eight-entry store retains final DNS
answers only, keyed by name and query type, with covering SOA requirements
for negative answers. It never stores or replays an HTTP response.

The cached variant sends `Cache-Control: no-cache` on each POST to require
HTTP cache validation. It caps the DNS TTL at each exchange by HTTP
max-age or Expires when present, then deducts the corrected response age.
Absent explicit HTTP freshness, the DNS TTL remains the upper bound.
The response cannot populate a reusable entry when it disallows storage,
requires revalidation, has Vary, exceeds 8192 metadata bytes or has
malformed freshness fields. The default `resolve` keeps no-store and
never uses this session.

## Local verification

Run `make -f tests/doh/Makefile` with Debian 13 Unbound built with
nghttp2, nginx, OpenSSL, glib-networking with GnuTLS and libsoup 3.
Set UNBOUND and NGINX_BIN to absolute paths if needed. The optional
`trace` target requires strace. It checks that all 31 client
connections stayed on the designated loopback ports and that every
connected descriptor closed.

Unbound listens on 127.0.0.1 port 30680 with a static fixture zone and
a refusal policy at the root. Its exact log checks HTTP/2 requests for
both address families, an alias requiring a second question, a loop
and negative answers. Switching to system trust after the private CA
must send no question. nginx on ports 30681–30689 checks the POST
method and media headers and supplies a mismatched certificate, redirect,
HTTP failure, wrong or repeated media, wrong DNS ID, TC, oversized body
and stalled transfer. The fixture uses ephemeral local certificates.

The extended lab verifies cache hits and absence of extra resolver
questions, mixed-case lookup, type isolation, alias and negative TTLs,
expiry, grant and trust mismatches, revocation and an authorized epoch
change. nginx on ports 30750–30752 controls Age, max-age and no-store
while checking the explicit POST request policy.

## HTTPS service lookup

Call [discover.lookup](discover.omg) with the resolver grant, numeric
origin, CA file, a [service.Request](../../clients/dns/#one-https-service-offer)
and timeout in milliseconds. This uses one fresh no-store POST. Check
the transport outcome first, then inspect the selection. It neither
follows targets nor opens a connection to the advertised service.
