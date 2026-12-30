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

## Local verification

Run `make -f tests/doh/Makefile` with Debian 13 Unbound built with
nghttp2, nginx, OpenSSL, glib-networking with GnuTLS and libsoup 3.
Set UNBOUND and NGINX_BIN to absolute paths if needed. The optional
`trace` target requires strace. It checks that all seventeen client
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
