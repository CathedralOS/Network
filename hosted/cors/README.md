# Browser sharing checks for HTTPS

`network_hosted_cors` connects the [pure CORS policy](../../clients/cors)
to the Linux [HTTPS provider](../http) and [HTTP/3](../http3/). By default, a call performs at most one
credential-free OPTIONS exchange and one GET or PUT. Both use the same
authorized HTTPS URL, verified TLS and no automatic redirects. Only the
[explicit redirect profile](#follow-anonymous-get-redirects) can spend
additional URL grants.

Start at [browser.omg](browser.omg). Choose the entry point by who
owns the initiating origin and destination credentials.

| Caller | Entry | First decision |
| --- | --- | --- |
| Active page accepting decoded spans | [stream.get_from](stream.omg) or [quic_stream.get_from](quic_stream.omg) | Verify the direct route and [streaming limits](#streaming-anonymous-responses) |
| Same anonymous read repeated by one browser | `stream.get_with_permit` or `quic_stream.get_with_permit` | Revalidate every grant before [reusing a preflight](#reuse-one-preflight) |
| Streaming GET with exact redirect grants | [follow.get_from](follow.omg) or `follow.get_from_quic` | Authorize the [ordered HTTPS URLs](#follow-anonymous-get-redirects) |
| One anonymous stylesheet | [stylesheet.get_from](stylesheet.omg) or `stylesheet.get_from_quic` | Bind [one trusted digest](#cache-one-anonymous-stylesheet) to an exact URL and peer |
| One byte interval | [range.get_from](range.omg) or [range.get_from_quic](range.omg) | Bind the exact URL, [inclusive bounds and previous validator](#read-one-interval) |
| Explicit binary PUT | [put.put_to](put.omg) or [put.put_to_quic](put.omg) | Check both grants and the [upload limit](#send-one-binary-put) before any contact |
| Active HTTP/3 page | [quic.get_from](quic.omg) | Check the local address, pinned UDP destination and extended trust profile |
| Active HTTPS page | `get_from` | Check a pinned peer and [the browser profile](../navigation/browser.omg) before any contact |
| Trusted policy with a numeric peer | `get_to` | Validate the [destination](../http/pinning.omg) and an independent origin grant |
| Trusted policy using system resolution | `get` | Use the system destination with an independent origin grant |

All requests pass through the same [CORS plan](../../clients/cors/cors.omg).
For buffered calls that need a preflight, `options` verifies a credential-free preflight before
`exchange` sends a GET. The TCP provider uses [dispatch_to](../http/fetch.omg)
and the [buffered TLS session](../http/buffered.omg). The session releases
its handles on every outcome. `publish` and `filter` apply response rules
before copying any body bytes to application storage.

## Streaming anonymous responses

Use the streaming entries for a consumer that can act on a partial response.
Each call takes the active browser, an independently authorized `Grant`,
a `Request`, the following `Limits` and a mutable consumer. For HTTP/3
also supply the authorized local address after the grant. The browser
trust profile must match the selected transport.

* Set `Grant` from trusted policy. Bind the partition, initiating origin,
  distinct destination origin, exact path including query, numeric peer
  with port and authorization, OPTIONS permission and CA path.
* Supply the requested address and values for Accept, Accept-Language
  and X-Requested-With in `Request`. Use empty slices for omitted fields.
  IDNA and HSTS apply before comparing the target with the grant.
  Neither method carries credentials, follows redirects, uses a proxy or
  resolves the destination. Neither updates page cookies, HSTS or cache.
* Choose `max_encoded` and `max_decoded` independently from 1 to 16,777,216
  bytes per response. OPTIONS also has a 16,384-byte ceiling and must use
  identity coding. A required OPTIONS must complete before the GET.
  GET supports identity, gzip, zlib-wrapped deflate and Brotli.
* Set `header_ms`, `idle_ms` and `total_ms` from 1 to 300,000 milliseconds.
  Header waits are bounded per exchange and body waits per read. A single
  monotonic total budget covers OPTIONS, GET and callback time. Synchronous
  callbacks and local provider setup cannot be interrupted mid-call.

For example, the [shared test consumer](../../tests/cors/delivery.omg)
counts decoded bytes while checking that hidden fields never reach it.

```omega
let result: |browser|::Result = blocks? |stream|::get_from::<Observer, accept>(
    app, grant, request, limits, @mutable observer
);
```

The first callback receives status, filtered CRLF fields and an empty
body only after the final GET passes sharing checks. Later calls receive
the same status, empty fields and 1 to 2,048 decoded bytes. Copy borrowed
slices before returning. Content-Length describes the encoded body.
Returning false cancels immediately and prevents further callbacks.

Only `OK` confirms complete framing and content decoding. Treat delivered
prefixes as provisional. A bad trailer, limit, cancellation or timeout
can follow earlier delivery. On failure `length` counts bytes already
offered, including a refused span. Result status and fields are cleared.
Keep outcome codes private to the browser and report a generic network
error to content on failure.

A trusted EventSource adapter can use `events_from` with a browser-owned
resume identifier. Start at [cross_origin.open](../eventsource/cross_origin.omg)
to bind that identifier to the active profile and exact destination across
retries. Never accept a resume identifier from page input.

## Follow anonymous GET redirects

Use [follow.omg](follow.omg) for an active page that must read from
more than one preauthorized URL. First supply the ordinary stream grant
and request. Add one to five **additional** absolute canonical HTTPS
URLs to a fresh `follow.Routes` in the only permitted order. Each one
needs a trusted numeric peer, port and explicit OPTIONS choice. Check
every return value. Use only application configuration as grant input.
Never build this list from a response or document.

```omega
let added: bool8 = |follow|::add(@mutable routes, next_url, next_peer, true);
// Proceed only after every add succeeds.
let result: |sharing|::Result = blocks? |follow|::get_from::<Observer, accept>(
    app, grant, @routes, request, limits, @mutable observer
);
```

For QUIC call `follow.get_from_quic` and insert the fixed local address
after the routes. Every hop stays on the original transport. A short
chain can finish before spending every grant. Repeated URLs and the
initiating page origin are ineligible. A redirect must resolve to HTTPS
and match the next canonical URL including path and query. Plan for
ASCII Location values of 1 to 2,048 bytes. The driver rejects missing,
duplicate, credential-bearing or unauthorized targets.

The [shared checks](../../clients/cors/redirect.omg) accept 301, 302,
303, 307 and 308 after a successful CORS check on the actual GET.
A redirect on OPTIONS stops the request. Every URL receives the same
explicit Accept, Accept-Language and X-Requested-With values. Use only
values safe for every listed destination. Credentials, validators,
permit reuse, uploads, EventSource cursors and byte ranges are excluded.
The driver plans any preflight again for each URL. The Origin header
changes to null on the first change between remote origins and stays
null. Both OPTIONS and GET must pass the current origin check.

A single total deadline covers the chain. No redirect headers or body
bytes reach the callback. The driver cancels each redirect response at
its head, releases the transport, and checks the next grant. The final
response uses the same filtered metadata, decoding and cancellation
contract as an ordinary streamed GET. See the [three-protocol peer
checks](../../tests/cors/redirects.omg) and the [Fetch and Chromium
comparison](../../tests/cors/fetch/#redirect-decisions).

## Reuse one preflight

For repeated streamed GETs, keep a zero-initialized [permit.Cache](permit.omg)
beside the active browser. Give each profile its own cache. Treat both as
trusted in-memory state. Never accept a cache from a page or serialize it.
The existing `get_from` entries still perform every required OPTIONS.

```omega
mutable cache: |permit|::Cache;
let result: |browser|::Result = blocks? |stream|::get_with_permit::<Observer, accept>(
    app, grant, request, limits, @mutable cache, @mutable observer
);
```

Reuse that same mutable cache in later calls. For HTTP/3, insert the local
address after the grant and call `quic_stream.get_with_permit` instead.
Call `permit.revoke(@mutable cache)` when withdrawing authorization,
replacing a browser, rotating a trust file in place or changing owner.

Every call still requires the same live browser, partition, source origin,
approved numeric peer and grant ID, exact destination origin, normalized
path with query, OPTIONS permission and trust profile. IDNA and HSTS run
before lookup. A hit must match the browser origin generation, route and
local interface, method, credentials mode, unsafe header names and the
three author field values. This profile always omits credentials.

A hit skips only OPTIONS. Every GET has a new TLS exchange and must pass
its own sharing check before any callback. A successful OPTIONS and a
complete shared GET replace the single entry. Errors, cancellation and
reads that need no preflight clear it. The monotonic timer starts before
OPTIONS and never restarts on a hit. Max-Age defaults to five seconds
and is capped at two hours. Zero allows the current GET only.

## Revalidate an anonymous GET

Use [refresh](refresh.omg) when a caller keeps one decoded result, such
as a dashboard, and wants to ask whether it has changed. Start with a
zeroed `refresh.Entry` owned by that browser. Keep it private. Call
`refresh.revoke` when discarding the result, changing owner or rotating
trust in place. Never accept validator state from a page.

```omega
mutable entry: |refresh|::Entry;
let result: |browser|::Result = blocks? |refresh|::get_from::<Observer, accept>(
    app, grant, address, limits, @mutable entry, @mutable observer
);
```

Pass the same entry on the next call. For HTTP/3 use
`refresh.get_from_quic` with the local address after the grant. Both
require OPTIONS permission from the outset. Credentials are omitted.
The first GET sends no condition. After a complete shared 200,
`refresh.retained` reports whether the entry holds a strong ETag exposed
to the caller. Each subsequent conditional GET requires a fresh OPTIONS
allowing If-None-Match, even when the response has a long max-age.

Only reuse the caller's prior bytes on a **successful 304**. The sink
receives that response's filtered headers and no body. The server must
share it, expose the same strong ETag and preserve any supplied Vary
selectors. An unsolicited or inconsistent 304 fails before the sink
runs. A 200 supplies replacement bytes. Commit them only after the
operation succeeds. On cancellation, refusal or any other failure the
entry is empty. Discard the old result if a replacement cannot be used.

The entry binds the exact address including query, active origin and
generation, partition, trust file path, numeric grant and local interface.
Changing any of these refuses the conditional request before contact.
The author fields are fixed. Only Origin and Accept-Encoding may select
a variant. A weak or hidden ETag, Vary star, an unknown selector,
no-store, Set-Cookie or invalid cache metadata prevent retention. The
API stores no bytes and follows no redirects. Other stream grants have
no access to its validator.

### Revalidate after approved redirects

When the public URL redirects to a versioned resource, use
[refresh_redirects](refresh_redirects.omg) with a separate zeroed
`Entry` and the same ordered `follow.Routes` used for an ordinary GET.
Both `get_from` and `get_from_quic` take the routes after the initial
grant. All one to five granted destinations must share the initial API
origin. Grant OPTIONS on the **last** URL. The earlier URLs need only
an anonymous GET. Use `retained` and `revoke` as for a direct read.

```omega
let response: |browser|::Result = blocks? |refresh_redirects|::get_from::<Observer, accept>(
    app, grant, routes, address, limits, @mutable entry, @mutable observer
);
```

Every refresh repeats the complete chain under one total deadline.
Each intermediate response must pass sharing and point at the next
approved URL. An early 200, a skipped URL or any change of API origin
fails without publishing. Only the final resource may receive a fresh
OPTIONS and If-None-Match. A redirect from that resource fails too.
Intermediate tags are ignored. Changing a stored URL, peer grant or
OPTIONS permission refuses the operation before the first GET and
clears the entry. Revoke explicitly before changing routes.

## Cache one anonymous stylesheet

Use [stylesheet.omg](stylesheet.omg) when an application serves one
versioned CSS asset from a separate HTTPS origin. Set credentials to
`OMIT` on the active page. Authorize the canonical destination, path
including query, numeric peer and trust file in a `stream.Grant` with
`allow_options: false`. The requested address must equal the literal
concatenation of destination and path. Bind a trusted 32-byte SHA-256
pin independently of the document. Validate the complete list of links,
their destinations and any page-provided integrity declarations before
issuing a request.

```omega
mutable entry: |stylesheet|::Entry;
mutable body: [u8; 65536];
let request: |stylesheet|::Request = |stylesheet|::Request {
    address: address, pin: pin, reload: reload
};
let result: |stylesheet|::Result = blocks? |stylesheet|::get_from::<verify>(
    app, @grant, @request, limits, @mutable entry, @mutable body[..]
);
```

Use `get_from_quic` with the authorized local address after the grant
on HTTP/3. Both accept [stream limits](stream.omg) up to 65,536 encoded
and decoded bytes. Allocate at least `limits.max_decoded` output bytes.
The provider accepts only 200, exact Access-Control-Allow-Origin and
a single `text/css` field without parameters. It verifies TLS and fully
decodes the response before calling the trusted application checker
`verify(pin, decoded)`. Supply a cryptographic comparison using your
digest provider. Only use the leading `result.length` bytes on
`result.outcome == browser.OK`. On error the output is unchanged and
the cache entry is cleared.

Keep the entry private to one browser. It holds at most one body.
Every hit rechecks the active source, route, trust, partition, origin
generation, URL, pin and digest. Call `stylesheet.revoke` before
changing permissions or replacing a CA file in place. A fresh hit sets
`result.fresh`. Cache-Control must explicitly supply max-age. Age, Date
and transport time consume the 600-second maximum. Only Origin and
Accept-Encoding can select variants. Responses with Set-Cookie,
no-store, no-cache, unsupported Vary or invalid cache metadata get
one use. Reload or expiry sends a new unconditional GET. There are no
OPTIONS requests, validators or redirects.

### Browser comparison

Two independent Chromium 156.0.8078.79 runs with fresh profiles agreed
on 18 link variants. For each run, serve a page at two loopback HTTPS
ports and a stylesheet origin at a third. Set one host-only Secure cookie.
Visit the first page twice, then switch page ports. For each link, use
a distinct URL, max-age 600, Vary Origin and an exact sharing response.
Measure requests, Origin, Cookie and a CSS height change from 3 to 17
pixels. Use `crossorigin="anonymous"` and a valid SHA-256 pin by default.

| Change | Chromium | Unconditional profile |
| --- | --- | --- |
| Repeat, then change page port | Two GETs without cookies | New owner needs a new entry |
| Omit crossorigin and integrity | Sent the cookie | Unsupported |
| Missing sharing, wrong media type or incorrect pin | Did not apply | Refused |
| Gzip and pin the wire bytes | Did not apply | Compare only decoded bytes |
| Change integrity on a fresh hit | Did not apply, no new GET | Require the approved pin on every link |
| Vary * or no-store | Three GETs | Unconditional GET each time |
| Wildcard sharing or redirect | Applied | Refused |
| Stale, 304 without sharing metadata | Reused the shared 200 | Full GET required |

### Revalidate a pinned stylesheet

When the trusted owner authorizes OPTIONS for the same exact URL,
select `revalidate_from` or `revalidate_from_quic` in
[stylesheet.omg](stylesheet.omg). Set `grant.allow_options` to true.
Keep a separate entry per grant and revoke it when withdrawing either
the route or preflight permission. The unconditional entries continue
to require `allow_options: false`.

```omega
let result: |stylesheet|::Result = blocks? |stylesheet|::revalidate_from::<verify>(
    app, @grant, @request, limits, @mutable entry, @mutable body[..]
);
```

The initial GET needs no preflight. A later fresh read still checks
the digest. On reload or expiry, a retained strong, exposed ETag can
trigger a conditional request. The entry must match the original pin,
route, partition, origin generation, variant and trust. Recheck the
stored digest before sending any validator. After ten minutes of
staleness, start again with an unconditional GET.

* An explicit If-None-Match requires a new CORS preflight before each
  conditional GET. Both requests use the same total deadline. A refusal
  clears the candidate and ends the read.
* A 304 must authorize the exact source again and expose the identical
  strong ETag. It cannot add a body, change Vary selectors or supply
  conflicting media metadata. Verify the stored bytes before copying.
  Require explicit usable max-age in the new response for fresh reuse.
* A replacement 200 must still pass all sharing, type, size and digest
  checks. A private no-store response or unusable variant cannot retain
  the previous validator. Any failure revokes the entry. No failure
  serves a stale body or triggers a retry.

Two additional Chromium 156.0.8078.79 runs compared an anonymous link
with a caller-controlled conditional fetch on separate HTTPS ports.
Use an exact sharing response, exposed ETag, Vary Origin, max-age zero
and a valid integrity token. Load the link twice. In a separate path,
read the ETag with a credentials-omitted no-store fetch, then repeat
with If-None-Match. Record OPTIONS, GET, response status, exposed tag,
cookies and final CSS height.

| Second response | Chromium link | Explicit Chromium fetch | Conditional profile |
| --- | --- | --- | --- |
| Exact 304 | Applied | 304 with exposed tag | Verify and reuse |
| Missing sharing | Applied | Failed | Refuse |
| Wildcard origin | Applied | 304 | Refuse |
| Hidden or missing tag | Applied | 304 without readable tag | Refuse |
| Changed tag or conflicting media | Applied | 304 | Refuse |
| Preflight denies If-None-Match | No preflight | No second GET | No second GET |

All eight variants omitted cookies. The [local peers](../../tests/cors/styles.conf)
combine nginx conditional file service with controlled failures
across HTTP/1.1, HTTP/2 and HTTP/3. Their [transcripts](../../tests/cors/styles.txt)
also check validator removal on replacement.

## Read one interval

[range.omg](range.omg) requests a single closed byte range from one
authorized HTTPS URL. Its `Grant.target` is the same [streaming grant](#streaming-anonymous-responses).
Set `interval.first` and `interval.last` to the inclusive offsets approved
by the caller. The full requested span must fit both byte budgets.
The TCP and QUIC entries accept the same sink. Supply the granted local
address before the requested URL for QUIC.

For the first part set `if_range` to empty and `previous_size` to zero.
Set `require_tag` to true to require an exposed strong ETag for resuming.
This initial range needs no preflight. The request asks for identity coding
and omits credentials. The server must expose Content-Range under CORS.

```omega
let reply: |range|::Result = blocks? |range|::get_from::<Observer, accept>(
    app, grant, address, limits, @mutable observer
);
```

Only `reply.response.outcome == |browser|::OK` commits the bytes.
A successful `reply.part` holds the exact delivered length, complete
representation size in `total`, and the quoted strong ETag if exposed.
A server may trim the requested upper bound only at the actual end.
The [pure verifier](../../protocols/http/range.omg) refuses multipart,
coding changes, unknown sizes, inconsistent lengths and duplicate fields.
A truncated or overlong body can abort after an otherwise valid prefix.

To resume, retain the same authorized URL, peer, trust and partition.
Advance the first offset by the completed length. Stop at the authorized
end or the representation size. Require a nonempty exposed tag, set
`if_range` to exactly its quoted bytes and `previous_size` to the prior
total. Grant OPTIONS explicitly. The adapter verifies fresh permission
for If-Range before sending either field. A changed tag or total size,
even with an otherwise valid 206, blocks delivery.

A shared 200 returns `stream.RANGE_IGNORED` and a shared 416 returns
`stream.UNSATISFIED`. Other interval inconsistencies can return
`stream.BAD_RANGE`. Keep these diagnostics private. These responses
trigger no fallback, bytes or automatic retry. Invalidate a checkpoint
on cancellation, failure, a changed grant or loss of the active page.

## Send one binary PUT

Use the separate [PUT entry](put.omg) only for an independently
authorized write. The initiating page must be active. Both direct
transports verify the normalized target and profile trust before
contact, then verify the HTTPS identity at the pinned numeric peer.

Supply a `put.Grant` with a trusted `stream.Grant` target, explicit
`allow_put` and a `max_upload` of 1 to 65,536 bytes. The target must
also grant OPTIONS. Both grants apply to the same exact path and query.
The URL, payload and any earlier GET permit confer no write authority.

```omega
let result: |browser|::Result = blocks? |put|::put_to::<Observer, accept>(
    app, grant, address, bytes, limits, @mutable observer
);
```

For HTTP/3, call `put_to_quic` with the local interface address after
the grant. Keep the nonempty bytes borrowed for the call. Each call
requires a fresh, complete OPTIONS with request method PUT and header
name `content-type`. Only a successful preflight permits the upload.
The content type is fixed to `application/octet-stream`. Neither
exchange sends credentials or additional author fields.

The same [streaming limits](#streaming-anonymous-responses), decoded
response callbacks and sharing checks apply to the PUT response.
The operation does not follow redirects or replay writes. A 421
terminates delivery. After the PUT begins, a refusal, cancellation
or transport error can still mean the peer applied the write. Avoid
automatic retries on any of these outcomes.

## Anonymous reads from an active HTTPS page

Call `get_from` with the browser, pinned destination, active partition,
source origin grant, distinct destination origin grant, exact normalized
path and query grant, OPTIONS permission, requested address, three
request header values, CA path, timeout in seconds and output slice.
See [the application](../../tests/cors/pinned.omg) and [build grants](../../tests/cors/build.omg).

The trusted caller chooses the grants independently of page input.
The profile checks partition, revocation, source origin and trust path.
The requested URL uses browser IDNA and HSTS before the destination and
path comparison. Plaintext requires a live upgrade. Profiles with added
HTTP/3 roots are ineligible. Require a current numeric peer grant at
the destination port. There is no DNS or proxy fallback.

This entry always uses CORS with credentials omitted. It sends the active
HTTPS Origin and never selects source cookies, including eligible Domain
cookies for siblings on the same site. Neither response can update the
source jar, HSTS rules or cached bodies. Use the active browser's
[same-origin APIs](../navigation/) for same-origin requests.

## Anonymous reads on HTTP/3

Call [quic.get_from](quic.omg) with the active HTTP/3 session’s `app`,
an authorized local address, a granted destination candidate including
port, partition, source and destination origins, exact path with query,
OPTIONS permission, requested address, Accept, Accept-Language,
X-Requested-With, origin CA, timeout in **milliseconds** and output
slice. The trust file must match the active profile and extends the
provider roots. Enable only the services in the [QUIC profile](../../tests/cors/build.omg).
It needs no resolver.

The same [CORS rules](browser.omg) and [request field limits](../../protocols/http/request_fields.omg)
apply. The request uses a fresh direct connection for each method.
There are no credentials, Alt-Svc routing, redirects or retries. The
preflight and GET share the caller's time budget. OPTIONS requests
identity coding. A coded preflight cannot authorize a GET. The GET
accepts identity, gzip, zlib-wrapped deflate or Brotli. Sharing is
checked before decoding. Both the wire representation and decoded
body stay private until the response is accepted. Each is limited to
65,536 bytes. The caller can lower the decoded limit with a smaller
output slice. Fields such as Content-Length retain the authenticated
wire value. Use the result length for decoded bytes. The destination
cannot set cookies or HSTS in the initiating profile.

Run `make -f tests/cors/Makefile quic` with quiche, gzip, pigz,
brotli and a QUIC-enabled nginx. The [client](../../tests/cors/quic.omg) visits a source that sets
a Domain cookie and subdomain HSTS. A second numeric UDP destination
uses IDNA, a non-default port and an escaped query. The [peer log](../../tests/cors/quic.txt)
checks both authorities, method, Origin, author fields and cookie
isolation. Refusals include a certificate-name mismatch, a changed
trust file, revocation, duplicate response fields, redirects and
denied preflights, including a malformed allow-methods list on a GET. Exact-size decoded output, a compressed 65,537-byte
body, and truncated, trailing and stacked encodings exercise the
[shared decoder](../http/representation.omg). Direct typed requests
also check method grants, family mismatch and invalid field lengths
before contact. Socket traces check all 238 bindings and closes.

## Privileged caller

Pass `browser.get` the following trusted inputs in order.
For `get_to`, add a leading Destination. A pinned destination uses the
same explicit numeric endpoint for OPTIONS and GET. SNI, certificate
checks and HTTP authority retain the requested DNS name.

* The independent serialized HTTPS origin grant for GET and a separate
  boolean granting OPTIONS at that origin. Never derive either from
  content or the requested URL.
* Unchanged successful source and destination URL targets and the
  browser-computed CORS Context. The source is the initiating origin.
  Only trusted application policy may provide the context and grant.
* Values for Accept, Accept-Language and X-Requested-With. Empty values
  omit these fields. Each accepts up to 256 printable ASCII bytes without
  surrounding whitespace. These values are validated before any contact.
* A caller-selected Cookie field value, limited to 4,096 printable ASCII
  bytes. Pass an empty slice when absent. A nonempty cookie requires a
  credentialed plan. Select cookies for the destination in its own
  approved context before the call. Never forward source cookies. The caller
  owns cookie storage. This API does not process Set-Cookie effects.
* A trusted absolute CA bundle path or an empty slice for the system
  trust store, a timeout in seconds from 1 to 300 and a mutable body slice.

The authorized origin comparison is exact. System resolution permits
contact to addresses selected by the host. None of these calls enforces
a total wall-clock deadline. Apply independent
sandboxing and supervision when needed. Permissions include foreign
code execution, reading trust material and the network services used
by the HTTPS provider. Keep this interface out of untrusted script code.

## Buffered results

Only `OK` permits reading `status`, the first `length` body bytes and
`fields[..field_length]`. Fields form a CRLF section filtered by
response exposure rules. For `OPAQUE`, expose no status, fields or body
to the caller's script environment. Map all other outcomes to a network
error for script. The distinctions between REFUSED, PREFLIGHT_FAILED,
SHARING_FAILED, REDIRECT, TRANSPORT_FAILED and LIMIT are private
diagnostics for the browser.

The client never follows a 3xx response, including on OPTIONS. A failed
preflight stops before the GET. A denied or opaque response stays in
private scratch space and does not overwrite the caller's output. The
body limit is 65,536 decoded bytes, or 16,384 discarded bytes for
OPTIONS. Response fields must fit 8,192 bytes. Each required preflight
is performed anew. No browser permit store, redirects, cache reuse or
credential forwarding is implicit.

## Local TLS evidence

Run from the repository root with nginx, OpenSSL 3, glib-networking
libsoup 3, libidn2, libpsl, gzip, pigz, brotli and strace installed.

```sh
make -f tests/cors/Makefile trace
make -f tests/https/Makefile
```

The first target runs [the Omega client](../../tests/cors/main.omg)
against a temporary TLS nginx listener on 127.0.0.1 port 30570. Use
`NGINX_BIN=/absolute/path/to/nginx` to select a specific binary.
The [expected log](../../tests/cors/expected.txt) checks the complete
ordered request sequence, including no contact on five local refusals,
no GET after rejected or redirected OPTIONS, and cookies only on
authorized credentialed GETs. A successful credentialed preflight still
requires Allow-Credentials on the actual response. The client also checks duplicate origin headers,
exposure, redirects, body limits and opaque responses. The [pinned log](../../tests/cors/pinned.txt)
checks the names, exact authorized path and absence of source cookies on
127.0.0.2 port 30571 over HTTP/2. A separate destination cookie appears
only on the explicitly credentialed GET. The [streaming log](../../tests/cors/stream.txt)
covers each of HTTP/2, HTTP/1.1 on port 30573 and the separate QUIC run.
All three verify 131,091 decoded bytes for each coding, filtered fields,
denied preflights, hidden responses, malformed endings, separate byte and
time limits and cancellation after headers or the first body span.
The same fixtures exercise [cross-origin EventSource](../eventsource/#read-another-origin-from-an-active-page)
including withdrawal of permission before a retry can publish.
The [permit sequence](../../tests/cors/permits.omg) and
[peer log](../../tests/cors/permits.txt) check repeated reads, a changed
query, field, generation and peer grant, explicit revocation, zero and
elapsed lifetimes, oversized OPTIONS, and loss of sharing on a hit.
The [PUT fixture](../../tests/cors/put.omg) compares every preflight
and upload against [the expected methods and bytes](../../tests/cors/put.txt).
An nginx proxy buffers the body before replying through a local Unix
socket. It logs the full 65,536-byte case separately. The same transcript
covers a second identical write, missed permissions, a preflight redirect,
hidden responses, 307, 308, 421 and cancellation without replay.
The [interval suite](../../tests/cors/ranges.omg) checks real nginx
static-file selection and conditional restart, stale and changed tags,
changed representation size, 416, hidden fields and synthetic invalid
responses. [Expected requests](../../tests/cors/ranges.txt) include
the exact intervals, validators and credential omissions.
The [refresh sequence](../../tests/cors/refresh.omg) checks real nginx
conditional file reads and [69 requests](../../tests/cors/refresh.txt)
per protocol including replacement, stale grants, withheld sharing,
unsupported variants, cancelled reads and invalid 304 responses.
The [redirect cases](../../tests/cors/refresh_redirects.omg) include
two intermediate ETags, a suppressed early response, a skipped URL,
a changed grant, a cancelled validation and a forbidden origin change.
The [stylesheet checks](../../tests/cors/styles.omg) compare
[20 requests](../../tests/cors/styles.txt) per protocol. The fixture
compares the entire decoded stylesheet against a fixed expected body
and checks an unmodified output sentinel on failures.
The TCP trace checks 455 connections and closes, including a
certificate-name failure before OPTIONS. The second target exercises HTTP/1.1, HTTP/2 and concurrent provider behavior.
