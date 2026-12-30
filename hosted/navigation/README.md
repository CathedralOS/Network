# Same-origin HTTPS navigation

Start at [session.omg](session.omg). `get` checks the partition and trust
path, `follow` checks the grant at every hop, and `load` chooses between
a cached body and a hosted HTTP exchange. On receipt,
[cookies.omg](cookies.omg) processes fields in order and invalidates
cached bodies when credentials change. [slots.omg](slots.omg) handles
lookup, revalidation and replacement. [model.omg](model.omg) describes
the state cleared by `revoke` and the page returned to the caller.

Use [a pinned page](#cache-one-pinned-page) for a private cache,
[a page pool](#browser-profile-for-pools) for connection reuse, or
[streaming requests](#authenticated-streaming-requests) for larger bodies.

## CONNECT proxy

For an approved CONNECT proxy, start at [proxy.pages](proxy.omg).
It takes a separate private Profile, credential mode, proxy grant,
requested proxy origin, partition, HTTPS origin grant, trust file,
total milliseconds and one to eight page slots. Use a numeric HTTP
proxy from trusted configuration. The proxy sees the destination name
and port, performs any origin DNS lookup and controls address selection.
See the [trust boundary](../http/#explicit-http-connect-proxy).

The first valid proxy binds that profile. Keep the profile private
and call only `proxy.pages`, `proxy.document` and `proxy.revoke` on it. Never pass
its contained browser to a direct transport. Start over after changing
proxy, partition, origin, login or trust. The [same ordered page
driver](browser.omg) checks the entire group and updates cookies and
HSTS between pages. A redirect or closed tunnel stops the sequence.
Inspect each result before use. There is no automatic redirect or
shared connection between independent calls.

For linked resources, use [proxy.document](proxy.omg) with the same
grants, one page slot, a discovery callback and up to eight child
slots. The callback sees the accepted document. It can cancel or
select a prefix of the slots. The browser checks every selected URL
before sending any child and prepares credentials from the updated
document profile. The tunnel carries those requests in order under
one deadline. A closed tunnel ends the operation. Require overall
success and check each returned resource before rendering.

Run `make -f tests/proxy/Makefile document` for the [discovery
fixture](../../tests/proxy/discovery.omg), including refusal of a
foreign final URL before sending the first child.
The [example](../../tests/proxy/pages.omg) checks a two-page visit
and refusal paths with tinyproxy and nginx.

Build the Linux x86-64 application in tests/navigation for a complete
caller. This optional service combines the IDNA, public suffix, cookie,
redirect and private cache policies with the hosted HTTPS provider.
Install libidn2, libpsl, libsoup 3.6, glib-networking, libbrotlidec.so.1
and system CA data.

Start with a zeroed Session. Keep it private to the calling principal,
top-level site, user profile, credentials and trust configuration. Serialize
access. Never import a session from a network source. Call `revoke(@mutable session)` between operations to
clear grants, cookies and cached representations and refuse further calls.
Use a new session after a login or trust change, even if the path did not
change. Revocation does not interrupt an active call or securely erase
old copies, caller buffers or provider memory. The state contains cookies, response bytes and request
fields. Do not log or share it.

Call `get` with the session, nonzero partition key, independently granted
canonical HTTPS origin, absolute URL, absolute trust bundle path (empty for
system trust), reload flag and caller-owned body slice. The provider reads
the host clock. A backward movement fails the call. Session, partition,
trust path and exact origin checks apply even on cache hits. Requests use
the same-site, same-origin credentials profile. Host DNS and native
libraries are trusted. The grant does not constrain the resolved IP range.

- Follow at most five 301, 302, 303, 307 or 308 redirects. Reparse each
  Location, remove fragments and check origin again before contact. Reject
  multiple Location or Content-Type values and redirects without Location
  before applying cookies or HSTS. A 304 must also pass cache revalidation
  before policy updates. Process individual Set-Cookie lines on valid
  redirects even when the target origin is forbidden. The jar holds 16 cookies.
- Only an OK outcome makes the first page.length output bytes available.
  Check HTTP status separately. The final target and media type are in the
  Page. The hit flag marks cache reuse. Validated marks reuse after a
  successful conditional 304 and reports effective status 200. Sent counts
  cookies selected for outgoing requests. Accepted and ignored count
  individual cookie updates. A failed call may already have updated cookies.
- Cache up to four complete responses of up to 64 KiB each. Skip reuse when credentials
  are sent and invalidate on a cookie mutation. For `Vary`, the
  only supported selector is `Accept-Encoding`. Combine all field
  lines and comma lists before checking the selector. A missing or
  empty field cannot match the [fixed preference](../../protocols/http/request_fields.omg).
  A wildcard, additional selector or changed selection on 304 prevents
  reuse. Never save the response that changed a cookie. Cache policy handles lifetime, validators and refreshed
  metadata. Look up the exact path and query within the pinned origin,
  including for conditional requests. Use free slots first and then evict
  the least recently used representation eligible for eviction. An uncacheable response does
  not evict unrelated pages. A non-304 replacement invalidates the old
  representation even if the replacement cannot be stored.
  Reject unrelated 304 responses and changed content types.
  Reload requests validation. There is no stale fallback or disk cache.
- Each hop uses a five-second provider I/O timeout. Supply an external
  operation deadline. This API fetches buffered HTML or resource bytes.
  Use `resources` for independent requests. There is no script access,
  cross-origin sharing or proxy. Rendering and integrity checks belong to the
  consumer.

Run `make -f tests/navigation/Makefile` with OpenSSL 3 and nghttpd on PATH.
The test creates disposable loopback TLS fixtures on 30545 and 30546.
It covers relative redirects, cross-origin refusal, loops, cookie path and
domain checks, a fresh cache hit, credential changes, trust and partition
mismatches and actual If-Modified-Since revalidation against HTTP/2 after
another fetch. It also checks LRU ordering, no-store bypass, output exhaustion,
cookie invalidation and revocation. Each session owns its fixed storage, so
reserve sufficient stack space when nesting calls or use caller-owned storage.


## Opt-in strict transport

Call `strict_get` with a mutable StrictProfile followed by the same
arguments as `get`. See the [loopback application](../../tests/strict/).
Use this entry point consistently when a profile requires policy tracking.
The existing `get`, `resources` and `pages` modes still require HTTPS
inputs and do not consult or update a StrictProfile.

- Start with a zeroed profile. Bind it to a private partition and trusted
  CA configuration. The first call passing the local profile checks pins
  both values even if its URL is refused. Serialize access. Never accept
  state, a grant or a CA selection from page content.
- Reuse the same profile across participating origins in the partition.
  Supply a separate Session and an independent canonical HTTPS grant per
  origin. The profile carries only transport rules and their metadata.
  The per-origin sessions own the cookies and cached bodies.
- [Transport checks](transport.omg) apply the [HSTS policy](../../clients/hsts/)
  to every normalized destination before origin authorization, cookie
  selection, cache lookup or contact. A matching active entry upgrades
  HTTP to HTTPS. Explicit nondefault ports are retained. Unknown HTTP
  destinations and restricted ports are refused. Redirects stay inside
  the original authorized origin after any upgrade. No plaintext fallback.
- The first Strict-Transport-Security field on a completed authenticated
  exchange can change policy, including on a redirect or 304. A cache
  hit cannot refresh policy. Public suffixes and literal hosts cannot
  install entries. Expiry uses UTC seconds and a clock rollback fails
  closed. A full table of 64 active entries keeps existing rules.
- The profile reports per-call counts in `upgrades`, `stored`, `removed`,
  `ignored` and `full`. An upgrade can still fail authorization. A later
  navigation failure does not undo a verified earlier update. Revoke
  the profile with `revoke_profile` and separately revoke each Session
  at a partition or trust change. No disk persistence or preload list.

Run `make -f tests/strict/Makefile` with nginx, OpenSSL and Debian's
libnss-wrapper. The fixture supplies DNS names through a process-local
hosts file on loopback port 30720. It never changes the system hosts
file. Use an absolute NSS_WRAPPER path if needed. The optional `trace`
target requires strace.

## Browser profile for pools

Use [browser.omg](browser.omg) to keep one active origin session and
the partition's HSTS profile together. Use this interface consistently
for both pages and resources. The application owns a zeroed Browser,
serializes calls and supplies the same trust bundle and nonzero
partition on every call. Treat the fields as private. In particular
do not reuse the embedded session through a less restrictive entry point.

```omega
mutable app: |browser|::Browser;
let mode: u8 = |browser|::SAME_ORIGIN;
let status: u8 = blocks? |browser|::pages(@mutable app, mode, route, partition, grant, ca, 5000, @mutable jobs[..]);
```

- Pass an explicit [destination](#choose-a-pool-endpoint), canonical
  HTTPS origin grant, timeout and slot budgets each time. Use
  `browser.resources` for subresources after binding an origin.
  The [DNSSEC adapter](../validated_navigation/) also offers `strict_visit`.
  For a single GET through a caller-approved resolver and TCP race winner
  use [routed browser navigation](../routed_browser/). Use a dedicated
  [HTTP/3 session](../http3_browser/) for providers with extended CA
  roots. Browser state cannot cross these trust models.
- [Text URL processing](../idna/browser.omg) applies IDNA and encodes
  UTF-8 path and query text. Then [HSTS](#opt-in-strict-transport)
  runs before the HTTPS grant check, including on Location. An HTTP
  spelling only works with an applicable unexpired upgrade rule.
  Redirects still require an explicit follow-up request and hop budget.
- `SAME_ORIGIN` permits selecting and storing cookies. `OMIT` sends
  none and ignores Set-Cookie without clearing stored cookies. Both modes
  update HSTS. Pooled pages and resources bypass cached bodies.
- Page lists preflight together. Each ordered request rechecks its
  original spelling before selecting cookies. For example a prior
  response can remove an HSTS rule and stop a later request in that pool.
  Resource groups use one pre-dispatch snapshot and apply updates in
  input order. Check the group and slot outcomes as described below.
- `leave_origin` clears the current session and retains the profile for
  separately authorized origins in that partition. `revoke` permanently
  disables both. Rotate the whole Browser on login, trust or partition
  changes. Neither operation interrupts an in-flight request.

The [pinned loopback example](../../tests/pinned_pool/strict.omg)
checks a Unicode subdomain against a parent rule, the canonical SNI,
request URI, cookie omission and deletion of a rule mid-sequence.

## Cache one pinned page

HTTP/1.1 and HTTP/2 use the API below. The [QUIC
adapter](../http3_browser/#cache-one-pinned-page) uses the same
lookup and response checks inside its own trust profile.

Use [browser.cached_page](browser.omg) for one buffered GET. Supply the
same profile and URL inputs as a pool, one numeric route and a Resource.
Use this mode when repeated visits can avoid a connection. Each miss
uses its own connection with a five-second provider I/O timeout. Bound
the whole operation separately.

```omega
let status: u8 = blocks? |browser|::cached_page(@mutable app, mode, route, partition, grant, ca, reload, @mutable job);
```

- Check both the return value and HTTP status before using the body.
  Only OK publishes bytes. A REDIRECT result gives the next authorized
  target. The caller grants each hop and limits the chain.
- The [cache](slots.omg) checks the credential mode and numeric route,
  including its grant identifier, before using a body or sending a
  validator. The original URL, HSTS, exact authority, partition and
  trust checks run first. A selected cookie bypasses reuse. Keep the
  same login and trust context for the lifetime of the browser.
- `job.max_encoded` bounds incoming representation bytes. A fresh hit
  reads no network bytes. `job.max_decoded` also bounds local copies.
  `job.version` identifies the version from the stored response on a
  fresh hit, or from the exchange otherwise. Connection ID stays zero.
- `job.page.hit` marks reuse. `job.page.validated` identifies a 304.
  A repeated Content-Type must match the stored value byte for byte.
  An inconsistent conditional response discards the candidate before
  the next visit. No cookie or HSTS changes from that response apply.
  A cacheable 200 replacement can be reused. The browser removes only
  its own matching condition before storing the request metadata.
  See [the nginx checks](../../tests/pinned_pool/cache.omg).

## Cache anonymous subresources

After loading a pinned page with omitted credentials, pass one to
eight same-origin jobs to [cached.resources](cached.omg). Each job
specifies a URL and separate encoded and decoded limits, as for
`cached_page`. Keep the profile, partition, grant, numeric destination
and trust file stable.

```omega
let status: u8 = blocks? |cached|::resources(
    @mutable app, route, partition, grant, ca, 5000, reload, @mutable sheets[..count]
);
```

An enclosing authorization can use `resources_until` with an absolute
deadline in Linux monotonic milliseconds after the timeout argument.
Each slot uses the earlier deadline. For signed addresses, use the
[validated group](../validated_navigation/README.md#load-cached-resources-for-that-page)
to require a fresh match and clear partial results on failure.

- Validate the entire list before cache access or contact. Each read
  checks its target and route again. Reload applies to every child.
  The four private slots include the document. A larger working set
  may evict earlier entries.
- Before each read, protect slots whose normalized paths and queries
  occur later in this authorized group. A new response uses a free
  slot or replaces the least recently used unprotected entry. When all
  four slots are needed later, return the body without storing it.
  For example, an activity page can insert a new sheet before four
  cached dashboard sheets and still reuse all four on the same visit.
- Protection affects eviction only. A cookie change, rejected 304
  or replacement still invalidates prior entries. Each read checks its
  own credentials, route, expiry and byte limits. Release all four
  flags after each read, including on errors. The largest group
  checks 28 later URLs across its eight requests, each against at
  most four slots. It keeps the same four 64 KiB body buffers.
- Reads run in order. A fresh hit makes no contact. A miss or conditional
  GET uses a separate connection. Prefer [concurrent discovery](#discover-resources-while-the-page-connection-is-open)
  for one visit or many cold requests. The [HTTP/3 API](../http3_browser/#cache-anonymous-subresources)
  shares this policy with a separate trust context.
- Only use the group on OK. The first redirect, non-200 effective
  status or failure stops the group. Earlier entries may already have
  updated the cache and HSTS policy. Check media type and content
  integrity on every use, including fresh hits.
- The 1 to 300,000 ms budget starts before preflight. Each request
  gets up to five seconds or the remaining time. Check expiry before
  and after each read. GIO uses a socket inactivity timeout rounded up
  to whole seconds. A running call can outlast its budget, so bound
  the entire worker separately. Expiry discards the group result and
  prevents the next request.

### Share a connection between cache misses

For one to eight same-origin resources inside a direct pinned page,
use [cache_pool.resources](cache_pool.omg). The selected credential
mode must match the active page. An all-fresh list opens no socket.

```omega
let outcome: u8 = blocks? |cache_pool|::resources(
    @mutable app, |browser|::OMIT, route, partition, grant, ca,
    5000, reload, @mutable sheets[..count]
);
```

A single 1–5000 ms budget covers preflight, cache lookups and exchanges.
The first miss opens a private HTTP/1.1 or HTTP/2 session. Each later
miss can reuse its connection, even with intervening local hits. A
server close can require another connection to the same peer. Requests
stay in document order, so cookie changes take effect before the next
lookup. A fresh local body has connection ID zero. Compare IDs only
within one group.

The pool closes before return, including after a timeout. The provider
can cancel a stalled response. Native setup and synchronous policy code
can outlast the budget. A failed group is unusable, though completed
reads can update cache and profile state.

[The HTTP/2 comparison](../../tests/pinned_pool/cache.omg) repeats the
same 23 requests covering cold loads, revalidation, eviction and sign-in
changes. They used 23 separate connections with `cached` and 13 with
`cache_pool`, including non-pooled sign-in calls. The
[IPv6 HTTP/1.1 test](../../tests/pinned_pool/conditions.omg) also checks
a local hit between an ETag validation and a Last-Modified replacement,
plus a stalled response and an unsent sibling.

Use `cache_pool.resources_until` with an additional absolute deadline
in Linux monotonic milliseconds immediately after the timeout argument.
It bounds preflight and every stream in the group. For a signed address,
use the [validated group](../validated_navigation/README.md#load-cached-resources-for-that-page)
to verify the address and erase all partial results on failure.

## Private same-origin subresources

After a direct pinned page with `SAME_ORIGIN`, supply its credential mode
before the route. The [HTTP/3 entry](../http3_browser/#private-same-origin-subresources)
uses the same policy. The anonymous `resources` and `resources_until`
entries still require an active `OMIT` profile.

```omega
let status: u8 = blocks? |cached|::resources_with_credentials(
    @mutable app, |browser|::SAME_ORIGIN, route, partition, grant, ca,
    5000, reload, @mutable sheets[..count]
);
```

* The mode must match the active browser. A mismatched mode or partition
  refuses the group before contact. A new page can choose a different
  mode, but cached bodies and validators cannot follow it across modes.
* Select cookies separately for each read. A cookie on `/account` can
  accompany `/account/theme.css`. That GET bypasses the cache, sends no
  validator and stores no response. A public `/assets/main.css` outside
  the cookie path can still be cached. `Vary: Cookie` prevents storage.
* Any accepted cookie change clears all slots before the next read.
  A later refusal does not roll back earlier cookie updates. Start a new
  browser for a different account or trust context. Keep the whole group
  private until every slot and its content checks pass.

### Comparison with Chromium

Chromium 156.0.8078.79 gave identical results in two runs with six
successive top-level documents and two more with the same documents
inside a frame. Use one fresh browser context per run and one numeric
loopback HTTPS origin. Set a Secure, HttpOnly, SameSite=Strict cookie
at `/account` on visit one, change it on visit three and delete it on
visit five. Each no-store document links the same seven stylesheets.
Encode the selected identity as a distinct CSS height and strong ETag.
Record each rendered height, Cookie and If-None-Match.

| Stylesheet | Chromium in this test | Private group |
| --- | --- | --- |
| Outside the cookie path, max-age 600 | One GET | Re-read after each mutation |
| Outside the cookie path, max-age 0 | Validated on every repeat | Validate only while the slot survives |
| Inside the path, private with max-age 600, with and without Vary Cookie | Kept the initial height across all six visits | Read each signed-in request and invalidate on logout |
| Inside the path, private with max-age 0, with and without Vary Cookie | Sent the prior validator after rotation and deletion | No validator from a cookie-bearing response |
| Inside the path, no-store | Six unconditional GETs | Six unconditional GETs |

The independent [HTTP/2](../../tests/pinned_pool/cache.omg) and
[HTTP/3](../../tests/http3_browser/cache.omg) peers reject stale
validators. Both exercise cookie rotation and deletion between two
requests in the same group, followed by credential mode changes.

## Navigate between approved origins

This TCP profile and the [HTTP/3 profile](../http3_browser/README.md#navigate-between-approved-origins)
share [origin selection](origins.omg). Each profile keeps its own grants.
The caller chooses the transport before any request.

Start with an empty [sites.Profile](sites.omg) owned by one trusted
caller. Call `sites.add` once per canonical HTTPS origin with its pinned
numeric route. Check every return value before use. Duplicate origins,
system resolution and a ninth entry fail. The first GET seals the list.

```omega
let status: u8 = blocks? |sites|::get(@mutable profile, partition, ca, reload, @mutable job);
```

Use the page limits and cache flags above. The original URL must be HTTPS.
Up to five redirects can follow. After HSTS processing, each destination
must match a granted HTTPS origin including port. Switching origins drops
the previous page cache. The trust path, partition and HSTS rules stay
bound. Requests omit credentials, ignore Set-Cookie and accept no caller
headers. No grant extends to unlisted subdomains or embedded resources.

On OK, read `job.address[..job.size]` for the canonical final URL and
`job.page.hops` for the redirect count. Check HTTP status separately.
On failure ignore job contents and supply a fresh URL on retry. Call
`sites.revoke` to retire the profile. See the [dual-stack example](../../tests/pinned_pool/changes.omg).

### Discover resources after an approved redirect

Use `sites.load` for an uncached document and a dependent group.
Use a fresh profile and the same grant setup as for `sites.get`.

```omega
let status: u8 = blocks? |sites|::load::<Discovery, Links>(
    @mutable profile, partition, ca, @mutable pages[..], @mutable plan, @mutable children[..]
);
```

Provide exactly one page slot and space for zero to eight resources.
The [discovery callback](../../tests/pinned_pool/documents.omg) receives
the final page and its origin once. Return Cancel to stop, or Ready with
the number of children. Resolve each URL against the final page. Every
child must have that origin. Another entry in the top-level grant cannot
authorize a child. An invalid tail stops the whole group before dispatch.

Each redirect closes its pool. Discovery and the child requests share
the final pool and its five-second deadline. The underlying HTTP service
may open additional connections. Check the aggregate status, every slot
outcome, HTTP status, MIME type and any required integrity before using
the bytes. On failure, discard all buffers. The document length clears.

## Authenticated streaming requests

For [QUIC transfers](../http3_browser/#binary-transfers), use the HTTP/3
adapter with its own extended-root profile. Both adapters share the
authorization and response commit logic here. The low-level extended-root
entry points require exclusive access from a trusted transport and an
authenticated, complete response before committing state.

Use [stream.omg](stream.omg) with the same private Browser for same-site,
same-origin GET, POST and PUT. Each call has one fresh HTTPS connection,
with optional numeric pinning. Supply the granted method and the exact
normalized path and query independently of the URL. The profile applies
IDNA, percent encoding, HSTS, trust and partition checks before selecting
cookies. Keep endpoint grants and body approval private to the application.
In particular a write needs approval of its contents as well as its URL.

```omega
let result: |stream|::Result = blocks? |stream|::send::<State, Sink>(
    @mutable app, |browser|::SAME_ORIGIN, route, partition, grant,
    |http|::POST, "/send", address, ca, @options, "{}", @mutable state
);
```

- `send` uses the [HTTP Transfer](../http/#streaming-a-response)
  deadlines and byte budgets. GET takes media zero and no body. POST
  and PUT accept BINARY, TEXT or JSON up to 65536 bytes. For larger
  writes use `upload` with a [producer](../http/streaming/source.omg),
  a mutable input state and a positive length up to 256 MiB.
- The HTTP Origin on writes comes from the authorized HTTPS origin.
  SAME_ORIGIN selects cookies using the normalized URL. OMIT suppresses
  both outgoing cookies and storage. No credential fields, Location or
  raw response headers reach the consumer.
- The first consumer call has empty bytes, a 2xx status and Content-Type
  when present. Check that metadata before accepting content. Further
  calls supply borrowed decoded spans. Returning false cancels delivery.
  Duplicate Content-Type or Location, redirects and non-2xx responses
  stop the operation before any consumer callback. No automatic follow,
  retry or replay is permitted.
- Check both `result.outcome` (navigation) and `result.transport` (HTTP).
  INVALID with a 3xx status can prompt a new policy decision. Delivery is
  incremental. A later failure can leave the application with partial
  bytes, and a write may have reached the peer. Only a completed 2xx
  response commits Set-Cookie and HSTS changes. Writes invalidate cached
  representations before submission. Streams never populate the cache.

Use `transfer` for a trusted static adapter that needs to publish each
span or read a bounded input window while the request is live. Supply
`Generate<Input>` and `Publish<State>` machines and the same grants and
transfer budgets. A bodyless GET uses length zero and never invokes the
generator. A POST or PUT needs its own grant and an exact positive length
up to 256 MiB. The generator receives the next offset and a window of at
most 8 KiB. Return the byte count written, or zero to cancel. The
publisher sees only a 2xx status, Content-Type and the borrowed decoded
span, with an empty span for the head. Return false to cancel.

Use `transfer_monitored::<Input, State, Reader, Check, Sink>` when a
caller must withdraw an operation even while the peer is silent. Keep
the cancellation signal in `Input`, including for a bodyless GET.
`Check` implements `Active<Input>` and returns false to stop. The
transport checks on the calling thread before submission and between
operations, scheduling a 20 ms wakeup while awaiting the response.
This interval does not guarantee a deadline. Cancellation leaves the
profile usable but cannot undo published bytes or an upload.

The static callbacks run synchronously and cannot be preempted. Limit
their work and any wait independently. Grant any required standard
input or output explicitly on the navigation and HTTP dependency paths
as well as to the callback implementation. The pure `Consumer` and
`Producer` interfaces still require `reaches none`. The transport never
retains an application pointer or retries an operation on callback failure.

See the [nginx application](../../tests/browser_stream/main.omg) for
a complete consumer, 128 KiB gzip response, IDNA and HSTS upgrade, JSON
POST and WebDAV PUT. `make -f tests/browser_stream/Makefile trace`
checks thirteen expected requests including a single cookie-bearing POST on
421 and refusal of a 307 replay. It also verifies that cancellation and
invalid metadata cannot replace a cookie or remove HSTS. An application
with a standard output grant writes a transcript of the upload offsets
and downloaded bytes, checked against the file stored by nginx.

## Request more pages after a response

Use [browser.serve](browser.omg) for a trusted caller which decides what
to load next while the connection is still available. Pass the same
credentials, destination, partition, origin grant and trust path as
`browser.pages`. Allocate one to eight reusable Resource slots. Fill
the first `initial` slots. Set a total page budget between `initial`
and 1024 and a single timeout of 1 to 300000 ms.

[The refill callback](../../tests/pool/main.omg) receives application
state, the full slot array, the number just completed and the unspent
page budget. Inspect only the completed prefix. Validate status, media
and body length before use. Copy out anything needed after refilling.
The rest of the slots can still contain earlier data.

- Return `Finish` to release the transport or `Cancel` to report STOPPED.
- To continue, initialize the first `count` slots with new URLs and
  limits, then return `Submit`. Every group gets a fresh admission check
  before its first GET. Cookie selection happens again at each GET.
  A refused group, timeout or redirect ends the call without a refill.
  Earlier cookie and HSTS changes persist.
- Bound the callback's own I/O. Its elapsed time counts against the
  deadline. The provider checks the clock on return and cannot interrupt
  a blocked application. The callback has no access to the profile,
  provider handle or trust store through this interface.

The [nginx fixture](../../tests/pool/) checks reuse across 1024 separate
submissions on a single HTTP/2 connection. A server may close earlier.
A pool ends with the call. This API has no implicit cross-origin reuse.

## Ordered pages

Use `pages` for a known sequence of top-level GETs on one canonical
HTTPS origin. Pass a fresh or existing Session, partition, origin grant,
trust path, total timeout and one to eight [Resource slots](model.omg).
Fill each address, size and independent byte limits as for
[resources](#independent-same-origin-resources). See the [application
and grants](../../tests/pool/). This entry point needs ClockObservation.

The service authorizes the entire sequence before network contact and
pins a fresh session to the chosen partition, origin and trust path.
[Ordered processing](ordered.omg) selects cookies immediately before
each request and applies the response before selecting the next cookies.
Use a single identity and trust configuration for the entire sequence.
Do not schedule a login, logout or trust change inside it. A completed
response can set cookies. Its cache effects follow the resource profile
below. For ordinary conditional requests use `get`.

One [transport pool](../http/#ordered-transport-pool) serves the sequence.
A later `pages` call reuses the session's cookies and starts another pool.
There is no cross-origin coalescing or shared transport between tenants.
The server can force reconnection. Connection IDs are local to one call.
The provider deadline spans setup and all exchanges after policy checks.
Revocation applies between calls.

- OK means every exchange completed. Check each HTTP status and media
  type, and verify any required integrity before using the body.
- STOPPED means the controller interrupted the sequence. Redirects always
  stop. A REDIRECT slot reports the resolved same-origin target and a
  REFUSED slot signals an unauthorized destination. Consider the next
  target separately. No later page was sent.
- REFUSED, LIMIT, TIMEOUT and FAILED report policy, resource, deadline
  and transport failure. On any non-OK aggregate result, discard body
  buffers. Session updates already applied remain in effect.

Run `make -f tests/pool/Makefile` with nginx 1.26 and OpenSSL.
The fixture verifies connection reuse, ordered cookies, isolation,
deadline and stop behavior on loopback ports 30713–30715. The optional
`trace` target uses strace to verify connection and close counts.

## Discover resources while the page connection is open

Use [document.load](document.omg) when the URLs depend on the response.
Pass one document slot and up to eight child slots. The trusted
[discovery callback](../http/dependent.omg) sees the verified origin
and a borrowed document. Check the status, MIME type and content before
populating child addresses and limits. Return `Ready` with the populated
prefix length (zero is valid) or `Cancel` to stop. The callback may
allocate pages via `OsPageMemory`. It has no transport handle.

A redirect or failed page ends the call before discovery. The page's
cookie and HSTS changes already apply during discovery. Every child
must pass policy before the first one goes on the wire. They share the
resulting cookie snapshot and may finish out of order. The provider can
reuse the page connection or open more connections to the approved peer.
The total deadline covers both stages and is checked after the callback.
Bound the parser's work because the timer cannot interrupt it.

Only consume bodies on aggregate OK. Also check each child outcome and
status before rendering. STOPPED covers both a redirect and cancellation.
Inspect the document outcome for REDIRECT. Discard unused slots even if
they still contain bytes from a previous call. See the [nginx test](../../tests/pool/main.omg)
for a working callback and [build permissions](../../tests/pool/build.omg).

## Choose a pool endpoint

For local DNSSEC validation before starting a pinned pool use
[the optional validating adapter](../validated_navigation/).

Use `pages_to` or `resources_to` with an additional first argument
of type [pinning.Destination](../http/pinning.omg). The remaining
arguments and result handling are identical to `pages` and `resources`.
For example, after a trusted application authorizes a canonical
origin and one numeric endpoint at the same port it can construct

```omega
let route: |pinning|::Destination = |pinning|::Destination::Pinned { endpoint: endpoint };
let result: u8 = blocks? |nav|::pages_to(route, @mutable session, partition, grant, ca, 5000, @mutable jobs[..]);
```

Import the HTTP pinning module and declare the pure racing package
as a dependency when building the endpoint. See the [working application](../../tests/pinned_pool/main.omg)
and its [build graph](../../tests/pinned_pool/build.omg).

Every full list is checked before contact. Pinning covers one pool.
Every later call needs its own explicit selection. Continue supplying
the chosen route when loading linked resources or following a permitted
redirect. The older entry points still use system resolution. A Session
stores origin, trust and partition state across calls, with no retained
endpoint or native pool. Never derive a grant solely from a DNS answer.
The [transport contract](../http/#pin-a-pool-to-one-numeric-peer)
describes identity checks, scope and provider requirements.

Run `make -f tests/pinned_pool/Makefile trace` with nginx, OpenSSL,
strace and both loopback families on ports 30771–30773. The fixture
checks HTTP/2 and HTTP/1.1 reuse, Host, SNI, credential changes,
ambient proxy exclusion, a certificate for the address alone, an
untrusted CA and rejection of a cross-origin redirect. The paired-origin
cases also check delivery on the final connection, child refusal, trust
and partition changes, cancellation and redirect exhaustion. The trace
requires 98 TCP contacts and matching closes.

## Independent same-origin resources

After a successful `get`, verify the document and select up to eight
resources. Resolve relative URLs against the final page and authorize
their use. Pass absolute addresses to `resources`. See the [runnable
stylesheet example](../../tests/resources/main.omg). The application
owns document parsing, integrity checks and the order of attachment.

1. Reuse the same private session, partition, origin grant and trust
   path. Supply a shared provider deadline from 1 to 300000 ms.
2. Pass a mutable slice of one to eight Resource slots. Fill the first
   `size` bytes of each address with an absolute HTTPS URL (1–4363 bytes).
   Supply `max_encoded` (0–67108864 bytes) and `max_decoded` (0–65536
   bytes) per slot. Zero allows only an empty representation at that stage.
3. Ignore every slot unless the group status is OK. For each successful
   `page.outcome`, check `page.status`, media type and any integrity pin
   before using `bytes[..page.length]`. Slots stay in input order.
   A failed call can leave earlier output in caller storage.

[Shared policy](policy.omg) checks the partition, revocation, exact
origin and trust configuration. [Group handling](group.omg) validates
the entire list before contact. It selects each cookie field before
starting the batch, with a same-site subresource context.
Every request in the group sees the same pre-batch cookie state.
Successful exchanges apply Set-Cookie in input order, including on
redirects. Cookies selected by an earlier group affect later pages.
A cookie mutation invalidates cached bodies. Resource requests bypass
cache lookup and storage, and receiving a response invalidates the
matching cached path and query.

A fresh HTTPS session serves one group. HTTP/2 can multiplex requests
on one connection. The per-slot `version` and `connection` report the
provider observations. A connection ID only has meaning inside one
group. Completion, decoding failures and byte limits are independent.
The shared deadline cancels outstanding work. Setup, cookie processing
and caller work need their own outer deadline. Reserve stack space for
the session, caller slots and the internal batch (about 800 KiB for
requests and policies alone).

### Redirect example

The group never follows a redirect automatically. An authorized
same-origin Location yields REDIRECT and a resolved `page.target`,
with no body. An invalid or cross-origin destination yields REFUSED.
Do not resubmit it. The [follow function](../../tests/resources/main.omg)
checks a five-hop budget, compares the new origin to the trusted grant,
copies the resolved path and query after that grant and resubmits one
slot with its original byte limits. Each round needs its own deadline.
For a whole navigation budget, compute the remaining time before each
round.

Run `make -f tests/resources/Makefile` with nginx 1.26, OpenSSL and
brotli. Two loopback listeners on ports 30710 and 30711 check shared
HTTP/2 connections, request paths, path-scoped cookies, ordering across
pages, independent failures and absence of contact on policy refusals.

## Scheduled resources

[scheduled.resources](scheduled.omg) uses the strict Browser profile
and a single snapshot of credentials, with independent cancellation
and deadlines for one to eight same-origin GETs. First bind a Browser
to the origin through `browser.pages`. Supply fresh grants on every
call. Keep the Browser and jobs private while the group is running.

```omega
let budgets: [u32; 2] = [500, 3000];
let result: u8 = blocks? |scheduled|::resources::<State, Listener>(
    @mutable app, |browser|::SAME_ORIGIN, route, partition, grant, ca,
    3000, @budgets[..], @mutable jobs[..], @mutable state
);
```

Implement the [HTTP observer](../http/#scheduling-individual-get-requests).
Returning false on READY prevents submission. Returning false on ACTIVE
stops only that request. An observer FINISHED event reports the HTTP
transport outcome, before browser policy applies. Wait for the group
to return OK and check each `page.outcome`. STOPPED indicates a declined
job or cancellation including a 421 refusal. TIMEOUT marks expiry.
Neither outcome publishes partial bytes or commits cookies or HSTS.
Successful siblings apply their metadata in input order.

Run `make -f tests/scheduled/Makefile trace` for the
[nginx HTTP/2 example](../../tests/scheduled/main.omg). It cancels
a response after its first bytes, expires a second, declines a third
before contact and isolates a 421. The remaining responses complete on
the same connection. A final independent GET checks that the cancelled
responses could neither overwrite the cookie nor remove the HSTS rule.

## Trusted provider integration

[provider.omg](provider.omg) is a transport boundary for application
integrators. Prefer the browser entry points above. The provider owns
a fresh zeroed Exchange, the Browser and one Resource exclusively for
the full operation. The Exchange contains selected cookie bytes. Never
accept one from a peer or return it to page code.

- Call `begin` once before resolving. A provider that extends its
  built-in root set must instead use `begin_extended` with an explicit
  CA file and its own dedicated Browser. On OK use only the prepared origin,
  path and cookie field with the authorized, authenticated HTTPS peer.
- Call `head` once with the provider-validated final
  [metadata block](../../protocols/http/metadata.omg). Preserve separate
  Set-Cookie fields. Exclude trailers and pseudo-fields. Enforce both
  request budgets while staging the body in the job buffer.
- Discard the exchange on any failure. Only a complete authenticated
  result can set the job response status, version, length and OK outcome
  and call `complete` once. The original grant, trust file and slot must
  remain unchanged. Never synthesize an OK result or import untrusted
  state. Completion checks singleton fields and redirect metadata
  before updating HSTS and cookies. These jobs never request revalidation
  and reject unsolicited 304 responses.

### Keep a document and its children on one pinned connection

Use [cache_pool.serve](cache_pool.omg) for an ordered, same-origin visit
with an active browser profile. Provide the first document in slot zero,
one to eight writable slots, a page budget of 1–1024 and a 1–30000 ms
wall-time budget measured with the monotonic clock. The
[callback](cache_scope.omg) receives the completed count and remaining
document budget. Inspect or consume the completed slots before replacing
them. Return one of the following decisions.

- `Children { count }` supplies one group of 1–8 resources after a document.
  The group inherits its document's reload policy.
- `Document { reload }` starts the next page in slot zero.
- `Finish` releases the connection. `Cancel` stops with STOPPED.

The same callback works with [HTTP/3](../http3_browser/cache_pool.omg).
All decisions retain the original numeric route, trust, profile and
credentials mode. Every stage has at most five seconds, including
all network reads in a child group. Callback waits consume the overall
budget. A blocking callback must provide its own interruption mechanism.
An expired decision cannot initiate more work. Any denial or transport
failure ends the scope. Previously completed responses and cookie
updates remain in the browser profile. See the
[nginx trace test](../../tests/pinned_pool/journey.omg) for conditional
requests interleaved with fresh hits and an expired callback.
