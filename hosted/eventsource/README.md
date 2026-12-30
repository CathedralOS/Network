# EventSource over verified HTTPS

[session.omg](session.omg) drives the pure [EventSource controller](../../clients/eventsource/)
and [event stream decoder](../../protocols/sse/) through the hosted
[streaming HTTP client](../http/). The service requires the same Linux
libraries as that client plus libidn2. See the [application](../../tests/eventsource/main.omg)
and [build grants](../../tests/eventsource/build.omg).

Choose the entry point by who owns credentials.

| Event | First decision | Follow through |
| --- | --- | --- |
| Subscribe without cookies | [session.open or open_to](session.omg) validates the independent origin and destination | [Scheduler](../../clients/eventsource/schedule.omg) and [event decoder](../../protocols/sse/stream.omg) |
| Read another origin from a page | [cross_origin.open](cross_origin.omg) binds a direct TCP or QUIC grant with credentials omitted | [Streaming CORS checks](../cors/#streaming-anonymous-responses) on every connection |
| Subscribe without cookies over HTTP/3 | [quic.open_anonymous](quic.omg) binds the canonical URL, local address and peer | [quic.publish_anonymous](quic.omg) uses an independent cursor without borrowing a page |
| Subscribe from an active HTTP/3 page | [quic.open](quic.omg) binds a page, local address and peer | [quic.publish](quic.omg) rechecks each attempt and drives the [streaming decoder](../http/streaming/reader.omg) |
| Subscribe from an active HTTPS page over TCP | [browser.open](browser.omg) checks the active profile and numeric route | [Shared cookie and HSTS policy](../navigation/upgrade.omg) |
| A retry is due | [browser.step](browser.omg) or [session.step_to](session.omg) checks the grants before claiming a connection | [HTTP dispatch](../http/fetch.omg) and [stream lifetime](../http/streaming/exchange.omg) |
| The listener declines an event | [session.consume](session.omg) cancels the scheduler | [HTTP cleanup](../http/streaming/transfer.omg) runs before the step returns |

## Subscribe without cookies

1. Start with a private zeroed Subscription and a nonzero partition.
   Supply an independently granted canonical HTTPS origin, full URL,
   CA path, retry Policy and exclusive deadline on the
   `events.now()` monotonic millisecond clock. An empty CA path selects
   system trust. Keep the trust source and native provider configuration
   fixed. A private bundle replaces system roots.
2. Call `open` once. This checks the origin and prepares the text URL
   using browser IDNA and percent encoding. It opens no sockets. The
   profile never follows Location, shares cookies, attaches ambient
   credentials or sends an event ID to another URL. It uses system
   resolution. For a numeric grant, use `open_to` and `step_to` below.
3. Implement `Listener<State>.event` in Omega with `reaches none`.
   The callback receives your mutable State and a complete borrowed
   event, including its type and last committed id. Copy needed spans
   before returning. Returning false cancels the subscription before
   another event, even if both arrived in one decoded chunk.
4. When the subscription is due, call `step::<State, Listener>` with
   the subscription, application state, partition, grant, CA path
   and per-attempt Limits. A changed grant, partition or CA path
   invalidates a waiting subscription. Do not expose subscription
   fields or trust choices to untrusted content.

Each step starts at most one synchronous connection attempt. It never
sleeps for a retry. Schedule it on a worker if blocking the caller is
unacceptable. The header, idle and total limits are 1–300000 ms each.
The operation deadline also caps the total. Supply separate encoded and
decoded byte budgets, up to 64 MiB and 256 MiB respectively. Callbacks
and native calls must themselves be bounded. A timeout cannot preempt
them.

## Publish during a live response

Use `session.publish` with the arguments of `step_to`, or
`browser.publish` with those of `browser.step`. Pass a static machine
matching [Publisher](session.omg). It receives a complete borrowed event
as soon as the blank line arrives, even if the HTTP peer keeps the
connection open. Copy or write the bytes before returning. Return false
to cancel immediately. The event has already been counted.

The compiler checks the selected machine's service requirements through
both the HTTP and EventSource dependencies. The [example](../../tests/eventsource/main.omg)
publishes three bytes to standard output and cancels before the second
event in the same response. Its [build plan](../../tests/eventsource/build.omg)
grants StandardOutput. Keep ordinary listeners pure with `step` or
`step_to`. A publisher must bound its work and handle a stalled reader,
since the transport cannot interrupt an application callback.

## Delivery and retry

A GET requests text/event-stream and no-cache. The Last-Event-ID field
is absent on the first request and after a reset. The service sends
UTF-8 IDs only when they can be represented exactly. The decoder handles
identity, gzip, Brotli and deflate through the transport. It never
delivers application events before certificate, status and content-type
checks pass.

- WAITING reports a monotonic `due` timestamp. An early call returns
  without consuming an attempt. Only clean EOF and idle or total
  timeouts after authenticated stream acceptance schedule a retry.
  A partial event cannot advance the resume ID.
- CLOSED follows a 204 response. CANCELLED means the listener stopped
  delivery or the caller invoked `cancel` between attempts.
- FAILED reports the [controller reason](../../clients/eventsource/schedule.omg).
  Authentication failure, disallowed redirects, malformed content, limits and
  exhausted attempts are terminal. Use a fresh subscription for a new
  trust decision. Never log subscription state or event IDs.

`attempted` marks a claimed attempt. `status` and `transport` expose
the HTTP outcome when available. A listener rejection, a 204 or invalid
response metadata can stop transport reads with CANCELLED. Check the
subscription phase first. `delivered` counts callback invocations during
this step. Streaming is incremental. A later transfer error does not
undo events the application already observed.

## Numeric destination and redirect approval

`open_to` takes two extra leading arguments. Supply a
[Destination](../http/pinning.omg) and a redirect budget from zero to
five. Use a private copy of the authorized endpoint and nonzero grant
identifier. The HTTPS origin remains the TLS identity and HTTP authority.
`step_to` requires the same Destination as its first argument on every
attempt. Changing the address, grant ID, scope, port or resolution mode
fails the operation. No system lookup or fallback is allowed for a pin.

A nonzero redirect budget enables an explicit decision between attempts.
A 301, 302, 303, 307 or 308 with a single Location can return REDIRECT.
The target must be a different path or query on the same canonical HTTPS
origin. Check `subscription.pending.path[..path_length]` against an
independent path policy. Cancel to decline. For example, a caller
authorized for exactly one alternative could use the following sequence,
as shown in the [runnable test](../../tests/eventsource/routed.omg).

```omega
let ready: bool8 = |events|::open_to(route, 1, @mutable sub, partition, grant, address, ca, policy, deadline);
let first: |events|::Result = blocks? |events|::step_to::<App, Sink>(route, @mutable sub, @mutable app, partition, grant, ca, limits);
// Only when first.phase == |control|::REDIRECT
let accepted: bool8 = |events|::accept_redirect(route, @mutable sub, partition, grant, ca, "/accepted?part=1");
```

A mismatched approval terminates the operation. Successful approval
discards the old resume ID, retry hint and partial parser state, while
retaining the absolute deadline and spent attempts. The accepted path
becomes the URL for later retries. Only a fresh `step_to` can contact
it. The offer and approval never open connections or deliver events.

## Subscribe from an active browser

See [the application](../../tests/eventsource/browser.omg) for one
complete subscription. Keep the browser and subscription private to
the same caller. Supply a fresh partition for a new profile and avoid
copying or resetting profile state. The listener receives only an event.
Keep long connections on a worker because each step holds exclusive
profile access until it returns.

1. Start with an active [HTTPS origin](../navigation/browser.omg) and a
   zeroed `browser.Subscription`. Call `browser.open` with the profile,
   subscription, numeric Pinned destination, redirect budget, credential
   mode, partition, canonical HTTPS origin grant, requested URL, matching
   trust path, retry policy and exclusive deadline. This schedules a
   subscription without contact. HTTP input needs a live HSTS upgrade.
   The profile must use system or replacement roots.
2. Call `browser.step` with the profile, subscription, destination, same
   credential mode, partition, origin grant, independently authorized
   normalized path and query, CA path, per-attempt limits and listener
   state. Repeat this before every retry, including after a redirect.
   A fresh check of the original URL applies HSTS again. Leaving and
   returning to the origin invalidates an older subscription, even at the
   same URL. Changing credentials, trust, route or partition also prevents
   another connection.
3. A REDIRECT requires explicit `browser.accept_redirect` and a new path
   grant. Only same-origin HTTPS redirects qualify. Approval clears the
   resume ID. Cancel between attempts using `session.cancel` on the
   subscription's channel.

`SAME_ORIGIN` selects same-site subresource cookies on each attempt.
`OMIT` sends and stores none. Both modes honor HSTS. Commit policy on
clean 200 EOF that schedules a retry, a verified 204 or a valid redirect
offer. Cancellation, timeouts, malformed fields, cross-origin redirects
and rejected responses discard staged policy. Previously delivered
events remain observed. Relative lifetimes start conservatively at request
preparation so a long stream cannot extend a cookie or HSTS lifetime.
The profile represents a first-party context only.

## Subscribe independently over HTTP/3

Use [quic.Anonymous](quic.omg) when a feed should keep running while
the caller navigates or reads a different feed. Keep one private, zeroed
subscription per feed. No page visit is needed.

```omega
mutable feed: |quic|::Anonymous;
let accepted: bool8 = |quic|::open_anonymous(
    @mutable feed, peer, source, partition, origin, address, ca, policy, deadline_ms
);
```

Provide an exact canonical HTTPS URL including its path and query, a
nonzero numeric destination grant, an explicit local IP in the same
family, a nonzero partition and an absolute CA path. A rejected opening
does not modify the subscription. A successful opening fixes every one
of those choices. When an attempt is due, repeat the original grants and
the exact path including the query.

```omega
let result: |events|::Result = blocks? |quic|::publish_anonymous::<State, record>(
    @mutable feed, peer, source, partition, origin, path, ca, limits, @mutable state
);
```

Each attempt opens one direct QUIC connection. The request carries no
cookies. Neither Set-Cookie nor HSTS updates a page or later attempt.
Redirects fail. A complete record can update Last-Event-ID for this feed
only. A listener returning false cancels further delivery. Between
attempts call `session.cancel` on `feed.channel`. A blocked read remains
subject to header, idle and total deadlines. An owner requiring immediate
cancellation while idle can run the feed in a dedicated worker and stop it.
See the [dual-stack example](../../tests/http3/events/anonymous.omg).

## Subscribe from an HTTP/3 page

Call [quic.open](quic.omg) with the active HTTP/3 browser, the original
numeric peer grant and local IP, a canonical origin, the event URL, trust
file and retry limits. Keep the subscription private. Pass the same
authority and exact canonical path to `quic.publish` on each scheduler
wake. Exclusive browser access lasts through the final callback and
provider cleanup. A page change, revocation, different TLS trust model
or change of route invalidates the grant. Each attempt uses one direct
HTTP/3 GET. Redirects fail. There is no DNS lookup, Alt-Svc, implicit
TCP fallback, shared connection or replay to a new origin.

The [HTTP/3 client](../http3/fetch.omg) constructs the event request with
`Accept: text/event-stream`, `Cache-Control: no-cache` and a validated
nonempty `Last-Event-ID` on resume. Encoded and decoded limits are independently bounded
at 16 MiB each. The initial header budget includes the handshake. The browser selects a new cookie
header before each credentialed request. The shared response validator
runs before the listener sees decoded bytes. A complete 200 and the
authenticated 204 stop can update the profile. A listener refusal, idle
timeout or invalid response cannot commit its cookies. An idle interruption
after an accepted head can schedule another attempt with the latest
committed ID. A header timeout ends this subscription.

See the [consumer](../../tests/http3/events/main.omg) and its
[independent HTTP/3 peer](../../tests/http3/events/peer.py). On isolated
loopbacks with the [HTTP/3 dependencies](../http3/) and aioquic, run
`make -f tests/http3/events/Makefile`. The optional `trace` target checks
28 UDP binds and closes across both families, the destination port
and the absence of TCP connects.

## Read another origin from an active page

Use [cross_origin.omg](cross_origin.omg) with the browser that loaded
the initiating page. Keep its subscription and callback state private
to the browser. The [shared peer application](../../tests/cors/events.omg)
uses the same listener for HTTP/1.1, HTTP/2 and HTTP/3.

1. Put one zeroed `Subscription` in the application record. Provide a
   selector that borrows this same field on every call. The trusted
   listener can update its own state but must preserve the subscription.
   Copy event fields before returning if they need to outlive the call.
2. Call `open` with the active browser, subscription, independent
   [CORS grant](../cors/stream.omg), local interface, requested URL,
   retry policy and exclusive monotonic deadline in milliseconds.
   Use the empty interface for TCP or an explicit local address for
   QUIC. The grant fixes the source and destination origins, partition,
   exact normalized path with query, numeric peer including authorization
   and target port, and trust file. Set `allow_options` to false. This
   GET has no author fields requiring preflight.
3. When due, call `publish` for TCP. For HTTP/3 call `publish_quic`
   with the same local address. Supply the current authorization each
   time, including after a disconnect. Each operation uses one fresh
   connection and the [streaming budgets](../cors/#streaming-anonymous-responses).
   There is no DNS, proxy, redirect or alternate-transport fallback.

```omega
let result: |session|::Result = blocks? |events|::publish::<Observer, select, accept>(
    app, observer, grant, limits
);
```

The request carries Origin, Accept text/event-stream and Cache-Control
no-cache. A retry also carries the last committed event ID when present.
A partial record at EOF cannot advance it. Replacing the numeric grant,
changing path or trust, or leaving and returning to the initiating
origin invalidates the subscription. The server must authorize sharing
again on every response, including a terminal 204. Neither transport
selects cookies or applies Set-Cookie, HSTS or cache effects.

Only a shared 200 with exactly one valid event-stream Content-Type
can deliver events. A listener returning false cancels immediately.
Use `session.cancel` on the subscription channel between attempts.
A later coding error or sharing refusal ends the subscription without
invalidating earlier complete events. Keep transport diagnostics private.

## Loopback verification

Run `make -f tests/eventsource/Makefile trace` with nginx, OpenSSL
and strace. The HTTP/2 peer on 127.0.0.1 port 30780 records the encoded
path, UTF-8 Last-Event-ID, exact request fields and omitted credentials.
It exercises gzip delivery across buffer boundaries, TLS isolation,
retry to 204, partial EOF, cancellation, changed trust or partition,
idle timeout, duplicate MIME fields, declined redirects and limits.
The second peer on 127.0.0.2 port 30781 records the original SNI and
authority for a synthetic pinned domain. It checks ID removal, explicit
path approval, refusal of ambiguous or cross-origin redirects and
pinned PUT and GET. The [browser trace](../../tests/eventsource/routed.txt)
checks cookie rotation across retry, redirect and 204, omission, cancellation,
malformed metadata, sibling refusal and origin invalidation. The browser
test also uses libpsl. Across both addresses the trace requires 36 sockets
and matching closes, including both rejected TLS handshakes.


Run `make -f tests/cors/Makefile trace` and
`make -f tests/cors/Makefile quic` for cross-origin subscriptions.
The [peer trace](../../tests/cors/events.txt) checks a UTF-8 cursor on a
second connection, gzip decoding, no credentials, loss of sharing on
retry, replacement of a numeric authorization, refusal of redirects and
invalid MIME, callback cancellation and parser limits.
