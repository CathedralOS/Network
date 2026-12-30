# EventSource over verified HTTPS

[session.omg](session.omg) drives the pure [EventSource controller](../../clients/eventsource/)
and [event stream decoder](../../protocols/sse/) through the hosted
[streaming HTTP client](../http/). The service requires the same Linux
libraries as that client plus libidn2. See the [application](../../tests/eventsource/main.omg)
and [build grants](../../tests/eventsource/build.omg).

## Subscribe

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
pinned PUT and GET. Across both addresses the trace requires 24 sockets
and matching closes, including both rejected TLS handshakes.
