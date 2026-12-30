# DNSSEC before browser navigation

[session.visit](session.omg) authorizes an ordered page list or resource
group and verifies its chosen endpoint through [local DNSSEC](../dnssec/).
Each call owns a new resolver context and a separate [pinned pool](../navigation/#choose-a-pool-endpoint).
The normal browser transport has no dependency on libunbound.
For a response-driven page pool, see [signed reuse](#signed-reuse).
For an HTTP/3 connection, see [quic.watch](#http3).

See the [application](../../tests/validated_https/pages.omg) and
[build grants](../../tests/validated_https/build.omg). Pass the following
arguments in order.

1. Mode Pages or Resources, a mutable browser session, a nonzero
   partition, the canonical HTTPS origin grant and the origin CA.
   Resources requires a previously bound document session.
2. One independently authorized numeric endpoint for the origin.
   The exact port must match. IPv6 scopes are unsupported.
3. A separate resolver identity grant, numeric resolver endpoint, DNS
   authentication name, replacement CA file and static DNS trust anchor.
   The [DNSSEC contract](../dnssec/#application-contract) applies.
4. A 1–300000 millisecond budget and one to eight mutable resource slots.

Use `strict_visit` with a mutable [Browser](../navigation/#browser-profile-for-pools)
and an explicit credentials mode in place of the ordinary session. The
other arguments stay the same. This variant checks text URL normalization,
HSTS and credentials mode before any DNS contact, and again before opening
the pool. The profile may bind its partition and trust path on a refused
URL. A successful DNS check by itself cannot bind the origin session.

A browser preflight checks the partition, trust path, origin, addresses
and slot budgets before any DNS call. A failed check cannot bind a fresh
session. After IDNA and URL normalization, only the address family of
the granted endpoint is queried. Requiring a matching secure address
also rejects signed negative results and signed sets containing other
addresses. The browser repeats its checks before starting the transport
with the remaining budget. It does not change peers or resolver profiles.

`outcome` uses the ordinary [navigation result codes](../navigation/#ordered-pages).
Check every slot after an aggregate success. `validation` reports the
DNSSEC outcome or zero if no lookup ran. `status` is the secure DNS
result code. `matched` records whether an authorized address appeared in
a secure response. A later TLS failure still fails the request.
Authorization and trust inputs must stay valid through the call.
As with the underlying providers, a deadline cannot preempt blocking
host setup or teardown.

The [shared signed-zone lab](../validated_https/#test) checks HTTP/2
connection reuse on a signed alias, credential selection across two
pages, an IPv6 resource request, a changed grant and a corrupted AAAA.
Peer logs also check that mixed origins, premature resource requests
and revoked sessions cause no resolver contact.

## Asynchronous resolution inside a browser worker

Use [session.watch](session.omg) for a typed application turn during
resolution. The [caller](../../tests/validated_https/watch.omg) builds
`Settings` using `configure` with the authorized resolver endpoint,
resolver DNS identity, resolver CA, static DNS trust anchor and origin
CA. Keep the files and settings fixed throughout the operation.

Pass the requested mode, browser, credential mode, partition, exact
origin grant, settings, resolver identity grant, one to sixteen ordered
numeric destination grants, timeout in milliseconds, resource slots and
application state. A nonzero grant ID identifies one unique address.
Use a distinct ID for each peer. All peers must use the origin port.

1. [Destination checks](destinations.omg) validate the entire grant list.
   The browser checks every URL, budget, active profile and trust path
   before any resolver contact.
2. [The resolver](../dnssec/#cancellable-address-sets) submits the permitted
   families concurrently. The worker calls the controller at Start,
   Waiting and Complete. Return false to stop before any HTTPS contact.
   No DNSSEC result can introduce a new address, port or origin name.
3. After successful validation, choose the first authorized peer present
   in the secure answers. The browser repeats its checks before using
   one private pinned HTTPS pool with the remaining time. No alternate
   endpoint, resolver, proxy or system DNS fallback is attempted.

`Visit.validation` carries the resolver decision. `selected` has a nonzero
grant only after matching a destination. Check `outcome` and every slot
for the HTTP result. Cancellation returns STOPPED. Timing uses monotonic
milliseconds. The controller covers resolution. Once HTTPS starts,
normal browser deadlines and caller supervision apply. Reauthorize
every redirect and every later group. This adapter retains no DNS cache.

The [signed-zone lab](../../tests/validated_https/) verifies caller
priority across IPv4 and IPv6, HSTS, HttpOnly cookies, mismatches, a
corrupted AAAA beside a valid A, revocation and cancellation before
submission, while an authenticated peer is silent and before HTTPS.


## Check a second peer for a signed page

For example, a dashboard can fetch a live graph from a separately
granted API. Keep the successful `Visit` in that page’s
private state. Its `signed_until_ms` is a monotonic deadline in this process,
measured from before the signed lookup. Zero permits no further work.
Clear it on navigation, refusal and revocation.

Use [session.check_peer](session.omg) before the API request. Supply
the page visit, canonical API origin, independently approved numeric
endpoint, resolver settings and identity, total budget in milliseconds
and [cancellation controller](../../tests/validated_https/watch.omg).
The operation checks the endpoint and port before DNS, asks only for
the granted address family and requires the exact peer in a fresh
signed answer. It sends no HTTP request. The resolver can neither
introduce a new peer nor extend the page deadline.

Check `decision.visit.outcome` for success. Immediately before a pinned
transfer, call `session.remaining_ms(@decision)`. Refuse a zero result.
Use the remaining budget for the entire request including any OPTIONS.
It ends at the earliest of the page expiry, the new DNS expiry and the
caller’s own deadline. The application still owns the URL, partition,
credential and sharing checks. Perform them for each operation and keep
the peer selection and trust settings fixed throughout.

The [peer test](../../tests/validated_https/watch.omg) covers an expired
page, a wrong port, cancellation, an address outside the signed set,
zero TTL and expiry during validation. The checked resolver question
counts distinguish pre-DNS refusals from signed mismatches. The HTTPS
peer sees no request for this check.

## HTTP/3

Use [quic.watch](quic.omg) with a dedicated
[HTTP/3 browser session](../http3_browser/). Supply the same credentials,
partition, origin, settings and resolver grant as for `session.watch`.
Replace the peer list with the local interface (four or sixteen octets)
and one remote candidate. Both use the same address family. The candidate
must match the granted origin port. Pass one slot in Pages mode or one to
eight slots in Resources mode.

The browser checks the complete batch, local and remote addresses and
trust model before resolver contact. HTTP/3 extends provider roots with
the origin CA. A profile bound to replacement roots is ineligible, even
with the same CA file. The resolver always uses its own replacement CA.
Only a secure answer containing the exact granted address can authorize
the UDP socket. The TLS identity remains the granted origin. Alt-Svc
offers cannot change this call's port or select a later route.

Check `Visit.outcome` and each slot. The caller supplies a fresh grant and
budget for each redirect and resource group. Revocation or DNS
cancellation stops the request before QUIC starts. After that point the
remaining timeout and normal HTTP/3 transport limits apply.

Run `make -f tests/validated_https/Makefile quic-trace` with the
[quiche provider](../http3/), QUIC-enabled nginx, Unbound, ldnsutils,
OpenSSL and strace. Reserve the same loopback ports as the TCP lab,
including UDP 30767. The [application](../../tests/validated_https/quic.omg)
checks an IPv4 document and an IPv6 group sharing private cookies and
HSTS. The resolver and origin logs and socket trace verify 32 DoT
connections, 20 UDP bindings and all 52 closes. Cases include a
family mismatch, a changed signed record, an ungranted answer, a mixed-origin
batch, a trust-model switch, cancellation and revocation.

## Signed reuse

Use [session.serve](session.omg) for TCP or [quic.serve](quic.omg) for a
direct HTTP/3 origin. The caller supplies the same browser, authorized
peers and resolver settings as for `watch`, plus a page budget of 1 to
1024, separate controller and refill state, up to eight page slots and
the initial count. Check the [TCP and QUIC examples](../../tests/validated_https/pool.omg)
and [QUIC adapter](../../tests/validated_https/quic.omg).

```omega
let lease: |secure|::Lease = blocks? |secure|::serve::<Controller, Pages, active, refill>(
    @mutable app, credentials, partition, origin, @settings, resolver_grant,
    peers, timeout_ms, maximum, @mutable controller, @mutable pages, slots, initial
);
```

The first submission must pass browser and grant checks before DNS.
The DNS controller gets the same cancellation turns as in `watch`.
A secure answer must match an independently authorized peer and have
positive TTL. A single-use `watch` can still use a zero-TTL response.
A successful match fixes the numeric endpoint, TLS identity, origin,
trust and partition through all subsequent submissions. Every new
group is preflighted before its first request. One page may change
cookies and HSTS policy for the next page.

The [refill callback](../http/rounds.omg) sees accepted slots, their
count and the remaining page budget. Choose Finish, Cancel or Submit
with a fresh count. Read `lease.visit` for outcome and resolver evidence.
`lease.goaway` reports peer retirement on HTTP/3. Callers must retain
their own count of consumed pages. Redirects, failures and early
retirement can leave slots unprocessed.

`lease.ttl_seconds` is libunbound's TTL for the selected family, including
alias limits. `lease.deadline_ms` is the earlier of the caller's deadline
and the TTL measured from just before lookup, in Linux monotonic
milliseconds. No callback renews that time. Expiry during the final
DNS controller turn prevents the first origin connection.

A blocked refill can keep its connection open beyond expiry. On return
the worker checks the deadline and closes an expired connection before
another request. The library cannot interrupt the callback itself.
Use a bounded wait in that callback or abort its worker for immediate
release on revocation. Each call releases its connection and resolver. To
continue, make a fresh call with new grants and a fresh DNSSEC check.
The API never retries or falls back to another resolver or transport.

The loopback labs on both transports sign a zero-TTL address and a
two-second alias of a longer-lived address. They delay validation and
refill separately past that TTL, then check a changed origin and address
grant. A silent replacement resolver must time out even when an earlier
pool had a positive signed answer for the same browser and origin. Peer
logs check every question and request. Socket traces check that the
previous origin closed before another resolver connection opened.

## Check a cached anonymous page

Choose [cached.page](cached.omg) on TCP or [quic.cached_page](quic.omg)
on HTTP/3 for a single authorized origin and numeric endpoint. Keep one
zero-initialized `cached.Scope` and one private browser together inside
the worker. Reserve them for this API. Revoke the browser and discard
both on exit, trust changes or a new grant. Use immutable CA and anchor
files throughout a profile.

```omega
let visit: |secure|::Visit = blocks? |cached|::page::<State, Monitor::active>(
    @mutable scope, @mutable app, partition, origin, @settings,
    resolver_grant, peer, timeout_ms, reload, @mutable jobs[..1], @mutable state
);
```

For QUIC supply the granted source before `peer`. Keep the request URL
in the single job slot. Read the page only on success. A redirect names a
proposed next target and requires another call for that hop. The
[test consumer](../../tests/validated_https/cache.omg) checks fresh hits,
conditional reloads, cancellation, expiry and changes to the grant. A
two-second alias expires during a rate-limited 200 response. Neither
transport releases its bytes to the consumer.

* Each call first authorizes the input, then validates a new matching
  signed address through the specified resolver. Even a fresh hit
  requires a resolver round trip. A zero TTL cannot authorize a cache.
* The earliest remaining signed lifetime bounds all four body slots.
  Another lookup cannot renew it. If it expires before or during
  resolution, a new valid answer can authorize an unconditional GET.
  The previous bytes and validators are discarded. Changing the peer
  grant, resolver or local source also discards them.
* A fresh HTTP representation needs no origin request. An explicit
  reload can send its validator and combine a valid 304 with saved
  bytes. The private cache checks the request variant and trust context.
  No cookies, credentials, fallback or implicit replay are available.
* Resolver cancellation, refusal, elapsed budget or transport error
  clears the cache. The origin has up to five seconds within the
  remaining caller and signed deadlines. Blocking GIO operations can
  return late because their socket timeout measures inactivity in whole
  seconds. The worker checks elapsed time again before releasing bytes.
  Stop the worker for immediate cancellation during a blocked read.

### Load cached resources for that page

After accepting a 200 page, submit one to eight anonymous subresources
chosen by the consumer. Use the same private scope, browser, destination,
partition, origin, resolver and QUIC source. The entry points
`cached.read` and `quic.cached_visit` accept `Mode::Pages` for the page
and `Mode::Resources` for the group. The single-page calls above are
equivalent to selecting `Mode::Pages`.

```omega
let group: |secure|::Visit = blocks? |cached|::read::<State, Monitor::active>(
    |secure|::Mode::Resources {}, @mutable scope, @mutable app,
    partition, origin, @settings, resolver_grant, peer, timeout_ms,
    reload, jobs, @mutable state
);
```

* An expired page, changed endpoint or mixed-origin group fails before
  DNS. An eligible group requires one fresh secure match, even with a
  warm cache. The earlier signed expiry and the caller budget apply to
  the entire group. Each ordered slot checks the absolute deadline.
* One [TCP](../navigation/cache_pool.omg) or
  [QUIC](../http3_browser/cache_pool.omg) pool serves just this group.
  A cold GET and the next conditional GET can share a connection. A
  fresh slot consumes no stream, and an entirely fresh group opens no
  origin socket. The transport releases the pool before returning, even
  when more groups will use the same DNSSEC scope. The page, the next
  group and each resolver lookup remain independent. A TCP peer can
  close a connection between requests.
* Only an all-200 group succeeds. On cancellation, an error, a redirect
  or expiry during retrieval, no further request starts. The worker
  erases all group slots, including an earlier hit, and drops the whole
  origin cache, including the document and validators. A caller must
  start over with a new page. No grant can be renewed through a child.
* If a grant expires between calls, storage is cleared on the next
  attempt. A fresh page lookup can authorize a new unconditional load.
  Previously delivered snapshots are owned by the caller. A consumer
  must still check MIME types and integrity on every successful read
  before applying any bytes. These checks are outside the HTTP cache.

The [shared signed cases](../../tests/validated_https/cache.omg) check
a changed origin, two warm slots, a 503 after a hit and expiry while a
second body arrives. The [nginx log checks](../../tests/validated_https/groups.awk)
compare HTTP/2 connection IDs or HTTP/3 client ports for two misses with
a hit in between, separate ETag revalidations and the throttled group.
A conditional 304 must resolve to the right stored 200 and body. The
peers log an unconditional document refill and no request for the third
slot after either failure. The syscall trace also checks that each pool
closes before the next DNS lookup.
