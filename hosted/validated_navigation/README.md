# DNSSEC before a browser pool

[session.visit](session.omg) authorizes an ordered page list or resource
group and verifies its chosen endpoint through [local DNSSEC](../dnssec/).
Each call owns a new resolver context and a separate [pinned pool](../navigation/#choose-a-pool-endpoint).
The normal browser transport has no dependency on libunbound.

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
