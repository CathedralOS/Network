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
