# One routed browser navigation

Use [session.visit](session.omg) for a GET through the [authorized TCP
race winner](../routed_https/). It uses the same caller-owned
[Browser](../navigation/#browser-profile-for-pools) as HTTP/1.1 and
HTTP/2 pools. This optional package keeps encrypted resolver and dialing
dependencies outside ordinary navigation.

The [loopback caller](../../tests/routed_https/browser.omg) loads a page
from a pinned peer, then reuses its credentials and HSTS rule over
authenticated DoT and routed HTTPS. A later pooled subresource observes
both cookies set by the routed response.

For HTTP/2 use `session.visit_over` with `fetch.Protocol::Http2` before
the same arguments. This requires TLS 1.3 with ALPN `h2` and returns
version 2 on success. The [browser test](../../tests/routed_https/browser.omg)
sets two cookies, returns both after a DoT answer cache hit and confirms
that revoking the browser prevents further resolution and contact.

## Inputs

1. Pass a private mutable Browser, explicit OMIT or SAME_ORIGIN mode,
   nonzero partition, independent canonical HTTPS origin grant and CA
   configuration. Every call needs an origin grant. Rotate the Browser
   on changes to login, trust or partition.
2. Pass a separate private mutable DNS session and an explicit
   [resolution plan](../routed_https/resolution.omg). Supply the
   resolver grant, identity and CA separately. Reusable plans must name
   the browser partition. The DNS epoch and revocation checks also
   apply. Revoke the DNS session separately from browser state.
3. Pass approved numeric endpoint candidates, racing options and one
   mutable [Resource](../navigation/model.omg). Supply the absolute URL
   in `address[..size]`, including any UTF-8 path or query. Provide
   `max_encoded` and `max_decoded` byte budgets. Identity coding applies
   both budgets to the same body. Zero permits an empty body only.

The browser checks IDNA, HSTS, the exact origin and credentials before
the resolver. Preparing an authorized request binds the browser origin
even if a later route check fails. Only the explicit resolver, DNS answer
and endpoint grant intersection can authorize a socket. SNI, Host and
certificate verification keep the original DNS identity, including
on CNAMEs and approved service bindings. No redirect or fallback to a
system resolver happens automatically.

## Output

Check `outcome` for a [navigation result](../navigation/model.omg).
Only OK publishes a body. Inspect the HTTP status and media type
separately. REDIRECT reports a reauthorized destination. Apply a hop
budget and supply fresh grants to continue. The `route` diagnostics
include the selected endpoint, cache hits and TLS version. A zero
transport outcome means the browser refused the request locally.

The transport accepts a single HTTP/1.1 or HTTP/2 final response up to 64 KiB
of body. It stages headers and bytes privately. A limit, timeout, TLS
failure or incomplete response cannot install HSTS or cookie state.
A completed authenticated redirect can change state even when its next
destination is refused. A cache hit for a DNS answer never substitutes
for a response. Browser body caching stays disabled on this path.

Run `make -f tests/routed_https/Makefile trace` with nginx, Unbound,
OpenSSL and strace. The lab compares request and resolver logs and counts
every socket, including rejected credentials and a response exceeding
the browser byte budget. A separate transaction checks the simultaneous
4096-byte path and Cookie limits at the independent HTTP peer.
