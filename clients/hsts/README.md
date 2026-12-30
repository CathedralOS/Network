# Browser transport policy and HSTS

`network_hsts` prepares a canonical transport target before any contact.
The pure package performs no resolution, clock or storage operations.
The [hosted adapter](../../hosted/hsts) uses libpsl for the public suffix
boundary when learning policy.

Start with [policy.prepare](policy.omg) to check the port and active
rules before granting contact. After a verified response, `policy.learn`
uses [syntax.parse](syntax.omg) before selecting a slot or removing
a rule. The [browser adapter](../../hosted/navigation/transport.omg)
shows both decisions across redirects.

## Per-request checks

Use 1–64 zero-initialized Entry records per isolated browser profile.
Keep the store private. Pass a successful unmodified URL Target by value
and wall time in UTC Unix seconds.

```omega
use {network_hsts}/policy.omg as h;
use {network_url}/target.omg as url;

mutable entries: [|h|::Entry; 8];
let t: |url|::Target = |url|::prepare("http://example.test/item");
let d: |h|::Decision = |h|::prepare(@entries[..], t, 100, |h|::SECURE_SUBRESOURCE);
```

This example blocks an insecure resource from an empty store. The caller
selects the mode from trusted navigation and document policy.

| Mode | HTTP destination without a matching HSTS entry |
| --- | --- |
| NORMAL | Retain HTTP for independent authorization |
| SECURE_SUBRESOURCE | Block mixed content |
| UPGRADE_INSECURE | Rewrite to HTTPS with no fallback |

Active strict transport policies always upgrade HTTP. They match a
canonical ASCII domain on every port and optionally its descendants
on whole label boundaries. HTTP port 80 becomes HTTPS port 443. Other
ports, the path and query are preserved. The
[Fetch bad-port list](https://fetch.spec.whatwg.org/#port-blocking)
applies to both schemes, including IP literals.

A BLOCKED result forbids the request. For ALLOW or UPGRADED use only
`destination`. Check the **resulting** origin and address against grants
before connecting. Recompute CORS, cache and cookie policy. Redo these
steps on every redirect and subresource. The strict flag means a stored
HSTS rule applies, even to an already secure URL. Never bypass TLS errors
or silently retry over HTTP.

## Learning

Supply only the first Strict-Transport-Security field from a fresh HTTPS
response with a verified certificate and hostname. A cached or replayed
response must never extend the lifetime. `learn` requires a trusted
registrable domain length for this host. Use the hosted adapter where
available. Ignore missing fields. The parser accepts numeric max-age,
including quoted digits, and includeSubDomains. It ignores token-valued
extension directives and flags including preload. Duplicate or malformed
directives and quoted extension data are refused. The limit is 32
directives and 4,096 bytes. Lifetimes use saturating seconds.

STORED replaces the exact host policy. REMOVED follows max-age zero
and leaves ancestor and child rules untouched. REFUSED preserves the
existing store. LIMIT requires the browser to handle capacity explicitly.
Expired entries may be reused. Active policies are never silently evicted.
The caller owns retention across restarts and clock rollback handling.
There is no compiled preload list or implicit HTTPS fallback.

Run `make check-clients/hsts` for native/Psi comparisons and
`make -f tests/hsts/Makefile` for the local TLS comparison.
