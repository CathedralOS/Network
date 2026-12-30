# Bounded private cookie store

`network_cookies` selects and updates cookies for a trusted browser
consumer. Operations are pure Omega with explicit wall time. There is no
automatic storage, filesystem access, header injection or network authority.

Start with [jar.omg](jar.omg). On a response, `store` runs
[Set-Cookie parsing](parse.omg), including [Expires conversion](date.omg),
before checking protected entries and choosing a replacement. On a
request, `header` uses [cookie visibility](cookie.omg) before sorting and
sizing the field. The [hosted browser](../../hosted/navigation/cookies.omg)
applies each header independently and invalidates cached content after
a cookie mutation.

```omega
use {network_url}/target.omg as url;
use {network_cookies}/cookie.omg;
use {network_cookies}/jar.omg;

mutable cookies: [|cookie|::Cookie; 8];
let target_url: |url|::Target = |url|::prepare("https://example.test/cart/view");
mutable context: |cookie|::Context;
context.now = 1700000000;
context.credentials = |cookie|::SAME_ORIGIN;
context.same_origin = true;
context.same_site = true;
let stored: u8 = |jar|::store(@mutable cookies[..], @target_url, @context, "theme=dark; Secure; Path=/");
mutable value: [u8; 4096];
let selected: |jar|::Result = |jar|::header(@mutable cookies[..], @target_url, @context, @mutable value[..]);
```

Pass exactly one Set-Cookie field value per `store` call. Never comma-join
response fields. Storage returns `OK`, `REPLACED`, `EVICTED`, `REMOVED`
(including an already absent item), `REFUSED` or `LIMIT`. Only emit the
first `selected.length` bytes as the Cookie field value when the result is
`OK` with a positive count. Omit the field on zero count. A short output
buffer yields `LIMIT` without partial output. Call `end_session` to remove
session cookies and expired persistent entries.

## Trusted context for each request and response

Use an unchanged successful HTTP(S) Target. Derive the following facts
in trusted policy code, including on every redirect and script operation.
Never take flags from an untrusted site. Treat all entries as private
state, never deserialize untrusted records, and use separate arrays for
different users and profiles.

| Field | Caller responsibility |
| --- | --- |
| `now` | Unix seconds in UTC |
| `credentials` | `OMIT` suppresses credentials, `SAME_ORIGIN` needs same_origin, `INCLUDE` allows credentials subject to policy |
| `same_origin` | Check canonical scheme, host and port against the request initiator |
| `same_site` | Compute schemeful site for cookies including initiator, ancestors and redirect chain |
| `navigation`, `safe_method` | Identify a top-level navigation and a safe HTTP method independently |
| `script` | True for non-HTTP APIs. Protects HttpOnly reads, writes and eviction |
| `partition` | A stable, collision-free, nonzero key assigned by the browser to the top-level site and partition context. Zero disables Partitioned cookies |
| `registrable` | Length in bytes of the registrable suffix of the target host including the label above the public suffix. Obtain it from [hosted/psl](../../hosted/psl) or equivalent trusted data. Zero refuses Domain attributes |
| `block_unpartitioned` | Suppress unpartitioned reads and writes whenever same_site is false |

Cookies are shared across ports. Host-only and domain cookies have
distinct identities, as do partition keys and paths. Domain requires a
canonical ASCII domain suffix on a label boundary within the registrable
domain. Literal hosts only accept host-only cookies. Paths compare
case-sensitively without the query. Missing or relative Path defaults to
the request directory. Longer paths sort first, then older creation order.
Replacement preserves order.

The default SameSite is Lax with no grace period. Cross-site Lax reads
require a safe top-level HTTP navigation. Cross-site Strict and Lax writes
require a top-level HTTP navigation. SameSite=None and Partitioned require
Secure. Secure requires HTTPS, including on localhost. Insecure writes
cannot overlay a matching secure cookie. Case-insensitive prefix checks
cover `__Secure-`, `__Host-`, `__Http-` and `__Host-Http-`. Host prefixes
require explicit Path=/ and no Domain. HTTP prefixes require HttpOnly.

## Limits and deviations

Use 1–64 initially zeroed entries. Each reserves about 8.5 KiB for a
4,096-byte field, a 4,096-byte path and a 253-byte domain. Expired
entries are removed first. When full, the oldest eligible entry from
the same partition and registrable site may be evicted. Without a known
registrable domain, eviction requires an exact stored domain match.
Writes fail if nothing qualifies. Use separate arrays when capacity
isolation between sites is required.

This profile accepts ASCII token names and cookie-octet values, including
quoted values. Invalid syntax, malformed lifetime attributes and duplicate
Domain, Path, SameSite or lifetime attributes are refused. Unknown
attributes are ignored. Expires accepts common tokenized UTC cookie dates
including two-digit years. Max-Age takes precedence. Persistent lifetimes
are capped at 400 days. No persistent database, browser navigation engine,
automatic credential selection or complete browser compatibility is implied.

Run `make check-clients/cookies` for native/Psi comparisons and `make psl`
for offline hosted public suffix integration.
