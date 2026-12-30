# Private GET cache policy

`network_cache` evaluates a single caller-selected slot for a complete
GET representation. It is pure Omega. It owns metadata only and has no
body storage, clock, cookie jar, transport or filesystem service.

## Trusted inputs

Use an unchanged successful [URL target](../../protocols/url) and a fresh
Request for each access. Apply authorization checks even on a cache hit.
Never import an Entry, Decision, scope or body identifier from untrusted
input. These records are local bookkeeping.

| Input | Contract |
| --- | --- |
| `partition` | Stable nonzero key for the top-level site, user profile and any further isolation boundaries |
| `credentials` | 0 omit, 1 same-origin, 2 include |
| `scope` | Nonzero for credentialed modes. Use a collision-free identifier for the effective credentials and session. Rotate it whenever cookies, authorization, user or client identity change |
| `now` | UTC Unix seconds when the lookup starts |
| `reload`, `no_store` | Force validation or bypass all cache use for this request |
| `Reply.sent`, `Reply.received` | UTC Unix seconds when the network request was sent and the response arrived |
| `Reply.body` | Unique nonzero handle for the caller-owned complete 200 representation and its response metadata. Zero for a 304 |

Supply **all** effective request and response fields as separate byte
sections. Each line is a name, colon, value and CRLF. Exclude the start
line and terminating blank line. An empty byte string represents no fields.
Include provider-added request fields. When only a subset is observable
or the request might change before transmission, bypass caching.
Keep metadata private. Vary can retain values of custom request fields.

## Lifecycle

1. Call `cache.lookup(@entry, @target, @request, request_fields)`.
   Only `FRESH` permits immediate use of its body. Update any exposed
   Age from the decision. A `MISS` requires an ordinary GET.
   `BYPASS` disables cache use. `UNSATISFIED` means an only-if-cached
   request cannot be fulfilled. Never initiate network fallback on
   `UNSATISFIED` or `INVALID`.
2. On `REVALIDATE`, the body ID identifies a candidate. Send the
   `validator.length` prefix of `validator.bytes` as If-None-Match when
   `etag` is true or If-Modified-Since otherwise. Only use those bytes for
   the exact selected URL, request variant, partition and credential scope.
3. On a complete 200, call
   `cache.store(@mutable entry, @target, @request, request_fields, @reply, response_fields)`.
   This explicitly replaces the selected slot. False invalidates the slot.
   Manage body lifetime and disposal independently.
4. On a 304 associated with that conditional GET, use
   `cache.revalidate(@mutable entry, @target, @request, request_fields, @decision, @reply, response_fields)`.
   Pass the original unmodified decision, request time and fields before
   adding the conditional header. Serialize updates to this slot. A true
   result permits use of the existing representation for this request.
   Merge updated end-to-end response metadata in the caller. A false
   result never authorizes stale data. Inconsistent validators, changed
   Vary or disallowed metadata invalidate a matching candidate.

The caller chooses a bounded slot pool, handles expiry and eviction,
selects the newest applicable variant, invalidates affected entries on
unsafe methods, records content metadata and enforces concurrent update
ordering. Avoid duplicate live entries for the same key. A missing body,
clock rollback or ambiguous response association requires a new fetch.
Never reuse a body handle for another representation while references
might survive. See [tests.omg](tests.omg) for full lifecycle examples.

## Supported profile

* Exact canonical origin and path including query, partition, credential
  mode and scope. Vary names compare case-insensitively and values compare
  byte-for-byte after trimming surrounding HTTP whitespace. Absence and
  an empty field are different. Combine comma lists and all Vary lines
  into one set of up to eight distinct names. Repeated selectors and
  their order do not change that set, including on 304. Reject wildcard
  Vary, empty members, repeated selected request fields and selectors
  for Authorization, Proxy-Authorization or Cookie.
* Initial age is the greater of apparent age from Date and the Age value
  plus response delay. Add resident time on lookup. Missing Date uses
  receipt time. Freshness lifetime uses max-age before Expires. An
  invalid Expires means immediately stale. IMF-fixdate from 1970 is the
  supported date profile. There is no heuristic freshness or stale reuse.
* Honor no-store, no-cache, request max-age, min-fresh and only-if-cached.
  Treat Pragma requests conservatively as requiring validation. Prefer
  ETag to Last-Modified. Treat no-cache as applying to the whole response.
  This private cache ignores shared-cache lifetimes. Strict parsing can
  decline extension syntax and malformed or duplicated attributes.
* Decline partial, conditional input, range, Set-Cookie and non-200
  storage. The caller processes cookie effects separately. An input
  section is bounded to 64 fields and 8,192 bytes, with at most eight Vary
  selectors of up to 64 name bytes and 512 value bytes each. A validator
  fits 256 bytes. The pure module never emits partial response bytes.

Run `make check-clients/cache` for native/Psi comparisons.

## Extracted data with its own lifetime

For a caller that parsed the response and checked every Vary selector,
`cache.remaining` computes the seconds remaining for that selected
representation. Supply sent and received UTC seconds and a lifetime cap.
The cap also serves as fallback when neither max-age nor Expires appears.
Require explicit freshness first if the application forbids a fallback.

For a separate private data cache, `cache.private_lifetime` caps the
data's TTL by HTTP max-age or Expires and deducts the corrected response
age. Call it with complete response fields and send and receipt times
in Unix seconds. Missing HTTP freshness uses the data's TTL. Malformed
fields, Vary, no-cache, no-store, Set-Cookie and clock rollback return
zero. A positive result never authorizes storing or replaying the HTTP
representation itself.
