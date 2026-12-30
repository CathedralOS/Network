# Same-origin HTTPS navigation

Start at [session.omg](session.omg). `get` checks the partition and trust
path, `follow` checks the grant at every hop, and `load` chooses between
a cached body and a hosted HTTP exchange. On receipt,
[cookies.omg](cookies.omg) processes fields in order and invalidates
cached bodies when credentials change. [slots.omg](slots.omg) handles
lookup, revalidation and replacement. [model.omg](model.omg) describes
the state cleared by `revoke` and the page returned to the caller.

Build the Linux x86-64 application in tests/navigation for a complete
caller. This optional service combines the IDNA, public suffix, cookie,
redirect and private cache policies with the hosted HTTPS provider.
Install libidn2, libpsl, libsoup 3.6, glib-networking and system CA data.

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
  multiple Location or Content-Type values. Process individual Set-Cookie
  lines on redirects as well as final responses. The jar holds 16 cookies.
- Only an OK outcome makes the first page.length output bytes available.
  Check HTTP status separately. The final target and media type are in the
  Page. The hit flag marks cache reuse. Validated marks reuse after a
  successful conditional 304 and reports effective status 200. Sent counts
  cookies selected for outgoing requests. Accepted and ignored count
  individual cookie updates. A failed call may already have updated cookies.
- Cache up to four complete responses of up to 64 KiB each. Skip reuse when credentials
  are sent, bypass Vary-selected responses and invalidate on a cookie
  mutation. Never save the response that changed a cookie. Cache policy handles lifetime, validators and refreshed
  metadata. Look up the exact path and query within the pinned origin,
  including for conditional requests. Use free slots first and then evict
  the least recently used representation. An uncacheable response does
  not evict unrelated pages. A non-304 replacement invalidates the old
  representation even if the replacement cannot be stored.
  Reject unrelated 304 responses and changed content types.
  Reload requests validation. There is no stale fallback or disk cache.
- Each hop uses a five-second provider I/O timeout. Supply an external
  operation deadline. This API fetches buffered HTML or resource bytes.
  It does not implement script access, cross-origin sharing, proxy or
  subresource scheduling. Rendering and integrity checks belong to the
  consumer.

Run `make -f tests/navigation/Makefile` with OpenSSL 3 and nghttpd on PATH.
The test creates disposable loopback TLS fixtures on 30545 and 30546.
It covers relative redirects, cross-origin refusal, loops, cookie path and
domain checks, a fresh cache hit, credential changes, trust and partition
mismatches and actual If-Modified-Since revalidation against HTTP/2 after
another fetch. It also checks LRU ordering, no-store bypass, output exhaustion,
cookie invalidation and revocation. Each session owns its fixed storage, so
reserve sufficient stack space when nesting calls or use caller-owned storage.
