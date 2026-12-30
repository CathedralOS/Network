# Fetch CORS field decisions

Run `make -f tests/cors/Makefile fetch` from the repository root. This
[pure test package](build.omg) compares native and Psi decisions without
a browser, sockets, DNS or a fixture server. For the independent peer
checks, use `trace` for HTTPS and `quic` for HTTP/3.

## Web Platform Tests

[cases.omg](cases.omg) adapts selected assertions from
[WPT Fetch at 542a238f](https://github.com/web-platform-tests/wpt/tree/542a238f92a317d1c6bb0e4a172f8d75904b3435/fetch/api).
The input and expected decisions are local Omega literals. The
[license](LICENSE.md) covers the adapted cases. Verify [source checksums](SHA256SUMS)
from the root of an existing checkout at that revision.

Use a cross-origin GET between synthetic HTTPS sites unless the case
specifies another method. Each author input becomes one CRLF field.
The comparison asks whether an operation needs a preflight, whether
a preflight authorizes it or whether the named field can be shared.
For no-cors and method override inputs compare whether the author
field could be sent. A browser can discard just a field. This API
rejects the operation if a field cannot be sent as given.

| WPT source and projection | Same decision | Stricter refusal |
| --- | ---: | ---: |
| cors-no-preflight, eight GET fields | 8 | 0 |
| cors-preflight-not-cors-safelisted, all eleven JSON pairs | 9 | 2 |
| headers-no-cors, eleven JSON pairs and eight additional pairs | 19 | 0 |
| cors-preflight-response-validation, both malformed lists | 2 | 0 |
| cors-preflight-star, Authorization with and without an explicit name | 2 | 0 |
| cors-filtering, each field exposure check | 19 | 0 |
| cors-expose-star, seven field checks and the repeated expose list | 7 | 1 |
| headers-forbidden-override, TRACE and GET for three lowercase names | 3 | 3 |
| cors-origin, subdomain, scheme, port and method checks | 17 | 0 |
| cors-multiple-origins, all six lists | 6 | 0 |
| cors-cookies, six host and credential combinations | 6 | 0 |
| cors-preflight-cache-tainted, both directions | 2 | 0 |
| http-cache/vary, single-entry cases | 13 | 0 |
| http-cache/freshness, positive and zero max-age and no-store | 3 | 0 |
| http-cache/304-update, ETag metadata renewal | 1 | 0 |
| **Total** | **117** | **6** |

[Private cache cases](revalidate.omg) use the
[http-cache sources](https://github.com/web-platform-tests/wpt/tree/542a238f92a317d1c6bb0e4a172f8d75904b3435/fetch/http-cache)
at the same revision. Project Expires onto equivalent positive or expired
max-age values. For 304-update, check that refreshing the lifetime allows
the next lookup to reuse the original body ID. Arbitrary response fields
and the multiple simultaneous Vary entries case are outside these tests.
The hosted API always contacts the peer, including for fresh entries.

The stricter refusals are deliberate. Two field values contain byte
0x01. The HTTP parser refuses them before they can trigger OPTIONS.
Repeated Access-Control-Expose-Headers fields fail the sharing check.
Three override names are forbidden even with the value GET. The
[caller limits](../../../clients/cors/#supported-profile) still apply.
The [origin and cookie cases](origins.omg) use three synthetic HTTPS
hosts under one site and a fresh [cookie jar](../../../clients/cookies/)
for each credential choice. The test keeps the WPT host relationships
and checks both storage and emission of a host-only cookie. The
origin table preserves the WPT helper's substitution of the target
origin when the origin argument is empty. The two cache probes compare
permit keys for an opaque origin and the page origin. No test in this
table dispatches a request.

The malformed method list is a regression case. GET with a custom
request field requires preflight. A syntactically invalid
Access-Control-Allow-Methods must stop the GET even though GET itself
does not require an explicit method match. Both [HTTPS](../pinned.txt)
and [HTTP/3](../quic.txt) require a single OPTIONS for `/malformed`.

## Chromium byte observations

[chromium.omg](chromium.omg) compares 1,024 individual octets against
Chromium 156.0.8078.79 at revision
`a21ce95c24ce3964416f09ae1862f53f319eb4d0`. The independent run used
[Chromatic's offline session](https://github.com/CathedralOS/Chromatic/blob/459070d9eb2d8d61444904e07c925ca9eabdd410d2c6e4921bfd5f531b3a1c05/tools/reference/session.mjs)
in a fresh Linux network namespace. The test uses the recorded masks.

To repeat the observation, create a fresh Request for `about:blank`
with mode `no-cors` for each field and each octet from 0 through 255.
Call `request.headers.set(name, prefix + String.fromCharCode(octet) + 'b')`.
Use `a` as the prefix for Accept, Accept-Language and Content-Language.
For Content-Type use `text/plain;k=a`. Record whether
`request.headers.has(name)` is true after the call. Count a TypeError
as refusal. Never submit the request.

| Header | Retained | Refused | Differences |
| --- | ---: | ---: | ---: |
| Accept | 211 | 45 | 0 |
| Accept-Language | 69 | 187 | 0 |
| Content-Language | 69 | 187 | 0 |
| Content-Type | 211 | 45 | 0 |

The placement between two letters avoids testing whitespace trimming.
These checks cover one byte in a short field and make no claim about
all MIME types, combinations or arbitrary lengths.

## Redirect decisions

[redirects.omg](redirects.omg) projects the following cases from the
same pinned WPT revision onto pure policy decisions. It uses HTTPS
names and the supported X-Requested-With marker in place of the
fixture's custom preflight marker. It tests 301, 302, 303, 307 and 308.

* `cors-redirect.any.js` checks the serialized Origin after a local
  or remote redirect. The first remote request carries the initiating
  origin. Changing origins after that request sends null, including on
  a return to the initiator.
* `cors-preflight-redirect.any.js` rejects redirection during OPTIONS
  and requires permission again at the next URL.
* `cors-redirect-preflight.any.js` checks the next preflight with an
  exact null origin and a missing allowed header.
* `cors-redirect-credentials.any.js` rejects selected redirect locations
  containing a username, a password or both.

An independent Chromium 156.0.8078.79 observation used a temporary
profile in a network namespace with loopback only. Three HTTP servers
on 127.0.0.1 ports 30790, 30791 and 30792 represented the page, remote
URL and second remote URL. Each case used a unique path. The browser
sent 155 requests to the two remote servers and the test endpoints,
excluding the harness and its result collection. Across 65 cases
Chromium exposed 35 final responses and rejected 30 fetches.

To repeat it, issue a credential-free CORS GET from the first server
to the second, with redirect mode follow. Run each row once per code.
On every hop echo the incoming Origin in Access-Control-Allow-Origin
unless the row overrides it. For marked requests use X-Requested-With
and allow that header on a 204 OPTIONS. Redirect only actual requests
unless the row specifies otherwise. Return the received Origin as the
200 response body and compare the fetch result and the logged requests.

| Redirect chain from the remote URL | Chromium result |
| --- | --- |
| Same remote origin, plain and marked | Two shared responses with the page origin |
| Second remote origin, plain and marked | Two shared responses with null |
| Back to the page origin | Shared response with null |
| Second remote then first remote | Shared response with null |
| Second remote then another URL there | Shared response with null |
| Username and password in the redirect | TypeError |
| Missing permission on redirect | TypeError |
| Second remote allows only the page origin | TypeError |
| Redirect the first OPTIONS | TypeError |
| Second remote denies the marker | TypeError |
| Second remote preflight allows only the page origin | TypeError |

The pure CORS context covers the return to the page. The hosted
[redirect profile](../../../hosted/cors/#follow-anonymous-get-redirects)
requires HTTPS and reserves the initiating origin for the active page,
so it refuses that return. Its peer tests also check exact paths,
explicit numeric routes, cancellation, coding and body visibility.

## Credentials and revocation

[credentials.omg](credentials.omg) compares the pure policy against
Chromium 156.0.8078.79. Two independent runs used fresh temporary
profiles inside a Linux network namespace with only loopback enabled.
Each run made 81 fetches and produced the same recorded list of 142
peer requests and 81 application results. The page saw 57 responses
and 24 TypeErrors. The peer saw 69 OPTIONS requests without cookies
and 73 PUT requests, 20 with cookies. These observations concern
Fetch policy. The [live CORS service](../../../hosted/cors/) still
requires credential omission.

To repeat the comparison, use HTTP listeners on 127.0.0.1 with ports
30790 and 30791. Set a host-only HttpOnly cookie on the first page.
Both origins share its site. From that page issue a CORS PUT to the
other port with X-Chart set to `selected`. Use a fresh URL for each
scenario and credential mode omit, same-origin or include. Return 204
for OPTIONS and 200 for PUT. Echo the exact page origin, name PUT and
x-chart in the method and header lists and allow credentials with the
case-sensitive value `true`. Expose X-Chart and Set-Cookie, send both,
and set preflight max age to zero.

| Change from baseline | Scenarios per mode | Browser observation |
| --- | ---: | --- |
| No change | 1 | Shared |
| On either response use wildcard origin, omit Allow-Credentials, send false, True, two true fields or one comma-separated pair | 12 | Rejected with include |
| On either response surround true with whitespace | 2 | Shared |
| Wildcard Allow-Methods or Allow-Headers on OPTIONS | 2 | Rejected with include |
| Empty Allow-Credentials on PUT | 1 | Rejected with include |
| Duplicate the origin in one list or omit Allow-Origin on PUT | 2 | Rejected |
| Wildcard Expose-Headers on PUT | 1 | Shared, X-Chart hidden with include |

Set-Cookie was never exposed. Of these 63 decisions Network agrees
on 59. For omit and same-origin, Chromium ignored two distinct
Allow-Credentials fields on either response. Network rejects duplicate
policy fields on both. A single comma-separated value still fails to
authorize include.

For the other 18 fetches, set max age to 600. For each mode repeat
one URL four times and omit Allow-Origin on just the third actual
response. The browser rejected that response and shared the fourth
without another OPTIONS. The [hosted Network profile](../permits.omg)
drops the permit on a failed sharing check and asks again. In two
more groups use fresh URLs and change mode from omit to include or
the reverse, then repeat the new mode. Chromium required a new
preflight only when adding credentials. Network's pure permit key
includes credential eligibility and refuses reuse in both directions.
The application must revoke a stored permit after a failed operation.

## Explicit If-None-Match

An independent Chromium 156.0.8078.79 run used a fresh temporary profile
and loopback only. Run the page on 127.0.0.1 port 30790 and set a host-only
HttpOnly cookie. For each row use a distinct URL on port 30791. Issue
two GETs with mode `cors`, credentials `omit` and cache `no-store` to
observe the author request independently of the browser's own cache.
Add If-None-Match on the second GET only when the first exposed an ETag.
The unsolicited case uses just one GET.

Echo the page origin, allow If-None-Match on a 204 preflight and set
Access-Control-Max-Age to zero. Return 200 with body `public`, ETag
`"r1"`, exposed ETag, Vary on Origin and Accept-Encoding and max-age
600. Answer a conditional GET with an empty 304. Change only the items
below. The 21 fetches produced 29 contacts, including nine OPTIONS and
no credentials. The [peer checks](../refresh.omg) enforce the same
decisions or the listed stricter response binding over HTTPS.

| Change | Chromium result | Hosted refresh |
| --- | --- | --- |
| None | 304, r1 | 304, r1 |
| Replace with 200 and r2 | 200, r2 | 200, r2 |
| Hide tag on both calls | Two unconditional GETs | Same |
| Remove origin on 304 | TypeError | Refuse |
| Remove allowed fields on OPTIONS | TypeError, no GET | Refuse before GET |
| Change tag to r2 on 304 | 304, r2 | Refuse |
| Omit ETag on 304 | 304, hidden | Refuse |
| Remove exposure on 304 | 304, hidden | Refuse |
| Narrow Vary to Origin on 304 | 304, r1 | Refuse |
| Set no-store on 304 | 304, r1 | Refuse |
| Send 304 unconditionally | 304, r1 | Refuse |

These six additional refusals protect the caller from reusing a body
without a matching visible validator and stable variant. They constrain
this opt-in helper, independent of ordinary Fetch field exposure.

### Validators and redirect destinations

An author-supplied condition on Fetch can travel beyond the URL that
issued the tag. Two isolated Chromium 156.0.8078.79 runs produced identical
transcripts of 12 fetches and 50 API contacts each. They used the same
page and remote server as the previous comparison and another HTTP server
on 127.0.0.1 port 30792. The page had an HttpOnly cookie. No API request
carried it.

To reproduce this comparison, use a unique path for each case and make
two GETs per path with automatic redirects. Use credentials `omit`,
mode `cors` and cache `no-store`. Let the first URL return a 301 and
the second a 307. Echo the supplied Origin on each response, including
literal `null`. Permit If-None-Match on each 204 OPTIONS with max-age
zero. Expose ETag, using `"intermediate"` on the redirects and `"r1"`
on the final URL. Send 200 on the final URL unless the tag is present,
then send 304. Set the second fetch's If-None-Match to the first
response's visible tag.

| Destination or change | Chromium second fetch | Conditional route policy |
| --- | --- | --- |
| Same API origin throughout | 304 | 304 after final preflight |
| Final URL on port 30792 both times | 304 | Reject grant |
| Add a query to the final URL on repeat | 304 | Refuse changed target |
| Move the final URL to port 30792 on repeat | 304 | Refuse changed origin |
| Return 200 at the second URL on repeat | 200, intermediate tag | Refuse early response |
| Omit Allow-Origin at the second URL on repeat | TypeError | Refuse unshared redirect |

Chromium sent the tag on 16 GETs, including all 12 intermediate URLs
and two requests with Origin `null` to port 30792. The browser saw an
explicit author header on the initial URL. A dashboard retaining only
the final resource must avoid that wider disclosure. The separate
[conditional route helper](../../../hosted/cors/#revalidate-after-approved-redirects)
sends no condition on intermediate requests. Its [nginx transcript](../refresh.txt)
checks method, Origin, requested fields, cookies and validator at each hop.
