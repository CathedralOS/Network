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
| **Total** | **69** | **6** |

The stricter refusals are deliberate. Two field values contain byte
0x01. The HTTP parser refuses them before they can trigger OPTIONS.
Repeated Access-Control-Expose-Headers fields fail the sharing check.
Three override names are forbidden even with the value GET. The
[caller limits](../../../clients/cors/#supported-profile) still apply.
This projection does not simulate header mutation, URL loading or the
browser's cookie store.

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
