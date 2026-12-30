# CORS request and response policy

`network_cors` plans one HTTP(S) operation from trusted browser context.
It is pure Omega with no network, storage or clock services. Decisions
govern browser sharing. They never grant permission to reach a host,
send credentials or bypass other browser security checks.

Follow a request through [cors.omg](cors.omg). `plan` calls
[author field validation](author.omg) to reject forbidden fields,
classify safelisted values and sort the names to request. The
[response parser](headers.omg) supplies the singleton and token-list
checks for both `preflight` and `response`. Only `exposed` selects
fields for script. See [the hosted caller](../../hosted/cors/) for the
separate authority checks and the stop before a denied GET.

[Redirect checks](redirect.omg) are opt-in for a shared credential-free
GET. Reject redirects on preflight. Check `response` for the current
URL before taking `location` from the field section. A zero length
rejects the redirect. Resolve that value against the current URL,
authorize the new route separately, then call `follow` to update the
context. Replan the next GET and any required OPTIONS. Crossing origins
after a remote URL makes the serialized Origin null for all remaining
hops. The [hosted driver](../../hosted/cors/follow.omg) enforces a
shorter, preauthorized chain for HTTPS.

## Before sending

Call `cors.plan(@source, @destination, @context, method, author_fields)`
using successful canonical [URL targets](../../protocols/url). The source
identifies the initiating origin. Use uppercase methods. Supply exactly the
author-controlled fields that will be sent, one name and value per CRLF
line, excluding the start line and terminating empty line. An empty slice
is valid. Include author-provided Authorization and effective body content
type. Add browser-controlled fields separately. Replan on any change.

| Context | Trusted input |
| --- | --- |
| `mode` | SAME_ORIGIN, CORS or NO_CORS |
| `credentials` | `OMIT`, `SAME_ORIGIN_CREDENTIALS` or `INCLUDE` |
| `partition` | Top-level site and profile isolation key. Zero disables preflight reuse |
| `opaque_origin` | Serialize the initiating origin as null. Never reuse a permit for this identity |
| `cors_tainted` | Preserve CORS response tainting across redirects even when returning to the initiating origin |
| `force_preflight` | Require a preflight for cross-origin CORS, for example for an upload listener |

Handle `Plan.action` before any actual request.

* `DENY` stops the operation.
* `BASIC` identifies a same-origin request.
* `OPAQUE` allows a restricted no-cors request. Never expose the
  returned body, headers, status or URL to script.
* `CHECK` requires sharing checks on the actual response.
* `PREFLIGHT` requires a successful preflight or matching live permit
  **before** sending the actual request, then the same sharing checks.

Use `credentialed` as a ceiling on ambient credentials for the actual
request. Cookie and authorization policy still apply. `send_origin`
indicates the normal Origin requirement. For CORS send the returned
`origin` prefix through `origin_length`. Apply any additional referrer
or origin privacy rules to non-CORS requests in the browser.

## OPTIONS

A cached permit works only when `cors.reusable(@plan, @permit, now)`
returns true. Otherwise send OPTIONS to the authorized destination with
no cookies or other credentials and no automatic redirects. Send Origin,
Access-Control-Request-Method from the `method` prefix, and, if nonempty,
Access-Control-Request-Headers from `names.bytes[..names.length]`.
The latter is lowercased and sorted.

Call `cors.preflight(@plan, status, response_fields, now)` with the
complete final OPTIONS field section in the same CRLF format. Both
allow lists must parse even when the request needs no explicit method
or field match. A malformed list cannot authorize the request. Require
`permit.allowed` for this operation. A permit with zero lifetime can
satisfy its current request. Cache it only through the exclusive expiry.
Use monotonic seconds for both calls. The default lifetime is five
seconds and the cap is two hours. Keep permit records private, unchanged,
and associated with the validated response. Reuse requires the same
partition, origin, full destination URL, credential flag, method and
unsafe name list. Invalidate on network error or policy change.

## Sharing and exposure

After satisfying any preflight, call `cors.response(@plan, response_fields)`
on the actual response, including redirect and cached responses. A
successful OPTIONS exchange does not replace this step. `DENY` is a
network error to script. `OPAQUE` hides the response. `BASIC` and `CHECK`
pass this layer's sharing check. For every field separately require
`cors.exposed(@plan, response_fields, name)`. Set-Cookie and Set-Cookie2
are always hidden. Other credentialed response fields require explicit
exposure unless safelisted. Include credentials mode requires exact
Allow-Origin and lowercase Allow-Credentials true. A wildcard cannot
authorize an Authorization request field.

Enforce redirect budgets, cross-origin credential stripping, redirect
origin tainting, preflight dispatch and address authorization in the
caller. Never trust a Plan or Permit from a remote peer. This module
does not process service workers, mixed content, CSP, opaque response
blocking, private network access or navigation policy.

## Supported profile

Accept GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS. Reject forbidden
author names, method override names, duplicates and malformed fields.
At most 32 unique author names of 64 bytes each and 64 response fields
fit in separate 8,192-byte sections. Safelisted values have a 128-byte
limit. Duplicate rejection bounds their combined size below 1,024 bytes.
Range supports one forward byte interval with up to 18 decimal digits per
endpoint. Multiple CORS response fields with the same recognized name
are conservatively refused. Exposure names are limited to 64 bytes.

Run `make check-clients/cors` for native/Psi comparisons. The
[tests](tests.omg) cover request modes, unsafe names, byte limits,
opaque and tainted origins, credentials, preflights, expiry and exposure.

Use `make -f tests/cors/Makefile fetch` to run the [offline Fetch
comparisons](../../tests/cors/fetch/). They cover request fields,
preflight syntax and response exposure against selected Web Platform
Tests and Chromium byte observations.
