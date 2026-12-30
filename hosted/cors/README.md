# HTTPS GET with browser sharing checks

`network_hosted_cors` connects the [pure CORS policy](../../clients/cors)
to the Linux [HTTPS provider](../http). A call performs at most one
credential-free OPTIONS exchange and one GET. Both use the same authorized
HTTPS URL, verified TLS and no automatic redirects.

## Privileged caller

Pass `browser.get` the following trusted inputs in order.

* The independent serialized HTTPS origin grant for GET and a separate
  boolean granting OPTIONS at that origin. Never derive either from
  content or the requested URL.
* Unchanged successful source and destination URL targets and the
  browser-computed CORS Context. The source is the initiating origin.
  Only trusted application policy may provide the context and grant.
* Values for Accept, Accept-Language and X-Requested-With. Empty values
  omit these fields. Each accepts up to 256 printable ASCII bytes without
  surrounding whitespace. These values are validated before any contact.
* A caller-selected Cookie field value, limited to 4,096 printable ASCII
  bytes. Pass an empty slice when absent. A nonempty cookie requires a
  credentialed plan. Apply cookie policy before the call. The caller
  owns cookie storage. This API does not process Set-Cookie effects.
* A trusted absolute CA bundle path or an empty slice for the system
  trust store, a timeout in seconds from 1 to 300 and a mutable body slice.

The authorized origin comparison is exact. The host controls name
resolution and outbound connections. This API cannot enforce destination
IP restrictions or a total wall-clock deadline. Apply independent
sandboxing and supervision when needed. Permissions include foreign
code execution, reading trust material and the network services used
by the HTTPS provider. Keep this interface out of untrusted script code.

## Results

Only `OK` permits reading `status`, the first `length` body bytes and
`fields[..field_length]`. Fields form a CRLF section filtered by
response exposure rules. For `OPAQUE`, expose no status, fields or body
to the caller's script environment. Map all other outcomes to a network
error for script. The distinctions between REFUSED, PREFLIGHT_FAILED,
SHARING_FAILED, REDIRECT, TRANSPORT_FAILED and LIMIT are private
diagnostics for the browser.

The client never follows a 3xx response, including on OPTIONS. A failed
preflight stops before the GET. A denied or opaque response stays in
private scratch space and does not overwrite the caller's output. The
body limit is 65,536 decoded bytes, or 16,384 discarded bytes for
OPTIONS. Response fields must fit 8,192 bytes. Each required preflight
is performed anew. No browser permit store, redirects, cache reuse or
credential forwarding is implicit.

## Local TLS evidence

Run from the repository root with nginx, OpenSSL 3, glib-networking
and libsoup 3 installed.

```sh
make -f tests/cors/Makefile
make -f tests/https/Makefile
```

The first target runs [the Omega client](../../tests/cors/main.omg)
against a temporary TLS nginx listener on 127.0.0.1 port 30570. Use
`NGINX_BIN=/absolute/path/to/nginx` to select a specific binary.
The [expected log](../../tests/cors/expected.txt) checks the complete
ordered request sequence, including no contact on five local refusals,
no GET after rejected or redirected OPTIONS, and cookies only on
authorized credentialed GETs. A successful credentialed preflight still
requires Allow-Credentials on the actual response. The client also checks duplicate origin headers,
exposure, redirects, body limits and opaque responses. The second target
exercises existing HTTP/1.1, HTTP/2 and concurrent provider behavior.
