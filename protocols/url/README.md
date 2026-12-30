# HTTP request targets and redirects

The pure `network_url` package prepares a single transport input from an
ASCII HTTP(S) URL. It has no resolver, socket or filesystem authority.

```omega
use {network_url}/target.omg as url;

let first: |url|::Target = |url|::prepare("https://Example.test:443/a/b?q#section");
let next: |url|::Target = |url|::redirect(@first, "../c");
```

Only `status == OK` permits reading the fields. Take each array prefix
through its corresponding exclusive `_length`. All lengths count bytes.

| Field | Meaning | First example |
| --- | --- | --- |
| `tls`, `port` | Required transport and numeric port | true, 443 |
| `host` | Lowercase ASCII name or canonical literal without brackets | example.test |
| `host_kind` | DOMAIN, IPV4 or IPV6 | DOMAIN |
| `address` | Numeric network-order octets for a literal, four or sixteen | unused |
| `authority` | HTTP host value including brackets and nondefault port | example.test |
| `origin` | Scheme and authority without a trailing slash | https://example.test |
| `path` | Origin-form request target including any query, excluding fragment | /a/b?q |

The example resolves the second path to `/c`. An empty or fragment-only
Location preserves the prior request target. A query-only Location replaces
the query. Absolute paths, merged relative paths, network-path references
and absolute HTTP(S) targets are supported. Encoded dots participate in
dot-segment removal. Other valid escapes, empty segments, repeated slashes
and query bytes are preserved.

## Trust contract

Pass an unmodified successful target to `redirect`. Never deserialize a
Target supplied by an untrusted party. These are public data structures.
Parsing conveys no permission to use a URL or inherit credentials.

Check the resulting scheme, host, port and path against policy before
resolution. Authorize the actual connection address separately, including
literal addresses and every resolver result. A redirect can change the
origin or downgrade TLS. Reapply those checks and the redirect budget on
every hop. Never carry credentials across origins implicitly. Use the
returned component bytes directly. Reinterpreting a path as another URL
or decoding its escapes before policy checks can change its meaning.

The profile intentionally rejects credentials, empty and zero ports,
control characters, whitespace, backslashes, malformed escapes, encoded
ASCII controls, percent-encoded hosts, empty labels, trailing domain dots,
legacy integer IPv4 spellings, numeric final domain labels and IPv6 zones.
IPv6 literals require brackets and serialize with the longest zero run
compressed, choosing the first tie. IPv4 octets require canonical decimal.
The domain grammar is ASCII letters, digits, hyphens and dots. An existing
ASCII A-label is treated as an opaque DNS spelling. This layer does no
IDNA validity or display-name checks.

`UNSUPPORTED` includes non-ASCII input and unsupported schemes. `INVALID`
covers malformed or refused components. `LIMIT` includes input or merged
URL exceeding 8,192 bytes and paths exceeding 4,096 bytes during assembly.
Host names are limited to 253 bytes and labels to 63. There is no browser
error recovery, opaque-origin model, privileged URL store or navigation
engine. Keep browser-specific parsing and policy in the caller.

Run from the root.

```sh
omega build --compare-tests --build-dir build/url protocols/url/build.omg
```

## Secure WebSocket targets

Use [secure_websocket](target.omg) for extended CONNECT over HTTP.
Pass a canonical `wss://` DNS URL including the path. The result
contains the HTTPS scheme, origin, authority and request path used
in the HTTP fields. A spelling that would be changed by normalization
fails. Callers must independently authorize both the exact WSS URL and
its initiating HTTPS origin before using any endpoint.
