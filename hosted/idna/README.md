# Hosted IDNA lookup

`network_hosted_idna` converts UTF-8 domain names to ASCII for lookup.
It delegates Unicode processing to libidn2 on Linux x86-64. It requires
foreign code execution and has no network or filesystem services.
The pure [URL package](../../protocols/url) remains usable on its own.

```omega
use {network_hosted_idna}/idna.omg;
use {network_url}/target.omg as url;
use {network_url}/host.omg as hosts;

let name: |hosts|::Host = |idna|::domain("Bücher.example");
let first: |url|::Target = |idna|::prepare("https://Bücher.example:443/a/b");
let next: |url|::Target = |idna|::redirect(@first, "//faß.test:8443/path");
```

Check `name.kind == |hosts|::DOMAIN` before taking the `name.length`
prefix of `name.bytes`. This example returns `xn--bcher-kva.example`.
A zero kind means refusal, including a provider error or a numeric host.

Check each target's `status == |url|::OK` before using its fields. In this
example the first origin is `https://xn--bcher-kva.example` and the new
origin is `https://xn--fa-hia.test:8443`. Supply only an unchanged
successful result of this API as the redirect base. A plain ASCII parser
can accept opaque A-labels without IDNA validation.

## Preparing browser text

Use [browser.omg](browser.omg) for the opt-in UTF-8 path and query
profile. The existing `idna.prepare` and `idna.redirect` retain the
strict ASCII path contract.

```omega
use {network_hosted_idna}/browser.omg;
use {network_url}/target.omg as url;

let first: |url|::Target = |browser|::prepare("https://Bücher.example/雪 中?q='λ'");
let next: |url|::Target = |browser|::redirect(@first, "../é");
```

Check each status before consuming any fields or using a result as a
base. Here the ASCII origin is `https://xn--bcher-kva.example`.
The first request target is `/%E9%9B%AA%20%E4%B8%AD?q=%27%CE%BB%27`
and the next is `/%C3%A9`.

**Parsing grants no permission.** Before each use compare the resulting
scheme, origin and request target with independent policy. Apply HSTS,
redirect and cookie checks where required. Authorize resolved endpoints
independently. Never reuse the origin grant for a different host.

The helper separates the authority before escaping text. It preserves
existing escapes and encodes UTF-8 path and query bytes as uppercase
percent escapes. It also encodes interior spaces, quotes and angle
brackets, path backticks, braces and carets, and apostrophes in HTTP(S)
queries. The fragment is excluded from the request. Leading or trailing
spaces, ASCII controls, backslashes, malformed escapes, mapped numeric
hosts and user information remain disallowed. The 8192-byte input and
4096-byte request-target limits also apply after encoding.

See the [offline WPT comparison](../../tests/url_interop/) for supported
cases and exact divergence indexes.

## Trust and limits

* Split authority using ASCII delimiters first. Only the domain component
  is converted. The provider receives a NUL-terminated copy of at most
  1,024 UTF-8 bytes. Reject embedded NULs, malformed UTF-8 and ASCII
  characters outside letters, digits, hyphens and dots before lookup.
* Use libidn2 nontransitional TR46 lookup, NFC normalization and A-label
  round-trip checks. Unicode mappings and accepted characters depend on
  the installed library. Recheck the ASCII result as a strict domain with
  at most 253 bytes and 63 bytes per label. Reject mapped delimiters
  other than label separators and all mapped IP literals. Canonical
  ASCII IPv4 and bracketed IPv6 URLs use the pure literal parser.
* The ASCII URL profile still applies to the remaining components. Supply
  any non-ASCII path or query bytes as percent escapes. The URL byte
  limit of 8,192 applies both before and after host replacement.
  `LIMIT` includes oversized input or expansion. Provider refusals and
  invalid names yield `INVALID`.
* Compare the resulting ASCII components to policy before each use.
  Authorize the destination address independently. A redirect requires
  fresh checks, including scheme, port and credentials. Unicode mapping
  provides no confusable detection or display safety. No operation
  resolves a name, follows a redirect, grants permission or sends data.

## Offline checks

Install the runtime `libidn2.so.0` and glibc. From the root run
`make idna` for the native executable and `make check-protocols/url` for
the pure native/Psi comparisons. [The test build](../../tests/idna/build.omg)
shows the required dependency edges. The executable exits zero on success
or reports the first failing group as its exit code.

The five accepted conversion vectors in [main.omg](../../tests/idna/main.omg)
were also checked independently with Node's WHATWG `domainToASCII`. The
refusal vectors exercise this package's stricter domain and transport
profile. Node is unnecessary at build and test time.
