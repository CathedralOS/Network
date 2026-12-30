# Browser URL and IDNA differential

Run `make -f tests/url_interop/Makefile` from the repository root with
the pinned Omega compiler, jq 1.7, gzip and libidn2. The fixture is
offline. The [application](main.omg) has standard input, standard output,
process exit and the hosted IDNA provider. It has no network service.
Parsing a test URL never authorizes a request.

The [browser profile](../../hosted/idna/#preparing-browser-text) encodes
UTF-8 text in the request target. It deliberately retains strict HTTP(S)
authority checks. Compare the parsed origin with the **independent grant**
and authorize every endpoint and redirect before contact.

## Measured results

Debian 13 x86-64, libidn2 2.3.8 and libunistring 1.3.

| WPT resource | Same serialization | Both refused | Stricter refusal | Outside HTTP(S) profile |
| --- | ---: | ---: | ---: | ---: |
| urltestdata | 122 | 228 | 157 | 480 |
| toascii | 22 | 19 | 46 | 0 |
| IdnaTestV2 | 360 | 1115 | 1201 | 0 |

All 3750 fixture objects run. No admitted URL or domain produced a
different serialization or accepted a WPT failure. A match on this
subset does not establish full browser compatibility.

- [Projection](project.jq) preserves zero-based JSON array indexes
  including intervening comments. Absolute HTTP(S) spellings use
  `browser.prepare`. Relative cases with an HTTP(S) base use
  `browser.redirect` after preparing the base. Other inputs use absolute
  parsing. Compare origin when supplied and compare the concatenated
  origin and path, including an empty query and excluding fragments.
  Only the request target is sent to an HTTP peer.
- Both domain resources exercise `idna.domain` directly. WPT's generated
  IdnaTestV2 file already excludes several test classes described in
  its opening comments. In the two lone U+D900 inputs, replace the lone
  surrogate with U+FFFD for the UTF-8 interface. Preserve surrogate
  pairs. [Framing](frame.jq) uses byte lengths so embedded NULs and
  whitespace reach the implementation unchanged.
- [Comparison](compare.jq) checks unexpected admissions and changed
  serializations before assigning scope. For valid URLs, scope follows
  the reference protocol. For failed parses, count HTTP(S) spellings
  and relative inputs against HTTP(S) bases in scope. Other failures
  contribute only to the outside count.

## Divergences

[Membership](membership.tsv) records every source index by result.
Refuse changes until reviewed. `build/url_interop/divergences.jsonl`
lists each divergent input, base, expected and observed strings and
refusal status with non-ASCII text escaped. For example, inspect one
source case by its array index.

```sh
jq -ac 'select(.source=="urltestdata" and .index==154)' build/url_interop/divergences.jsonl
```

These differences reflect several policy choices.

- Credentials and credential-bearing redirect bases, browser recovery
  for missing slashes, whitespace trimming, backslashes, empty ports,
  port zero and ambiguous first-segment colons are refused.
- Malformed escapes, escaped ASCII controls, encoded hosts, noncanonical
  numeric addresses and trailing dots remain disallowed.
- Browser ToASCII permits many strings outside this DNS lookup profile.
  The provider enforces nontransitional lookup and A-label round trips.
  The transport also requires LDH labels, valid hyphen placement,
  nonempty labels and DNS length bounds. Symbols, empty labels and
  malformed A-labels account for many refusals. Review provider version
  changes against the exact case list.

## Inputs and licenses

The three compressed files are unmodified JSON from
[web-platform-tests at 542a238f](https://github.com/web-platform-tests/wpt/tree/542a238f92a317d1c6bb0e4a172f8d75904b3435/url/resources),
compressed with `gzip -9n`. The runner verifies the uncompressed bytes
against [SHA256SUMS](fixtures/SHA256SUMS). The [WPT license](fixtures/LICENSE.md)
covers the test resources. The derived IDNA data also carries the
[Unicode license](fixtures/UNICODE-LICENSE.txt).
