# Load a linked document inside Cathedral

This optional guest uses Chromatic's absolute URL parser, relative URL
resolver, origin serializer and CSS engine. It follows one nginx redirect,
checks two document links and uses a private cookie jar to send a
credential only to the stylesheet. It revalidates the stylesheet before
applying its color. Each GET uses a fresh connection.
The [default guest](../cathedral/) has no Chromatic dependency.

| Event | First decision | Next owner |
| --- | --- | --- |
| Start a navigation | [main.omg](main.omg) selects the linked profile | [build.omg](build.omg) binds `Application` to `LinkedPage` |
| Prepare the first GET | [target.omg](navigation/target.omg) canonicalizes the URL and checks origin and path | [client](../cathedral/service/client.omg) resolves the name and checks the address |
| Follow HTTP 302 | [session.omg](navigation/session.omg) checks the redirect before storing a session cookie | [cookie jar](../../clients/cookies/) selects the applicable credentials for each request |
| Receive HTML | [document.omg](navigation/document.omg) reads the actual href and src values | [resolve](navigation/target.omg) joins both against the canonical document URL before any child GET |
| Reload CSS | [reload.omg](navigation/reload.omg) asks the [private cache](../../clients/cache/) for the validator | [validate](main.omg) checks the 304 and associates it with the pending request |
| Fetch a resource | [broker](../cathedral/service/broker.omg) admits the exact next request | [application](main.omg) checks the response bytes before continuing |

The initial URL is `HTTP://OMEGA.INVALID:018181/base/../entry#fragment`.
The only origin is `http://omega.invalid:18181`. Every URL is limited to
256 bytes. The [pure tests](navigation/tests.omg) exercise credential,
scheme, path, query, truncation and origin refusals. A failed lookup clears
the output lengths. A rejected second link invalidates both requests.
Only the provider in the [guest service](../cathedral/service/) has the
network device.

| Input | Request path | Accepted body |
| --- | --- | --- |
| Initial URL | `/entry` | HTTP 302 with one Location and one Set-Cookie |
| `/guide/start.html#document` | `/guide/start.html` | Up to 1024 bytes of the fixed markup shape |
| `../assets/theme.css#style` | `/assets/theme.css` | 8021 bytes, including a long CSS comment |
| Conditional GET | `/assets/theme.css` | HTTP 304 with the same ETag and no body |
| `../assets/./mark.svg#badge` | `/assets/mark.svg` | 67 bytes, including the expected title |

The [session](navigation/session.omg) accepts a single host-only,
HttpOnly, SameSite=Strict session cookie scoped to `/assets/theme.css`.
It resolves the Location through Chromatic, checks the allowed origin
and exact document path, then uses Network's strict transport URL and
cookie packages. The jar must select no cookie on the page or badge and
exactly `theme=ink` for the stylesheet. The provider independently checks
all five request byte strings. A synthetic epoch plus guest ticks supplies
the clock for this fixture. Persistent cookies are refused. The session
closes on every path.

The [reload](navigation/reload.omg) uses one private cache slot for a
single stylesheet and credential state. The initial HTTP 200 stays in
caller-owned storage. The cache sees the complete request and response
fields and selects the ETag to send in If-None-Match on a fresh connection.
nginx handles the conditional request. The client accepts one associated
304 with a matching ETag. Reusing a consumed decision, receiving a changed
validator or failing validation stops the load before the badge. This
fixture always revalidates and discards the entry after one use.

The [stylesheet check](navigation/document.omg) verifies the entire
comment, then passes the returned selector and declarations to Chromatic.
The rule must match `body` and resolve to foreground `#224466`. The tests
also cover equivalent RGB syntax, nonmatching selectors and wrong colors.

This is a synthetic cleartext fixture with one DNS lookup, serial requests
and a 60-second guest deadline. Its two-attribute reader accepts one
literal document shape. Arbitrary HTML, multiple redirects, rendering, TLS and
Internet navigation are outside this profile. For Chromatic's Linux HTTPS
fixtures, see its [hosted target](https://github.com/CathedralOS/Chromatic/blob/7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213/docs/hosted.md).

The [gallery](../gallery/) shares this navigation package. See
[gallery.omg](navigation/gallery.omg) for ordered resource discovery,
same-origin checks and validation of each linked representation.
That guest uses a separate stream per reader on a private TAP.

## Check without a guest

Use Network's pinned Omega, a sibling Cathedral checkout at
`cca8bf49a568db15db102940f8e359f5017e2a3a` and Git with SHA-256
repository support. From the Network root, create a separate sibling
Chromatic checkout once.

```bash
revision=7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213
test ! -e ../Chromatic && test ! -L ../Chromatic || exit 1
git init --object-format=sha256 ../Chromatic
git -C ../Chromatic fetch --depth=1 https://github.com/CathedralOS/Chromatic.git "$revision"
git -C ../Chromatic checkout --detach FETCH_HEAD
test "$(git -C ../Chromatic rev-parse HEAD)" = "$revision"
```

Run the [pure tests](navigation/tests.omg), verify the direct consumer
and check a staged archive.

```bash
timeout 240 omega build --compare-tests --build-dir build/chromatic-target examples/chromatic/navigation/build.omg </dev/null
timeout 180 omega --check --verify --target linux_x86_64 examples/chromatic/build.omg </dev/null
make -f examples/cathedral/Makefile check GUEST=chromatic
```

The [application Build](build.omg) selects the Cathedral kernel provider.
The [navigation Build](navigation/build.omg) keeps the URL and CSS tests free of
device and kernel bindings. The staged check verifies the Chromatic
revision and archives its committed sources.

### Compile all four guest entries

With the same sibling checkouts, Network's compiler and GNU readelf,
run the [CI check](../../.github/workflows/verify.yml) locally.

```bash
make -f examples/cathedral/Makefile check-browser
```

The [recipe](../cathedral/Makefile) stages four separate source trees.
It compiles this linked document and the [gallery](../gallery/) with
[reset on early close](../gallery/reset/) for IPv4, then the [private cache](../gallery/reload/) and
[redirect chains](../gallery/redirects/) for IPv6. It checks the
exported `omega_app_step` in each x86-64 shared library and compares
the navigation and gallery cache tests on native and Psi. The check
ends before packaging or booting and needs no device access. The
existing TAP exercises cover the gallery on both address families.

## Boot with isolated peers

Follow [the guest procedure](../cathedral/README.md#build-the-kernel)
through the kernel smoke test. Add nginx, GNU touch and TShark to
`PATH`. For an extracted nginx, export `NGINX_BIN` with its absolute path.
The Chromatic checkout stays beside Network.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=chromatic
```

The [guest recipe](../cathedral/guest.mk) runs navigation tests, packages
the ELF and creates a fresh user and network namespace per boot. Only
the caller's uid is mapped there. The [nginx configuration](nginx.conf)
uses that namespace's loopback. Its per-boot directory holds the fixture
files, temporary storage and access log. The [peer recipe](peer.mk)
compares each request line, Host, status, byte count and synthetic Cookie.
The access logs and captures include this fixture value. Use only the
provided synthetic data. The recipe fixes the CSS file's modification time
so nginx generates a repeatable ETag. TShark checks Location, Set-Cookie,
media types, 304 validators, checksums and connection counts. The inspector
follows each SYN and compares the exported response with the served file
or confirms the empty 304.
Look under the printed guest directory in `build/network-guest/`.

| Boot | Evidence | TCP connections | Return |
| --- | --- | ---: | ---: |
| `allowed` | Document, stylesheet and badge verified | 5 | 0 |
| `refused` | DNS answered 10.0.2.9 | 0 | 12 |
| `duplicate` | Conflicting stylesheet Content-Type headers | 3 | 13 |
| `altered` | Final title changed without changing body length | 5 | 14 |
| `offorigin` | Second link points to another origin | 2 | 15 |
| `foreign` | Redirect points to another origin | 1 | 15 |
| `mismatch` | HTTP 304 changes the stylesheet ETag | 4 | 13 |
| `broad` | Redirect sets an overbroad cookie path | 1 | 15 |

Every connection requires a rejected late page on a retired handle,
one deliberately dropped GET and a successful TCP retry. The stylesheet
must cross at least seven broker pages. The successful and altered runs
both require six closed handles and a provider release report.

## Verification

The measurements below cover [Network #195](https://github.com/CathedralOS/Network/pull/195).
See [the four-profile run](../concurrent/README.md#build-and-verification)
for the later service with concurrent sockets.

All nine navigation tests passed on native and Psi with both the Network
compiler and the guest compiler. The staged guest passed the source
layout check with 1049 package edges, both 120-entry gate checks, 31
adapter tests and 12 socket tests. The isolated peers used nginx 1.26.3,
dnsmasq 2.91 and TShark 4.4.19 with the [same kernel and grants](../cathedral/)
as the default entry.

The 413040-byte x86-64 guest ELF ran in all eight modes with the
returns and connection counts above. nginx observed exactly the expected
requests. TShark validated all IPv4, UDP and TCP checksums and identified
both Content-Type fields on the duplicate response. The inspector
extracted all eighteen served bodies byte-for-byte and identified three empty 304s.
