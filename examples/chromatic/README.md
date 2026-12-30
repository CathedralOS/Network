# Load a linked document inside Cathedral

This optional guest uses Chromatic's absolute URL parser, relative URL
resolver, origin serializer and CSS engine. It fetches a document from nginx, checks
both links and then fetches their contents on separate TCP connections.
The [default guest](../cathedral/) has no Chromatic dependency.

| Event | First decision | Next owner |
| --- | --- | --- |
| Start a navigation | [main.omg](main.omg) selects the linked profile | [build.omg](build.omg) binds `Application` to `LinkedPage` |
| Prepare the first GET | [target.omg](navigation/target.omg) canonicalizes the URL and checks origin and path | [client](../cathedral/service/client.omg) resolves the name and checks the address |
| Receive HTML | [document.omg](navigation/document.omg) reads the actual href and src values | [resolve](navigation/target.omg) joins both against the canonical document URL before any child GET |
| Fetch a resource | [broker](../cathedral/service/broker.omg) admits the exact next request | [application](main.omg) checks the response bytes before continuing |

The initial URL is `HTTP://OMEGA.INVALID:018181/base/../guide/start.html#fragment`.
The only origin is `http://omega.invalid:18181`. Every URL is limited to
256 bytes. The [pure tests](navigation/tests.omg) exercise credential,
scheme, path, query, truncation and origin refusals. A failed lookup clears
the output lengths. A rejected second link invalidates both requests.
Only the provider in the [guest service](../cathedral/service/) has the
network device.

| Input | Request path | Accepted body |
| --- | --- | --- |
| Initial URL | `/guide/start.html` | Up to 1024 bytes of the fixed markup shape |
| `../assets/theme.css#style` | `/assets/theme.css` | 8021 bytes, including a long CSS comment |
| `../assets/./mark.svg#badge` | `/assets/mark.svg` | 67 bytes, including the expected title |

The [stylesheet check](navigation/document.omg) verifies the entire
comment, then passes the returned selector and declarations to Chromatic.
The rule must match `body` and resolve to foreground `#224466`. The tests
also cover equivalent RGB syntax, nonmatching selectors and wrong colors.

This is a synthetic cleartext fixture with one DNS lookup, serial requests
and a 60-second guest deadline. Its two-attribute reader accepts one
literal document shape. Arbitrary HTML, redirects, rendering, TLS and
Internet navigation are outside this profile. For Chromatic's Linux HTTPS
fixtures, see its [hosted target](https://github.com/CathedralOS/Chromatic/blob/7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213/docs/hosted.md).

## Check without a guest

Use Network's pinned Omega, a sibling Cathedral checkout at
`65172782ec4fe021eda8d824b36bb743a72b5d00` and Git with SHA-256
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

## Boot with isolated peers

Follow [the guest procedure](../cathedral/README.md#build-the-kernel)
through the kernel and host utility builds. Add nginx and TShark to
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
compares each request line, Host, status and served byte count. TShark
checks media types, checksums and connection counts. The inspector
follows each SYN and compares the exported response with the served file.
Look under the printed guest directory in `build/network-guest/`.

| Boot | Evidence | TCP connections | Return |
| --- | --- | ---: | ---: |
| `allowed` | Document, stylesheet and badge verified | 3 | 0 |
| `refused` | DNS answered 10.0.2.9 | 0 | 12 |
| `duplicate` | Conflicting stylesheet Content-Type headers | 2 | 13 |
| `altered` | Final title changed without changing body length | 3 | 14 |
| `offorigin` | Second link points to another origin | 1 | 15 |

Every connection requires a rejected late page on a retired handle,
one deliberately dropped GET and a successful TCP retry. The stylesheet
must cross at least seven broker pages. The successful and altered runs
both require four closed handles and a provider release report.

## Verification

All six navigation tests passed on native and Psi with both the Network
compiler and the guest compiler. The staged guest passed the source
layout check with 1043 package edges, both 120-entry gate checks, 31
adapter tests and 12 socket tests. The isolated peers used nginx 1.26.3,
dnsmasq 2.91 and TShark 4.4.19 with the [same kernel and grants](../cathedral/)
as the default entry.

The 351600-byte x86-64 guest ELF ran in all five modes with the
returns and connection counts above. nginx observed exactly the expected
requests. TShark validated all IPv4, UDP and TCP checksums and identified
both Content-Type fields on the duplicate response. The inspector
extracted all nine served bodies byte-for-byte, including refused input.
