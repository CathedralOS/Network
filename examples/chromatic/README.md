# From a Chromatic URL to a Cathedral broker flow

This optional userspace entry takes a URL through Chromatic's absolute
URL parser and origin serializer. The ordinary [guest](../cathedral/)
has no Chromatic dependency.

Start at [main.omg](main.omg). The supervisor prepares a request. The
device task skips URL handling. Both enter [the shared service](../cathedral/service/entry.omg).
The kernel's device grant decides which task can drive the interface.
The [broker](../cathedral/service/broker.omg) checks the DNS message,
address and HTTP request independently before opening a socket.

| Input | Decision |
| --- | --- |
| `HTTP://OMEGA.INVALID:018181/base/../stream#fragment` | Resolve `omega.invalid`, send `GET /stream` with `Host: omega.invalid:18181` |
| Credentials, another origin, an unsupported scheme, a different path or a query | Refuse before issuing a DNS request |
| A DNS reply naming 10.0.2.9 | Close the DNS flow and return 12 without TCP |
| An altered HTTP body | Check all 8192 bytes and return 14 |

[Target selection](navigation/target.omg) accepts at most 256 bytes
and conservatively rejects any literal `@`. It requires a ready HTTP
record, the exact canonical origin and path and no query. Failure clears
both output lengths. Neither URL normalization nor DNS grants authority.

This is a cleartext, synthetic loopback fixture. It exercises URL handling
and networking inside Cathedral. It excludes TLS, arbitrary site navigation,
HTML parsing and rendering. For Chromatic's Linux HTTPS fixtures, see
its [hosted target](https://github.com/CathedralOS/Chromatic/blob/7ac471bea50a08e12631ebc7dc66afb68a756626250dd72df65a624a455e0213/docs/hosted.md).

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
The [navigation Build](navigation/build.omg) keeps the URL tests free of
device and kernel bindings. The staged check verifies the Chromatic
revision and archives its committed sources.

## Boot with isolated peers

Follow [the guest procedure](../cathedral/README.md#build-the-kernel)
through the kernel and host utility builds. Then select the URL entry.

```bash
make -C "$NETWORK" -f examples/cathedral/Makefile smoke GUEST=chromatic
```

The target runs the navigation tests before packaging. Each boot must
report `Chromatic origin and URL verified` exactly once. Both HTTP runs
must reject the stale page, recover the omitted TCP request, account
for every broker page and release the grants.

## Verification

The three navigation tests passed native and Psi with both the regular
Network compiler and the guest compiler. The staged build checked 1043
source edges, the two 120-entry gate tables, 31 adapter and 12 socket
tests. The 302448-byte user ELF ran on the 65172782 kernel with the
same grants as the standard entry. The isolated boots returned 0, 12
and 14. TShark accepted all IPv4, UDP and TCP checksums. The inspector
extracted both 8192-byte HTTP bodies byte-for-byte as in the fixtures.
The staged Chromatic source matched the pinned checkout.
