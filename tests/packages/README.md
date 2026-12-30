# Use Network from a different repository

Run `make packages` in Network for the catalog. Pick a package by the
caller’s task, for example `network_dns_client` to run a DNS transaction,
`network_dns_observe` to pair captured questions and replies, or
`network_hosted_http` for HTTPS over TCP. Choose `network_http3` for
QUIC with a dedicated or shared UDP socket. Each import retains its own dependency
graph and authority requirements.

## Pin a Git dependency

In an Omega build file import `{omega}/build/dependency.omg`. Inside the
build machine register a full commit and a package name. The example
uses the first commit with this expanded catalog. Select a reviewed
revision appropriate for your application.

```omega
_ = |dependency|::add(plan, |dependency|::from_source(Source::Git {
    repository: "https://github.com/CathedralOS/Network.git",
    revision: "fdf18ec174c8c818a0e8ceec524adb3c7b1a03f4",
    selection: PackageSelection::Named { package: "network_dns" }
}));
```

Import `{network_dns}/wire.omg` in your code. Use the same revision for
each selected member. Local dependencies inside that revision such as
`core/internet` resolve from that tree. No package receives socket access
through workspace membership. Hosted clients need the services declared
in their own build and the appropriate native providers on the target.
See the [HTTPS build](../https/build.omg) for an explicit service ceiling.

The catalog covers packages whose sources live in this repository or
the Omega distribution. Paths which depend on sibling Cathedral and
Cryptography checkouts stay local. For those, use the [setup and
verification instructions](../../docs/verification.md). New packages
need an entry in [the workspace](../../build.omg) to make their names
available through Git. `make verify` compares the catalog with the
tracked packages, including dependencies used only through other
packages. Run `make -f tests/packages/Makefile catalog` to check just
this list.

## Check a release

- `make -f tests/packages/Makefile local` verifies every member separately
  and runs [a DNS consumer](tests.omg) against local paths on native and
  Psi. The ordinary integration suite also runs this consumer.
- `make -f tests/packages/Makefile fetch PIN=$(git rev-parse HEAD)`
  explicitly contacts GitHub. Use a commit already published to Network.
  The recipe creates a fresh temporary project outside the checkout,
  replaces local source edges with named Git selections, then runs the
  same DNS test and builds the HTTPS, HTTP/3 and shared-socket applications. It leaves the
  project at the printed path for inspection.
- From that temporary project on an isolated loopback with both OpenSSL
  and nghttpd available, run `make -f tests/https/Makefile peers`.
  The independent peers exercise TLS, HTTP/1.1 and HTTP/2 including
  wrong-name, timeout and capacity refusals without fetching any more
  packages.
- With [quiche and ngtcp2](../../hosted/http3/README.md) available,
  run `make -f tests/http3/Makefile peers` in the same directory.
  The HTTP/3 exercise checks both IP families and different connections
  sharing a single source port. Use Network revision
  `dabba7778fd6a652e4510100bc179b49aaa40722` or a descendant for these builds.
