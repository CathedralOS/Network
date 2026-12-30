# Run an HTTP client as its own Cathedral program

The [entry point](main.omg) takes a launch role, two channel handles
and a clock. The supervisor gives this worker one authenticated
conversation with the provider. Only the provider has VirtIO-net.
With launch argument zero the worker checks that it has no device, opens a one-request session,
fetches `http://omega.invalid:18184/asset` and accepts the response
after checking its status, closure and [all 8192 bytes](asset/response.omg).
The deadline is 4000 ticks on the PC kernel's 100 Hz clock.

The [Build](build.omg) imports the runtime, the [HTTP adapter](../../../integrations/cathedral/http/)
and the [HTTP client](../../../clients/http/). An application supplies
its own body policy. The provider must authorize the route independently.
This example has no filesystem, DNS, listener or device grant. The
channel gives it a TCP service to a fixed peer. The URL and asset pattern
are synthetic. The check cannot authenticate a public origin.

The [two-guest HTTP example](../../streams/guests/http.md) uses the
same program with two other launch arguments. Argument 1 asks for a
refused path before reading the asset on a second connection. Argument
2 answers the two requests through a provider-owned listener. A worker
receives only its existing IPC channel in all three roles. It cannot
choose its peer or bind a socket.

## Export the library

The [distribution recipe](../../../integrations/cathedral/distribution.mk)
reads the committed tree at `HEAD`, or at an explicit `NETWORK_REV`.
It ignores working changes and refuses an existing output path. From
the Network root, with a sibling Cathedral checkout and Network's usual
Omega compiler, run

```bash
make -f integrations/cathedral/distribution.mk check
work=$(mktemp -d)
make -f integrations/cathedral/distribution.mk export OUTPUT="$work/export" NETWORK_REV="$(git rev-parse HEAD)"
(cd "$work/export" && sha256sum -c network.sha256)
```

The check compiles the exported entry, verifies its exported symbol,
tests the response and server policies in native code and Psi, and exercises the
output guards. The export contains two source directories.

| Directory under `source/distribution` | Use |
| --- | --- |
| `libraries/network` | HTTP, IPC and their explicit local dependencies |
| `applications/network-reader/process` | The application, its asset policy and a 32-page stack request |

Use a fresh Cathedral source tree. Preserve these paths. To consume
the library from another application, point the Build's local
dependencies to `libraries/network/integrations/cathedral/http` and
`libraries/network/clients/http` relative to that application. Use
Cathedral's existing `platform/libraries/user-runtime` as `runtime`.

The [Cathedral builder](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/tools/packaging/user/builder/main.omg)
requires an application under `source/`. The [component packager](https://github.com/CathedralOS/Cathedral/blob/7298e36820cf19183926083de30a79b0edeaab95/tools/packaging/component/packager/main.omg)
walks local `location:` dependencies and rejects paths outside that
tree. Cathedral uses pinned Git packages in other builds. This input
walk cannot account for those sources. The export therefore includes
the local package directories and translates paths in Build manifests
only. It records the source revision in `network.commit` and the exported
file digests in `network.sha256`.

## Package without a boot

With the [guest build tools and environment](../../cathedral/#build-the-kernel),
run

```bash
make -f examples/cathedral/Makefile package-reader
```

The [packaging recipe](../../cathedral/reader.mk) creates an independent
archive of `$LAB/Cathedral` at HEAD. It checks the source layout, ABI and
every exported digest against the packager's input list. A platform
driver or lab dependency fails the check. Cathedral's standard
`build-user-root-options` produces the ELF, respecting the Build's
FXSAVE-compatible optimization policy. The recipe checks its receipt
and disassembly. It prints both the ELF path and its work directory.
Keep `build.txt`, `inputs.tsv` and the export for provenance.

This ELF expects the supervisor, provider and two existing IPC directions
from the [sharing launch](../../sharing/bundle.env). It is an application
component, with no desktop registration or ambient socket access.

## Boot both IP families

Use a regular Linux x86-64 account with the [isolated TAP prerequisites](../../sharing/tap.md)
and the [guest build tools](../../cathedral/#build-the-kernel). Use a
clean checkout for Network. Have a local Cathedral repository containing
commit `7298e36820cf19183926083de30a79b0edeaab95`. Set `GUEST_OMEGA`
to an absolute, clean checkout of Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2` with its matching library and
`target/release/omega` built using `cargo build --release --locked -j2 -p omega`.
This compiler supports the kernel's UEFI interrupt bindings. Keep the
ordinary Network compiler separate.

```bash
export QEMU OVMF LLVM_BIN DNSMASQ NGINX_BIN GUEST_OMEGA
make -f examples/cathedral/Makefile verify-reader CATHEDRAL=../Cathedral
```

This opt-in target uses local Git clones in a fresh short directory
under `TMPDIR` or `/tmp`. It verifies the historical compiler checkout,
builds the unmodified kernel, boots a smoke test, compiles the inspector
and runs three isolated nginx cases per family. It retains logs, images
and packet captures. Keep both source repositories available while using
these local shared clones. With a matching kernel and inspector already
built in the [guest lab](../../cathedral/), one family can run directly.

```bash
make -f examples/cathedral/Makefile tap GUEST=resources SEPARATE_READER=1 IP_VERSION=6
```

| Case | Asset worker | Concurrent manifest application | Supervisor exit |
| --- | --- | --- | ---: |
| `resources` | Verifies 8192 bytes | Fetches manifest, stylesheet and SVG | 0 |
| `reader-altered` | Refuses the last byte changed from `e` to `X` | Finishes all three requests | 4 |
| `encoded` | Verifies 8192 bytes | Rejects unsupported content coding | 26 |

On Network `b22e486034d99a0a032464e42d60b5ffd8536691` both families passed
132 native/Psi comparisons each and all six boots. The reader ELF
was 93,552 bytes and the supervisor/provider ELF was 503,152 bytes.
All 119 exported files matched the corresponding dependency digests.
The worker reports acceptance or refusal on serial. Resource cost
records belong to the supervisor and provider in this profile.

Replay the [IPv4](altered-4.pcap.gz) and [IPv6](altered-6.pcap.gz)
altered responses with `make integration`. The [peer checks](../peer.mk)
compare the exact payload and the other application's three requests.
Replay establishes the wire data. Only a live boot verifies the two
images, the device denial and the application outcomes.
