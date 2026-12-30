# One guest request, one hosted HTTPS origin

A Cathedral application can ask its [network provider](../service/dispatch.omg)
for one fixed HTTP asset. A separate Linux process uses
[direct.get](../../../hosted/routed_https/direct.omg) and OpenSSL 3 to
retrieve that asset from a local nginx TLS server.

**Only the Linux process verifies the HTTPS origin.** The guest
connection uses cleartext DNS and HTTP on a private TAP. Anyone who can
control Linux, QEMU or the virtual link can read or replace the guest
response. The fixture exercises a delegated fetch. It cannot supply a
secure browser origin, protect credentials or authenticate Linux to
Cathedral. Use only synthetic data and isolated local peers.

## What each side authorizes

1. The [supervisor](../lookup.omg) has a Cathedral IPC channel and no
   device. Its provider requires a fresh direct DNS reply for the
   preselected address and checks the request bytes. The supervisor
   independently verifies the answer. The guest opens the TCP stream
   from port 41932 to port 18184.
2. [Linux](main.omg) listens on one exact TAP address. It accepts one
   TCP flow from the fixed guest address and port, then checks a
   [96-byte request](transfer.omg) for `GET /asset` and
   `Host: omega.invalid:18184`. The address and port checks constrain
   this isolated fixture. They provide no cryptographic identity.
3. [The origin call](origin.omg) has a literal URL,
   `https://omega.invalid:18443/asset`. The only endpoint candidate
   is `127.0.0.1:18443` or `[::1]:18443`. The trusted launcher selects
   the family, a replacement CA file and whether the endpoint has a
   grant. The direct path makes no resolver query. The upstream
   request is independently constructed. Guest headers and addresses
   never supply a URL, resolver, trust anchor or endpoint.
4. OpenSSL on Linux supplies cryptographic randomness and uses the
   host's calendar clock for certificate validity. The client checks
   the chain and DNS name. SNI and HTTP retain `omega.invalid`.
   [nginx](nginx.conf) offers TLS 1.3 only. The gateway publishes a
   200 response only after one authorized attempt, verified TLS 1.3,
   upstream HTTP 200 and exactly 8192 body bytes. The [guest](../consumer.omg)
   checks the complete repeated `resource` pattern independently.
5. A rejected grant or failed TLS handshake yields a fixed 502 with
   no body. The guest reports that exact failure and exits with status
   10 after waiting for the provider to release its grant and device.
   Only an incomplete exchange triggers task cancellation. Other
   unexpected transport, status or size failures fail the
   run. There is no redirect, retry, proxy or plaintext fallback to
   the origin. The provider verifies the channel, byte accounting and
   release independently of the application's HTTP decision.

The [build](build.omg) links the existing routed HTTPS package, which
also declares a name-resolution service for other entry points. The
launcher, native provider, filesystem and environment are trusted.
Run the gateway only through these recipes. The binary itself does
not create a namespace. The one-shot process accepts no second
command. An extra byte in the final read rejects the request. Once
96 exact bytes have arrived, later bytes cannot change the selected
operation. There is no protocol for cancellation of an already
started fetch or revocation during its five-second monotonic budget.
Each nonblocking transfer waits at most three seconds per poll and
has 128 attempts. The launcher imposes a 105-second process limit,
including a 90-second accept wait.

## Run with Linux clients

From the Network root use Linux x86-64, Bash, GNU Make, iproute2,
unprivileged user and network namespaces, strace, socat, OpenSSL 3,
nginx with TLS and Omega with its matching library. Set `NGINX_BIN`
and `SOCAT` to absolute paths if needed. The [check](Makefile) verifies
and builds the gateway. Each input runs in a new namespace with a
single loopback interface. It uses the same synthetic addresses as
the guest.

```bash
make -f examples/resources/gateway/Makefile check
```

For each IP family a valid request must get exactly one complete
response. A changed path, different Host, absolute URI and different
source port must each leave the client empty, the process connect
trace empty and the server access log empty. Three more checks
reach the approved origin exactly once. An HTTP 307 to another
authority, a seven-byte body and an 8193-byte body each leave the
client empty. The command prints the evidence directory.

## Boot the guest

Prepare the [kernel, guest compiler and inspector](../../cathedral/README.md#build-the-kernel)
including the kernel smoke test. Follow the [private TAP setup](../../sharing/tap.md)
with IPv6 router advertisements available for the second command.
Use the same pinned guest compiler for the gateway, inspector, tools
and application. Rebuild the gateway after any host source change.

```bash
cd "$NETWORK"
make -f examples/resources/gateway/Makefile check
make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 ORIGIN_TLS=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources SERVICE=1 ORIGIN_TLS=1 IP_VERSION=6
```

Each boot has a fresh private network namespace, only loopback and
the synthetic TAP, and no external route. The [launcher](origin.mk)
generates local fixture identities, uses the host clock, checks the
expected certificate verdict separately with `openssl verify` and
removes the temporary private keys after setup. A normal leaf lasts
one day. The expired leaf was issued for 2020 through the first
instant of 2021. Never reuse any fixture key or CA.

| Mode | Linux observation | Origin HTTP requests | Guest response |
| --- | --- | --- | --- |
| `trusted` | One loopback connect, authorized TLS 1.3, matching SNI and Host | One GET | 200, 8192 bytes |
| `untrusted` | One handshake, unrelated trust root | Zero | 502, empty |
| `wrongname` | One handshake, certificate for `other.invalid` | Zero | 502, empty |
| `outdated` | One handshake, expired leaf | Zero | 502, empty |
| `nogrant` | Valid certificate configuration, zero connect calls | Zero | 502, empty |

Inspect `build/network-guest` in each printed guest work directory.
For example, compare `wrongname/verify.log`, `wrongname/connect.log`,
`wrongname/gateway.log`, `wrongname-http.log`, `wrongname/access.log`
and `wrongname.log`. The gateway reports generic TLS failure. The
independent certificate check distinguishes the causes. The live
[checks](check.mk) require the expected Linux evidence, guest exit
and channel retirement. [TShark and inspect](../dns/service.mk)
compare packet fields, checksums and payloads on the TAP.

## Recorded runs

The ten captures come from Network
[`4a5ca17`](https://github.com/CathedralOS/Network/commit/4a5ca17e9352f5378f601b44c061123efc187311),
Cathedral `cca8bf49` and Omega `e1b53fc4`. The Linux host used nginx
1.26.3 and OpenSSL 3.5.7. Both 404848-byte guest builds passed 106
native and Psi comparisons each. The two trusted boots each made one
GET. The six certificate failures reached TLS with zero HTTP requests.
The two refused grants made no connect calls. All eight negative
boots reported an empty 502, confirmed a normal provider exit and
returned 10 from the application. The live runner records digests for
the inspector, gateway, guest ELF, bundle and kernel in `build.txt`.

## Replay offline

```bash
make inspect
make -f examples/resources/dns/service.mk replay-gateway
read -r query reply syn answer reset http <build/gateway-trusted-6.frames
build/inspect/inspect build/gateway-trusted-6.pcap --follow "$http" --full --http
```

The captures include the guest DNS transaction, TCP handshake, entire
cleartext request and response and both FIN exchanges. Replay checks
the exact bytes. It cannot distinguish the four 502 causes or prove
that TLS ran on the other link. Use the live checks for that evidence.
See [guest TLS requirements](../../cathedral/tls.md) for what still
blocks a verified connection inside Cathedral.
