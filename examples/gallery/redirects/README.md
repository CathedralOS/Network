# Follow redirects in two guest readers

[Start with browse](../journey.omg). Two tasks use independent
[HTTP sessions](../../../integrations/cathedral/http/) on one private
nginx origin. Both follow redirects to a document, discover its three
links and verify each response. The image task also follows a redirect
from one badge to another. A refusal cancels that task's connection.
The guide still needs to fetch all four representations and close.

## From a response to the next GET

1. The [provider](../../resources/service/provider.omg) fixes the
   destination IP and port. DNS runs once before the readers start.
   Each reader gets one TCP connection to `http://omega.invalid:18184`
   and a budget of 16 GETs under the original deadline. The raw socket
   grant covers that service. Application code enforces path policy.
2. [fetch](../journey.omg) waits for a complete response and keeps
   its body private. [response.redirect](../../../clients/http/response.omg)
   returns the exact Location span for 301, 302, 303, 307 and 308.
   Missing, empty and duplicate locations refuse the hop. An intermediate
   body may contain up to 512 bytes. The connection must be reusable.
3. [advance](../../chromatic/navigation/redirect.omg) resolves the
   reference with Chromatic against the **immediately preceding** URL.
   [Gallery policy](../../chromatic/navigation/gallery.omg) checks the
   origin and asks Network to independently prepare the same transport
   path. The chain compares up to four canonical URLs, including the
   initial one. It strips fragments before comparing or sending. A
   refusal leaves the previous authorized target intact.
4. A 200 must match one bare media type. A document requires the final
   `index.html` path before link discovery. The stylesheet must yield the
   expected color, and the SVG title must name the final canonical URL.
   The large poster is the last GET. It requests connection close and
   requires EOF, so a redirect there is terminal.

Document hops stay in their initial `/cards/` or `/guide/` directory
and use the fixture names `start`, `path/next`, `two`, `three` or
`index.html`. A stylesheet or image stays in its original resource
class under `/cards/`. Each starts a new chain. The
[URL tests](../../chromatic/navigation/tests.omg) cover normalized
cycles, ports, unsupported schemes, credentials including an empty
userinfo, escapes, query strings and class changes. The
[HTTP tests](../../../clients/http/tests.omg) check field ambiguity,
unsupported statuses, trailers and truncated retained data.

This is an isolated HTTP/1.1 GET fixture. It has no credentials, cookies,
cached entries, credential forwarding, automatic retry, transport upgrade
or external network. There is no authorization for a new connection or
resolver query on a redirect.

## Reproduce

From the Network root, replay all captures with the inspector and gzip.
This reads local files only.

```bash
make inspect
make -f examples/gallery/redirects/peer.mk replay
```

For the live matrix use the [gallery prerequisites](../README.md#reproduce).
Run the staged check with Network's pinned compiler, then use the
[guest toolchain](../../cathedral/README.md#build-the-kernel) for both TAP
runs. Select `REDIRECTS=1` separately from `RELOAD=1`.

```bash
make -f examples/cathedral/Makefile check GUEST=gallery REDIRECTS=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=gallery REDIRECTS=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=gallery REDIRECTS=1 IP_VERSION=6
```

[The runner](../../sharing/tap.mk) boots one binary per family in seven
fresh namespaces. [The nginx configuration](nginx.conf) and
[fixture preparation](peer.mk) change the responses. The guide visits
`/guide/start`, `/guide/path/next` and `/guide/index.html`, then loads
the stylesheet, badge 2 and poster. The successful media task visits
`/cards/start`, `/cards/path/next`, `/cards/two` and `/cards/index.html`,
then loads the stylesheet, follows badge 1 to badge 3 and loads the poster.

## Results

Counts below cover the media task alone. The guide adds six GETs,
two redirects and four verified representations in every boot.

| IPv4 capture | IPv6 capture | GETs | Hops followed | Delivered | Guest exit | Outcome |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| [Follow](follow-4.pcap.gz) | [Follow](follow-6.pcap.gz) | 8 | 4 | 4 | 0 | Both sessions close with FIN |
| [Foreign](foreign-4.pcap.gz) | [Foreign](foreign-6.pcap.gz) | 2 | 1 | 0 | 53 | Network-path reference changes host |
| [Credentials](credentials-4.pcap.gz) | [Credentials](credentials-6.pcap.gz) | 2 | 1 | 0 | 53 | Same host with userinfo |
| [Ambiguous](ambiguous-4.pcap.gz) | [Ambiguous](ambiguous-6.pcap.gz) | 2 | 1 | 0 | 52 | Two Location fields |
| [Loop](loop-4.pcap.gz) | [Loop](loop-6.pcap.gz) | 2 | 1 | 0 | 54 | `.././start#again` repeats the first URL |
| [Limit](limit-4.pcap.gz) | [Limit](limit-6.pcap.gz) | 4 | 3 | 0 | 55 | Fourth document redirect |
| [Class](class-4.pcap.gz) | [Class](class-6.pcap.gz) | 6 | 3 | 2 | 53 | Image redirected to the stylesheet |

[Replay](capture.mk) checks the raw request stream byte for byte and
each response's status, media type, Location sequence and body. It
requires the guide's FIN exchange and a complete or abandoned media
flow as appropriate. A cancelled flow has no FIN or RST. Only its
observed prefix is checked and object export must fail. Live runs
also compare nginx logs, TShark request associations, guest delivery
and socket counters, cleanup and exit codes. An additional check on
development runs rejected substitutions of the target or duplicate
header case, changed hop or delivery counts, a false cancellation
record, a different logged GET, an altered exit and a changed SVG.

[Network 3de2442](https://github.com/CathedralOS/Network/commit/3de2442523ce1cb78494368bcec63ba072f8840b)
used the [same pinned guest and peers](../README.md#recorded-boots).
Each family passed 102 native and Psi comparisons before packaging.
Both ELF images occupied 503152 bytes. Per reader, `Reader` occupied
35688 bytes including the session, request and response storage,
9216-byte body buffer and four targets. This excludes the page and
temporary stack storage.
