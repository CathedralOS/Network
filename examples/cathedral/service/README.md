# Guest fetch service

For the four profiles below the kernel starts the same ELF twice with
different grants. Start at
[entry.omg](entry.omg). A task with the device runs the provider. The
device-free supervisor obtains a channel to that task and runs
`Application::run`. Each [native Build](../build.omg) selects a kernel
and an application. The [service Build](build.omg) imports the runtime,
driver, broker and shared-page contracts.

| Build | Application | Provider schedule |
| --- | --- | --- |
| [Default](../build.omg) | [FixedRequest](../main.omg) | DNS, stream |
| [Concurrent](../../concurrent/build.omg) | [Concurrent](../../concurrent/main.omg) | DNS, one pair of HTTP requests |
| [Events](../../events/build.omg) | [LiveEvents](../../events/main.omg) | DNS, subscribe, resume, stop |
| [Chromatic](../../chromatic/build.omg) | [LinkedPage](../../chromatic/main.omg) | DNS, redirect, HTML, stylesheet, validation, badge |

[tasks.omg](tasks.omg) transfers the channel rights and checks DNS
for two application tasks plus one provider. It calls the selected
`Applications` implementation. The [stream profile](../../streams/main.omg)
uses that launch to connect two [stream clients](../../../integrations/cathedral/streams/)
to separate Linux peers through the same device owner.
The [resource guest](../../resources/) uses the same launch for two
HTTP sessions with independent budgets. It enables [idle waits](idle.omg)
for the address exchange, DNS and the HTTP provider. See the
[packet and CPU measurements](../../resources/waiting.md) for the
polling interval and tradeoffs. The other guests keep polling.

The [sharing profile](../../sharing/) starts a third task.
It can cancel a bounded [EventSource subscription](../../sharing/control/subscription.omg)
while a file transfer has no credit. It reuses `broker.start` through DNS and selects a socket owner per
channel via `pump.grant_owner` and `pump.open_for`. Only the trusted
provider decides which channel gets which owner. Read its
[control contract](../../sharing/control/credit.omg) before sending
any HTTP work.

While polling application sockets, [pump.input](pump.omg) can answer
one neighbor request per 500 ms from the installed DHCP peer or
the [IPv6 profile](ipv6.omg)'s approved router or service address. A successful
answer leaves a socket turn available. An uncertain descriptor completion
fails the turn. [The TAP trial](../../sharing/tap.md) forces Linux to
forget the guest's mapping while one client withholds credit.

The [listening guest](../../listening/) has its own task entry and
[pinned peer policy](../../listening/session.omg). It calls
[pump.admit](pump.omg) with a nonzero fixture sequence to allow new
connections on its listener. Outgoing clients leave passive admission
disabled. [The output path](pump.omg) transmits a reset once or polls
for a scheduled frame. Both paths stop on uncertain device submission.

The profile comes from the launch artifact. Neither an IPC message nor a
DNS response can extend it. To trace a request, follow both ends of the
authenticated channel in [the launch profile](../bundle.env).

| Event | First decision | Next owner |
| --- | --- | --- |
| An app resolves a name | [resolve](client.omg) opens a flow and sends a DNS query | [question](question.omg) checks the exact query before [pump](pump.omg) opens UDP |
| An app requests bytes | [request](client.omg) requires the previous flow to be closed and a permitted DNS answer | [broker](broker.omg) validates the address and exact request, including path and authority |
| A control or payload page arrives | [Cathedral IPC](https://github.com/CathedralOS/Cathedral/blob/65172782ec4fe021eda8d824b36bb743a72b5d00/source/platform/services/network/ipc/conversation.omg) checks the operation and binding | [broker](broker.omg) checks the grants and dispatches one socket operation |
| An admitted socket progresses | [pump](pump.omg) checks readiness and accounts bytes | [interface](interface.omg) supplies the leased route and device |
| A reply arrives | [client](client.omg) checks the flow, counts, framing and requested media type | The application checks content and decides whether to continue |
| An app stops early | [supervisor](entry.omg) closes the channel and cancels the child | Cathedral reports the child exit after reclamation |

Use one `Connection` for the sequence and reuse a caller-owned `Response`.
Read bytes from `body_start` through `size` only after `request` succeeds.
Check `status` before using those bytes. The fixed profile requires HTTP
200 and compares the complete response header itself. Linked requests
allow exactly one 302 and verify the stylesheet on a separate conditional
GET. Body-bearing responses require one matching Content-Type without
parameters. Use `unique` with a lowercase name
for a field that must occur once. Missing, empty or duplicate fields
yield an empty span. A redirect grants no authority to follow its Location.
Responses must be fixed length or a bodyless 204 or 304. Each is limited to
8448 bytes including headers and at most 64 pages. On failure discard the connection.

For [incremental consumption](../../events/main.omg), call `begin` and
keep the same response and connection through successive `next` calls.
Check `body_start > 0` before reading headers. A `More` result exposes
a prefix. Keep the offset already consumed so a page cannot dispatch an
event twice. Only `Complete` confirms the final page totals, closes the
flow and enables another request. On failure or early stop, retire the
channel and let the supervisor cancel the provider.

The [clock](runtime.omg) converts guest ticks. The deadline covers the
whole sequence. The [guest recipe](../README.md) describes the grants
and the deliberate stale page and lost GET before each request.

A closed flow's final control reply can occupy the only receive slot.
[The provider](broker.omg) waits for room before publishing the final
accounting record. Only `WOULD_BLOCK` permits retry. It stops at the
original deadline or after 64 attempts. The concurrent fixture
[delays the read](client.omg) to exercise this case on each live pair.

## Two resources on one flow

[The pair provider](pair.omg) accepts one exact path list, supplies both
HTTP requests and admits two outgoing sockets. [The socket dispatcher](../../../stack/sockets/driver.omg)
rotates output. The provider alternates reads and checks the slot and
generation before every submission. A local deadline can cancel the
first socket separately. [Page tags](resource_page.omg) select a response
and separate data from close and timeout notifications.

Start [a batch](responses.omg) after resolving. Each call to `next`
handles at most one page. `More` means a prefix arrived. `Fast` and `Slow`
report complete HTTP responses after the corresponding socket closed.
`TimedOut` discards the first response. The last terminal event checks
aggregate counts and retires the flow. Stop on `Failed`. See [the guest](../../concurrent/)
for the budgets, host-side loss checks and tested outcomes.

## One DNS exchange

The client publishes one question on one authenticated flow. The provider
checks the exact bytes for an A question for `omega.invalid` on IPv4 or
an AAAA question on the [IPv6 TAP](../../sharing/tap.md#ipv6-with-a-linux-router).
The sharing launch uses IPv6 DNS. The listening launch admits an IPv6
prefix without performing a DNS exchange. The sharing supervisor
checks each address byte separately from provider authorization.
An AAAA reply never issues a four-byte address for the IPv4 request
API. The provider binds
one UDP socket to the authorized peer. [The retry policy](question.omg)
permits up to three transmissions of those same bytes on that socket.
Each confirmed submission starts a wait of one, two or four seconds
respectively. A still-queued request cannot trigger another write. A
device error, lost grant, route expiry or guest deadline terminates the
exchange. Never retry an uncertain device submission.

The provider checks [the transaction](../../../clients/dns/client.omg)
before delivering a page. A reply queued before the first submission
cannot complete it. With a retry due, read any queued answer first. The
terminal deadline wins ties. Eight ignored datagrams end the attempt.
Discarded bytes still count toward the socket's read total. The client
checks the delivered answer and address independently. This retry
policy is specific to the fixed DNS request. [The generic datagram
provider](../../../integrations/cathedral/exchange.omg) still submits once.

Matched TC ends UDP. The default provider returns that reply for
the client to reject. The [resource profile](../../resources/dns/)
can instead select one [TCP retry](dns_stream.omg) on the same
peer after UDP retirement. The TCP attempt inherits the deadline
and has a separate four-second cap. The supervisor still receives
one page and validates the address before starting either HTTP client.

The [renewal profile](../../resources/dns/renewal.md) instead retains
one verified direct answer. [The broker](broker.omg) issues fresh child
grants for every request, even on a cache hit. [The entry](resolution.omg)
checks the live parent, local address, peer and remaining TTL before
returning a reply with the new transaction ID. Revoke the parent and
erase the entry when the session ends or before replacing its authority.

[Pure checks](tests.omg) cover stale, mismatched, malformed and duplicate
input, timer boundaries, retry exhaustion and input limits. [The loss
lab](../README.md#drop-dns-replies) drops replies outside the guest.
