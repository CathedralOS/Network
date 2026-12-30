# Secure WebSocket client on Linux x86-64

Start at [session.omg](session.omg) for `run` and the handler loop.
[request.omg](request.omg) validates the grant and constructs the handshake.
[lifetime.omg](lifetime.omg) owns setup, handshake completion and teardown.
Even a partially opened channel goes through `release`. Native callbacks in
[provider.omg](provider.omg) share one queue. The handshake consumes its
completion before the tick timer starts. Message tags own a retained payload
that either the handler loop or the shutdown drain must release.

Use [the caller](../../tests/wss/main.omg) and its [build graph](../../tests/wss/build.omg)
to connect a typed state machine. Call `run::<YourState, YourHandler::step>` with an
explicit canonical `wss://host[:port]` grant, absolute WSS URL, CA path (empty
for the system roots), deadline in milliseconds and mutable state. The caller
must be authorized to contact that origin, including addresses returned by the
system resolver. There is no IP filtering or browser sandbox here.

The direct libsoup 3 session sends the corresponding HTTPS Origin. No proxy,
redirect following, ambient cookie jar or cleartext fallback. Only the explicit
compression entry point offers an extension. GIO and the installed TLS provider authenticate the peer. The
provider handles the handshake, frame processing and control frames. The
private GLib context runs synchronously on the caller's thread.

The handler sees OPEN, TEXT, BINARY and idle TICK events (about every 50 ms).
Return WAIT, TEXT or BINARY with length and data, CLOSE for a clean exchange,
or CANCEL to stop early. Incoming bytes are borrowed for one step only.
Keep the handler short. Application callbacks and local trust store loading
cannot be interrupted. The deadline (1 to 300000 ms) drives cancellation
through the event loop. Completion of a cancelled handshake and up to 150 ms
of best-effort shutdown can add latency. The result records the outcome,
peer close code when available, messages submitted and messages delivered.
Submission says nothing about peer receipt.

Each direction allows 1024 messages of at most 16384 bytes per session.
The application queue retains at most 16 received messages. Overflow ends
the session. The provider may close on a payload violation before delivery.
There is no API for provider send queue occupancy or incremental frame reads.

Run `make -f tests/wss/Makefile` with OpenSSL, websocketd, libsoup 3 and
glib-networking installed. Local peers require the same Origin. Checks cover
two text exchanges, binary data with zero and 0xff, normal close, deadline,
cancellation, malformed outgoing text, length limits, URL and permission
refusals, wrong certificate identity and unknown root.

## TLS session isolation

The [TLS guard](../tls_guard/) requires a fresh authenticated TLS
handshake for each connection, before the WebSocket upgrade is sent.
Use the documented glib-networking GnuTLS backend. Missing session
properties cause message creation to fail.

## Choosing a numeric peer

Use `run_to::<State, Handler::step>(endpoint, grant, address, ca, timeout_ms, state)`
when the authority and allowed transport address are separate. Import
[Candidate](../../clients/racing/race.omg) through the build graph in
[tests/wss](../../tests/wss/build.omg). Grant the numeric endpoint from
trusted configuration, independently of the URL. Supply a nonzero grant
identifier, unscoped IPv4 or IPv6 and the origin port. The WSS grant must
name a DNS host. A literal host, mismatched port or malformed candidate
returns REFUSED before connection. There is no lookup or fallback for
this route. Both entry points use the same callback and teardown paths.

The trusted session connects to the numeric socket and uses the original
host for TLS verification, HTTP authority and the HTTPS Origin. A certificate
for the numeric address alone fails. Each run uses a new private session.
The optional `make -f tests/wss/Makefile trace` checks Linux connect and
close counts with strace. Five websocketd peers run on loopback, including
`chat.invalid` over both families. Only the authorized pinned upgrades
appear in their HTTP logs. The tests also attempt a wrong name and a
system-roots request after a successful private-CA exchange.

## Require a subprotocol

Use `protocol_to::<State, Handler::step>(endpoint, grant, address, ca,
timeout_ms, protocol, state)` for a pinned session that requires one
specific application protocol. Supply the token from trusted configuration.
The same entry accepts an interactive adapter. An empty protocol is only valid for
sessions that do not require a selection.

The client checks 1 to 128 ASCII HTTP token bytes before opening a socket.
It requires a single exact, case-sensitive Sec-WebSocket-Protocol response
before OPEN. A missing, changed or duplicate selection fails the upgrade
without delivering any event. See [the nginx and websocketd fixtures](../../tests/wss_browser/main.omg).
The public [Result](model.omg) numbers identify the outcome, peer close
code, received count and sent count. They do not assign WebSocket opcodes.

## Require isolated compression

Use `deflate_to::<State, Handler::step>(endpoint, grant, address, ca,
timeout_ms, protocol, state)` only with a trusted pinned peer and
non-secret data. Pass an empty protocol for no selection or supply the
same exact token as above. This opt-in grants no cookies. Other sessions
keep the extension manager disabled, including profile sockets.

The provider negotiates permessage-deflate. Before OPEN the client checks
for an active extension and one response containing both
`server_no_context_takeover` and `client_no_context_takeover`, in either
order. Both directions start each compressed message with fresh history.
Missing, repeated or additional parameters fail, including explicit window
sizes. A peer can still send uncompressed messages. Never mix secrets and
attacker-controlled bytes in a message. Compression can reveal lengths.

The 16 KiB delivery check applies after inflation. The native provider can
allocate more while processing a frame. Use a resource-limited worker
and leave compression disabled for untrusted inputs. The nginx fixture
tests the upgrade only, closing before data exchange. For independent
compressed frame tests see Chromatic's `tests/origin.py`.

## Interactive applications

`interactive_to` takes the same parameters as `run_to`. Implement
`Interactive<State>::step` for a trusted adapter that needs to poll
local input and return events to a controlling process while the socket
is open. It permits standard input, standard output and native code.
Declare those services on the package dependency. Only call operations
that return promptly, including when the reader is slow. Treat full
queues and local disconnects explicitly. Timeouts cannot interrupt the
handler. Use the original `Handler` when local I/O is unnecessary.
It still has an empty service reach.

Both loops use [the same driver](driver.omg) and never publish the
native handles. OPEN precedes any message, and TICK can start a send
even with a silent peer. A successful return from the handler ends its
borrow of the input. The [pressure test](../../tests/wss/main.omg)
waits for a tick before starting an ordered exchange with websocketd.
It checks each of 1,024 echoes, requests one more send and requires
LIMIT with unchanged counters.

## Browser adapter

Use [the browser entry point](../wss_browser/) to share credentials and
HSTS with an active HTTPS profile. The lower-level `authorized_to` hook
is intended for trusted policy adapters only. It accepts a caller-selected
Cookie value and exposes the verified 101 fields synchronously to that
adapter before the first handler event. The adapter owns both the
credential decision and the exact URL grant. Keep these details out of
application handlers. The ordinary entry points send no cookies.
