# WebSocket over HTTP/2

An explicit opt-in for **one** extended CONNECT at the active HTTPS
origin. Use the [browser session](session.omg) entry points after a
successful visit with [navigation](../../navigation/). For ordinary
HTTP/1.1 upgrades with cookie policy use [the parent package](../).

See [the test application](../../../tests/wss2_browser/main.omg) and
[its build graph](../../../tests/wss2_browser/build.omg).
Call `run_to::<State, Handler>` with a handler implementing
[Application](../../wss2/application.omg). For a trusted local
channel use `interactive_to::<State, Bridge::react>` with an
`Interactive` implementation. Both take these arguments in order.

1. Exclusive mutable browser and nonzero active partition.
2. Explicitly approved numeric [endpoint](../../../clients/racing/)
   with nonzero grant at the active origin port.
3. Independently authorized canonical WSS URL including path and query,
   followed by the actual requested address. The latter may use a WS
   scheme only if a live HSTS rule upgrades it to the authorized URL.
4. Same CA path as the active profile or empty for system roots.
5. Timeout of 1–30,000 milliseconds for application handlers or
   1–300,000 for interactive bridges, then mutable handler state.

[Shared normalization](../../navigation/websocket.omg) rejects
fragments and applies the navigation IDNA, path, origin, partition,
trust and revocation checks before dialing. These two entries omit
credentials. They leave cookies, HSTS and the browser credential
mode unchanged. Profile grants are necessary in addition to the URL and route
grants. No redirect, extension, fallback or redial.

## Send a cookie from the active page

Use `credentialed_to::<State, Bridge::react>` with the same arguments
as `interactive_to` and a SAME_ORIGIN page. This entry selects cookies
by the normalized HTTPS path, including HttpOnly cookies. The
[single-stream opening](../../../clients/websocket/http2/#attach-one-browser-credential)
uses a never-indexed cookie with at most 4,096 bytes and an encoded
request limit of 5,120 bytes. Shorten the URL or credentials in the
caller if necessary. The service never silently drops a credential.

The adapter checks the complete successful response and commits cookie
and HSTS changes before Opened. A redirect or invalid opening leaves
those values unchanged. Errors after Opened do not undo accepted changes.
Keep the profile exclusive through the exchange. A QUIC profile or
an anonymous page cannot authorize this entry.

## Require a protocol

Use `protocol_to` with the arguments of `interactive_to`, followed by
`OMIT` or `SAME_ORIGIN` and one exact protocol such as `chat.v2`.
Only nonempty HTTP tokens up to 128 bytes are accepted. The selected
credential mode still has to pass the corresponding profile checks.
A missing or mismatched selection fails before cookie changes and
before Opened. The other entries reject unsolicited selections.

## Local channels

Implement `react` with a bounded nonblocking local channel and admit
StandardInput, StandardOutput and ForeignCodeExecution only for this
trusted code. Ordinary handlers have no service authority. Both modes
use OS random for masking, exact ALPN `h2` and TLS 1.3 on a fresh
connection. [Host limits](../../wss2/) include 4096-byte messages and
65,535 DATA bytes per direction for `run_to`. Both interactive entries
allow 16 MiB of DATA per direction and 32 MiB of TLS traffic per
direction. Reject oversized local requests before forwarding their bytes.

The first callback is `Opened`. An interactive handler can return
`Wait`, then supply commands on `Poll` while the tunnel is open.
Poll occurs when the decoder needs network input, including after a
flush and at roughly 20 ms intervals during idle reads. There is no
fixed cadence under load. After returning Text or Binary, the next
callback confirms local TLS write completion. It does not confirm
delivery to the peer. While waiting for HTTP/2 credit the host defers
Poll and one crossed message. An additional message or required
control reply exceeds the queue and ends the exchange. A short local write or broken channel should
return `Cancel`.

On `Closed` inspect the code and return `Wait` for the closing reply.
Do not resume another use of the local channel until `Completed` and
the application's close conditions hold. On any failure discard
provisional state. The browser stays exclusively borrowed until return.

Run the [isolated peer check](../../../tests/wss2_browser/) for positive
and negative profile examples.
