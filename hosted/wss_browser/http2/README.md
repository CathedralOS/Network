# Anonymous WebSocket over HTTP/2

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
trust and revocation checks before dialing. Credentials are always
omitted. This path does not select cookies, send credentials, commit
response cookies or transport policy, or change the browser credential
mode. Profile grants are necessary in addition to the URL and route
grants. No redirect, subprotocol, extension, fallback or redial.

## Local channels

Implement `react` with a bounded nonblocking local channel and admit
StandardInput, StandardOutput and ForeignCodeExecution only for this
trusted code. Ordinary handlers have no service authority. Both modes
use OS random for masking, exact ALPN `h2` and TLS 1.3 on a fresh
connection. [Host limits](../../wss2/) include 4096-byte messages and
65,535 DATA bytes per direction. Reject oversized local requests before
forwarding their bytes.

The first callback is `Opened`. An interactive handler can return
`Wait`, then supply commands on `Poll` while the tunnel is open.
Poll occurs when the decoder needs network input, including after a
flush and at roughly 20 ms intervals during idle reads. There is no
fixed cadence under load. After returning Text or Binary, the next
callback confirms local TLS write completion. It does not confirm
delivery to the peer. A short local write or broken channel should
return `Cancel`.

On `Closed` inspect the code and return `Wait` for the closing reply.
Do not resume another use of the local channel until `Completed` and
the application's close conditions hold. On any failure discard
provisional state. The browser stays exclusively borrowed until return.

Run the [isolated peer check](../../../tests/wss2_browser/) for positive
and negative profile examples.
