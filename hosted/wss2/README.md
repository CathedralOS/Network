# Secure WebSocket over HTTP/2

Use [client.run](client.omg) to open one or two RFC 8441 tunnels on
**one fresh TLS 1.3 connection**. This opt-in Linux x86-64 host dials
one preauthorized numeric endpoint, authenticates the DNS name against
the caller's trust policy and requires ALPN `h2` before sending any
application bytes. It never resolves, redials or falls back to HTTP/1.1.
For a browser-managed HTTP/1.1 upgrade see [wss_browser](../wss_browser/).

Start with [the test application](../../tests/wss2/main.omg) and
[its build graph](../../tests/wss2/build.omg). Compile with OpenSSL 3
available. The host needs clock, OS random, network, contact, send,
receive, filesystem content read and foreign execution grants. Keep
trust files and provider configuration protected.

## Authorize each request

Call `run::<State, Handler>` with mutable application state, an approved
[endpoint](../../clients/racing/), CA file, initiating origin, the exact
first WSS grant and requested URL, an optional second grant and requested
URL, then a timeout of 1–30,000 milliseconds. Use two empty strings for
a single tunnel. CA is an absolute replacement PEM path or empty for
system roots. The DNS subject alternative name must match.

Authorize all inputs independently of any untrusted page or peer.
Each grant is an exact canonical WSS URL with path and query. Both
must belong to the same initiating HTTPS origin including port.
A nonzero route grant identifies a caller-approved numeric address.
Unscoped IPv4 or IPv6 endpoints only. All grant checks precede contact.
The ordinary entries omit cookies. No redirects, proxy or extensions.
The caller owns partition, revocation and application policy.

For one credentialed tunnel use the [HTTP/2 browser adapter](../wss_browser/http2/).
Only a trusted adapter should use `authorized` with an already selected
cookie and an opening response callback. It passes the authenticated
regular fields to the callback once. A refusal ends the exchange
before the application receives Opened. Neither of the ordinary entries
provides response headers to the application.

The `interactive_with` and `authorized_with` variants take one additional
final protocol slice. Empty requests no protocol. Otherwise the
[pure client](../../clients/websocket/http2/#require-a-subprotocol)
requires exactly the requested token before calling either the response
policy or the application.

## Exchange messages

Implement [Application.react](application.omg) with `reaches none`.
On `Opened`, `Text` or `Binary`, fill the reply buffer and return
`Text` or `Binary` with the number of bytes to send on this stream.
Alternatively return `Wait`, `Close` (code 1000) or `Cancel`. Stream
1 corresponds to the first grant and stream 3 to the second. Replies
can arrive in either order. Consume complete inbound messages within
the call. On `Closed` observe the close code and return `Wait` for
automatic acknowledgement or `Cancel` to abort. The host answers
pings. No handle, route, entropy or I/O authority reaches the callback.

Use `Completed` only after both directions on every requested stream
are closed and the flow has been released. Inspect close codes in
the callback for application success. Any failure aborts the entire
connection, including an active sibling. Counts and callback state
are provisional until completion. Never retry side effects implicitly.

## Interactive bridges

[The browser adapter](../wss_browser/http2/) checks active grants before
using `interactive` on one stream. This optional callback can poll
a preauthorized local channel. It adds `Poll` when the application can
send, including while network input is idle. It allows a timeout up to
300,000 milliseconds. Interactive and credentialed connections enable
[renewable flow control](../../clients/websocket/http2/#renew-flow-control).
A send can span many grants. No application callback or poll occurs
while that send is waiting for credit. The host keeps one crossed
message until the local write finishes. A second crossed message or
required control reply beyond the buffer limit aborts with `Limit`.
If the grant never arrives, the connection deadline still applies.
Only the trusted bridge needs local input and output authority.
`run` continues to use callbacks with no service authority.

## Limits

The [pure client](../../clients/websocket/http2/) limits each message
to 4096 bytes. Each connection keeps one 16 KiB TLS read buffer.

| Entry | DATA per direction | [TLS wire bytes](../tls_flow/) per direction | OS random reserved before dialing |
| --- | ---: | ---: | ---: |
| `run` | 65,535 bytes | 512 KiB | 1024 bytes |
| `interactive`, `authorized` | 16 MiB | 32 MiB | 16 KiB |

Every masked frame
consumes four fresh bytes, including automatic Pong and Close. Exhaustion
ends the session with `Limit`. A frame split by flow control uses
one mask. The provisional sent count includes messages accepted for
queuing. Keep callbacks short. The deadline cannot interrupt a
running callback, trust file read or entropy request.

Run the [isolated independent peer check](../../tests/wss2/) to verify
single and concurrent messages, refusal paths and socket lifetime.
