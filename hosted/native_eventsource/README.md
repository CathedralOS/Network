# Pure-Omega Hosted EventSource over TLS 1.3 (`hosted/native_eventsource`)

100% pure-Omega WHATWG Server-Sent Events (SSE) client running directly over
HTTP/1.1 (`ALPN http/1.1`, chunked & fixed/close-delimited) and HTTP/2 (`ALPN h2`)
on pure-Omega TLS 1.3 ([`hosted/native_https/tls13_channel.omg`](../native_https/tls13_channel.omg))
and `{system}` sockets:

- **Zero `ForeignCodeExecution`**, **zero `libsoup-3.0`**, **zero GLib**, **zero OpenSSL**,
  **zero `libc`** (`ldd` reports `not a dynamic executable`), and **zero `FilesystemContentRead`**.
- **Explicit authority & single-flight retry scheduling:**
  - [`open`](client.omg) validates exact canonical origin grant (`https://<authority>`),
    DOMAIN host, pinned IPv4/IPv6 `race::Candidate` matching URL port, protocol
    (`PROTO_HTTP11` or `PROTO_HTTP2`), monotonic deadline, and `clients/eventsource` retry policy.
  - [`step`](client.omg) executes at most one connection attempt when `now() >= sub.schedule.due`,
    delivers parsed `protocols/sse` events incrementally to `Listener::on_event` in constant
    32 KiB RX memory, enforces single `Content-Type: text/event-stream` (refusing missing,
    duplicate, non-event-stream, or `Content-Encoding` responses), treats `204 No Content` as
    permanent `CLOSED` (no retry), and schedules `Last-Event-ID` reconnects with clamped `retry:`
    delays on clean stream endings.
  - TLS authentication failures (`TLS_FAILED`) fail closed immediately without automatic retry.

## Route

- Entry points: [`open`](client.omg), [`step`](client.omg), [`cancel`](client.omg), [`now`](client.omg).
- Pure state machines: [`clients/eventsource/schedule.omg`](../../clients/eventsource/schedule.omg),
  [`protocols/sse/stream.omg`](../../protocols/sse/stream.omg).
- Live peer verification: [`tests/native_eventsource/Makefile`](../../tests/native_eventsource/Makefile)
  (`make -f tests/native_eventsource/Makefile trace`).
