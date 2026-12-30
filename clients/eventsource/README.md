# EventSource scheduling

[schedule.omg](schedule.omg) is a single-flight controller for a
[server-sent event stream](../../protocols/sse/). It performs no I/O,
allocation, waiting or clock reads. An application owns a private
Session for one authorized URL and one trust configuration. Never share
its resume ID or event history across principals or origins.

For an authenticated GET with typed application callbacks and explicit
retry scheduling see [hosted EventSource](../../hosted/eventsource/).

## Drive one connection

1. Call `start` on a zeroed Session with a Policy, current monotonic
   milliseconds and an exclusive deadline on the same clock. Use
   1–65535 attempts and a retry range of 1–300000 ms containing the
   initial delay. The first attempt is immediately due.
2. Wake at `due` while WAITING. Only `claim` returning true authorizes
   the transition to CONNECTING. It consumes one attempt. Recheck
   grants before opening the authenticated HTTPS transport. Never
   derive authority from an event, a resume ID or a redirect.
3. Send a GET with Accept text/event-stream and Cache-Control no-cache.
   Include Last-Event-ID only when `stream.last.length` is nonzero.
   Refuse IDs that cannot be transported exactly, including leading
   or trailing spaces, controls and DEL. Supply the status, Content-Type
   field count and value to `headers` after authentication. A 200 with
   exactly one text/event-stream field opens the stream. This profile
   accepts an optional UTF-8 charset. A 204 permanently closes it.
   Redirects, duplicate types and other responses fail.
4. In OPEN call `receive` with decoded body bytes, following the
   [one-event consumption rule](../../protocols/sse/). Alternatively
   use [queue.push](queue.omg) to fill a four-event queue. Keep the
   unconsumed suffix and call `take` before pushing it again. At
   capacity the queue accepts zero new bytes. Discard pending work
   explicitly when cancelling.
5. On clean EOF or a retryable interruption close the transport and
   call `retry` with the current monotonic time. This drops partial
   records, keeps the last committed id and schedules the next attempt
   using the bounded server retry delay. If the next attempt would miss
   the deadline or exceed the attempt budget, the controller fails.

An adapter that independently authenticates and validates a redirect
may call `offer` from CONNECTING before `headers`. This enters REDIRECT
only when another attempt is available. No claims can proceed until
the application approves the new URL and calls `redirect`. Approval
discards the old parser state, ID and delay hint. It keeps the attempt
count and deadline. Use `cancel` to decline. The controller validates
neither the URL nor the grant.

Use `fail` for trust, authorization and other terminal errors and
`cancel` to stop future activity. Always cancel live host I/O separately.
The controller cannot interrupt a blocking operation. Budget each
attempt and timer against the overall deadline. Clock rollback fails
closed. Recreate the controller for a new operation.

Run `make check-clients/eventsource` to compare native and Psi tests for
queue pressure, order, MIME checks, interruption, cancellation, deadline
overflow and reconnect state.
