# Windowed TCP over IPv4 and IPv6

Use `network_tcp_window/connection.omg` to simulate a single fixed pair
of IPv4 or IPv6 endpoints with explicit time, loss and backpressure.
For high-BDP and multi-MiB transfers without the fixed 4,096-byte ring ceiling,
use `scalable.omg` alongside `congestion.omg` (pluggable NewReno, RFC 9438 CUBIC,
and BBR-style delivery-rate pacing) and `scoreboard.omg` (full RFC 6675 SACK loss
recovery), which add RFC 7323 Window Scaling (shift 0–14), RFC 3168 ECN
(`CE -> ECE -> CWR`), caller-supplied power-of-two ring slices (4 KiB–16 MiB),
and GSO/TSO-friendly multi-segment `poll_batch` emission.
This package works on complete TCP segments. It has no network authority. The smaller
[`stack/endpoints/tcp`](../tcp) package keeps its single-segment API. Hosted
applications can use Omega NetworkService for live TCP.

## Driving a connection

1. Start with a fresh `Connection`. Call `open_ip` with a `Path`, initial
   sequence number, passive listener flag and SACK opt-in flag. The path
   holds the two ports and two unicast `network_internet/address.omg` IP
   values in the same family. Both sides know the complete tuple in
   advance. The caller binds any IPv6 scope to the correct interface.
   `open` keeps the original IPv4 API with a scalar `Route` and no SACK.
   For both APIs, `Connection.path` holds the active addresses and ports.
2. Call `poll` repeatedly at one monotonic millisecond timestamp until
   `Segment.size` is zero. Pass exactly the first `size` bytes of each
   nonempty segment to the peer's `input` or model a loss. Poll again
   after each application operation and each input, including ignored
   segments which can elicit ACKs. Schedule the next nonzero `deadline`.
3. The caller checks the IP source, destination and protocol before
   `input`. The endpoint checks the TCP ports, header, options and the
   family-specific pseudo-header checksum. Inspect the returned status
   and connection phase. Acceptance can mean buffering above a gap.
4. In Open or CloseWait, `write` copies as much as fits and returns the
   number queued. Keep the remaining suffix. `read` copies only contiguous
   bytes into caller storage and reopens the window. Zero bytes read with
   `incoming.closed` signals the end of the peer's stream.
5. `close` stops new writes and queues FIN after the last cumulative ACK.
   Continue reading and polling through shutdown. Drain any remaining
   bytes before reopening a Closed connection. Discard the connection on
   Reset or TimedOut.
6. To interrupt an Open or CloseWait connection immediately, `abort`
   returns one RST+ACK using SND.NXT and RCV.NXT, enters Reset and
   disarms timers. Other phases return an empty segment unchanged.
   Discard the connection after the call. Reset delivery is best effort.
   An in-flight gap can make SND.NXT differ from the peer's RCV.NXT.

## Bounds and policy

- The transmit ring holds 4,096 bytes across outstanding and unsent data.
  Its frontiers are the first unacknowledged byte, the next unsent byte
  and the end of the queue. Partial ACKs advance only the first frontier.
  The receive ring holds 4,096 bytes including unread data and gaps.
  Each sequence number maps to a slot modulo 4,096, including across
  32-bit sequence wrap. First observed data wins within gaps. Counters
  record matching and conflicting overlaps there. An out-of-order FIN
  waits for all earlier bytes.
- By default the SYN offers a 536-byte MSS. Each send respects a smaller negotiated MSS,
  the unscaled peer window and the congestion window. The congestion
  window starts at up to four segments, grows by up to one segment per ACK in
  slow start and then by up to one segment per window. Three duplicate
  ACKs trigger one fast retransmission per unacknowledged frontier. A
  timeout reduces the congestion window to one segment.
- When both SYNs carry SACK-permitted, dedicated ACKs report up to four
  buffered ranges with the latest touched range first. The sender keeps
  the nearest reported gap boundary for each cumulative ACK. During fast
  recovery it retransmits up to that boundary. A partial cumulative ACK
  with fresh gap evidence can prompt another repair before timeout. A
  SACK block never releases send storage. Timeout discards SACK evidence
  so the peer can renege on reported data.
- The data timer uses one unambiguous RTT sample per flight, smoothed RTT
  and variation, exponential backoff and a 1–60 second clamp. A cumulative
  ACK restarts or stops the timer. SYN and FIN use separate backoff from
  one second. Six timeout retransmissions are allowed. FIN-WAIT-2 lasts
  up to 60 seconds and TIME-WAIT lasts 120 seconds after the latest FIN.
  An exhausted millisecond clock terminates timed operations.
- A zero window arms a persist timer. Send a one-byte probe, or an ACK
  one sequence behind when only FIN is queued. Probes back off to 60
  seconds and may continue indefinitely. Apply a simulation deadline
  if the peer can remain blocked forever.
- The model excludes simultaneous open, data in SYN, scaling,
  urgent data, ECN, path MTU discovery, full Reno and RFC 6675 recovery.
  Payload segments omit SACK options. Multiple losses can still require
  multiple timeouts. Incoming segments over 4,096 payload bytes are
  rejected. No Internet deployment or hostile
  peer qualification is claimed.

## Size segments to a verified path

Use `enable_path_mss(connection, mtu)` only if the IP provider has
already verified the MTU for this tuple. Configure once before the
first SYN in either direction. The routed [stream](../../transport/)
and [socket provider](../../sockets/#use-the-route-mtu-for-tcp) perform
the route lookup themselves. The default cap remains 536 bytes.

- Supply the complete IP MTU. Accept 68–1500 bytes for IPv4 or
  1280–1500 for IPv6. Subtract 40 or 60 bytes for fixed headers. On
  a 1500-byte path advertise MSS 1460 or 1440. Use the lower of the
  local cap and the peer's MSS. A missing peer option defaults to
  536 or 1220 respectively. Negotiated timestamps take another 12
  bytes from the sender's budget.
- Start with at most four segments through 1095 data bytes per
  segment, or three for larger segments, capped by the 4096-byte
  ring. Both rings keep their existing size.
- Call `restrict_payload` before polling to lower the cap. Supply the
  new budget after fixed IP and TCP headers, at least 28 bytes.
  A decrease also limits SACK option space and further SYN offers.
  A smaller effective sender MSS schedules repairs of outstanding
  bytes. Each cumulative ACK through that flight can trigger another
  repair. A larger value never raises the cap. The endpoint leaves
  route selection and ICMP validation to the IP provider.

The public `Segment.bytes` scratch array now holds 1480 bytes. Rebuild
existing callers and always transmit or checksum exactly `size` bytes.
See the [boundary tests](path_tests.omg) and
[Linux measurements](../../../tests/tcp_linux/throughput.md).

## Report duplicate sequence ranges

SACK negotiation also enables a bounded RFC 2883 duplicate SACK
(DSACK) on dedicated ACKs. A repeated segment wholly within the last
4,096 payload positions below RCV.NXT can arrive after application
reads or with a zero window. Only a count of received sequence
positions survives those reads. The report never grants credit or
delivers data twice. It cannot establish payload equality.

- A partially overlapping payload can supply one contiguous repeated
  range. Buffered bytes still use first arrival and count conflicting
  overlaps. Above the cumulative ACK, a DSACK must be followed by its
  containing SACK range, including when both blocks are identical.
- Timestamps and the current payload cap limit option space. If only
  one block fits above the ACK, send the ordinary SACK alone. Retain
  any displaced ranges for later ACKs. A newer payload can supersede
  an unsent report. Poll after every input to avoid coalescing.
- `connection.incoming.dsack` exposes `history`, `pending`, `left`,
  `right`, `sent` and `skipped`. A report can be sent once for each
  observed duplicate. Counts describe local output. No DSACK is
  generated from pure ACKs, pre-SYN history or a closed receive side.

See the [tests](dsack_tests.omg) and [Linux counter and packet
checks](../../../tests/tcp_linux/dsack.md).

## Recover a short flight

When the first of three segments is lost, a receiver can acknowledge
the next two with SACK. Two duplicate ACKs fall short of the normal
fast retransmit threshold. An application sending short responses
can opt in to one earlier repair with
`connection.enable_early_retransmit(connection)` after SACK negotiation
and before queuing bytes. This is disabled by default.

[The sender](early.omg) uses a conservative subset of the
[RFC 5827](https://www.rfc-editor.org/rfc/rfc5827) SACK approach.

1. Track only the first segment boundary and last send time of a
   fresh flight with two or three segments. All queued data must have
   gone out. The receiver must still offer the same positive window.
2. Require a pure duplicate ACK with one SACK block that covers
   every byte after the first segment through the current send edge.
   Another SACK option, a partial report or a duplicate block
   cannot start the timer. SACK never releases send credit.
3. Allow time for reordering before declaring loss. The guard starts
   when the report arrives and lasts the greater of 40 ms and one
   quarter of the interval from the final original send to that
   report. Only schedule this when it precedes the regular timeout.
   `connection.deadline` includes the guard.
4. If the report still holds at expiry, retransmit the first segment
   once through the usual congestion response. Retain the regular
   timeout as a fallback. When both timers have expired by the next
   poll, timeout wins. Three duplicate ACKs retain priority.

The timer is canceled by cumulative progress, a changed window,
withdrawn evidence, new queued data, a decrease in sender MSS or an
ordinary retry. The counters `outgoing.early.armed`, `canceled` and
`repairs` record these decisions. Full or partial cumulative ACKs end
tracking for the current flight. A later empty send queue permits
tracking again. A fourth segment, a missing tail or no useful SACK
leaves normal recovery in control. Severe reordering can still cause a
spurious retransmission. A missing final segment requires the
separate [tail probe](#probe-the-last-data-segment) or normal timeout.

See [the timer tests](early_tests.omg) and [the Linux comparison](../../../tests/tcp_linux/recovery.md).

## Probe the last data segment

A lost final segment cannot produce SACK evidence from later data.
After SACK negotiation, call `connection.enable_tail_probe(connection)`
once on an open stream with no queued bytes. The option starts off.
It can coexist with short-flight recovery. The [probe](tail.omg)
uses the one-segment case of the tail loss probe design in
[RFC 8985, section 7](https://www.rfc-editor.org/rfc/rfc8985#section-7).

- Wait for a new unambiguous local data RTT sample. A connection with
  just one write and no such measurement uses normal timeout.
- Track only the last original transmission. Arm once its entire
  sequence range is the only outstanding data, no new data is queued,
  the receiver has enough credit and no recovery is in progress.
  Wait twice the smoothed RTT plus 200 ms for a delayed ACK. Only
  schedule a probe strictly before the retransmission timeout.
- A cumulative ACK, partial progress through that segment, a
  non-advancing ACK, new queued data, smaller sender MSS, reset
  or ordinary retransmission disarms the timer. Normal timeout takes
  priority when polling late. The probe never moves that deadline.
- Repeat exactly the retained bytes once. `Segment.tail_probe` is
  true and `retry`, `probe` (persist) and `keepalive` are false. This
  consumes no new sequence numbers, byte credit or retry attempts.
  Ignore the ambiguous RTT. A later ordinary repair is still a retry.
- An ACK exactly at the probe edge cannot distinguish the two copies.
  The sender withholds congestion growth while the outcome is pending.
  An exact duplicate SACK (DSACK) records duplicate delivery. Cumulative
  progress beyond the probe without that evidence reduces congestion
  once. A flow that ends at that edge can finish without attribution.

Read `outgoing.tail.armed`, `canceled`, `sent`, `duplicates`,
`reductions` and `fallbacks` on the live connection. Each count is
per connection. This bounded policy omits new-data probes,
multi-segment probes, full RACK loss detection and adaptive
reordering. Use [the tests](tail_tests.omg) for exact deadlines and
[the Linux traces](../../../tests/tcp_linux/tail.md) for observed
probe, fallback and DSACK cases.

## Negotiate TCP timestamps

The caller can opt in once, after opening and before sending or
accepting a SYN. Call `connection.enable_timestamps(connection, first)`
with a fresh 32-bit origin specific to that connection. Zero is legal.
The [clock](timestamps.omg) advances by elapsed monotonic milliseconds
from the first SYN or SYN+ACK sent and wraps modulo 2³². It needs no
shared host identifier, absolute time or sequence number. A provider
should avoid reusing origins or disclosing its boot clock.

- The client offers timestamps on SYN. A listening endpoint echoes
  the option only when enabled and offered. Both sides continue without
  timestamps when the peer declines. Inspect `timestamps.negotiated`.
- With negotiation, every non-reset segment includes 12 extra bytes
  for two NOPs and the timestamp option. This leaves up to 524 data
  bytes or three SACK blocks. Lower path and peer limits still apply.
  An MSS leaving no room for data prevents opening.
- Protection against wrapped sequence numbers (PAWS) precedes ACK,
  window and payload processing. The endpoint silently drops a missing
  timestamp and acknowledges an older value or one exactly half a
  cycle away. See `timestamps.missing` and `timestamps.stale`.
  Duplicate or malformed timestamp options are invalid. RST follows
  normal sequence checks even without a timestamp. Outgoing RST
  omits the option.
- Only an accepted segment starting at or before the last ACK sent
  can refresh the echoed value. This keeps a later segment beyond a
  hole from blocking its repair. At 24 days since the last eligible
  sample, the next eligible sample can restart the comparison. See
  `timestamps.restarts`. Echoed times do not replace the local RTT
  estimator or authenticate a peer.

See the [timer and option tests](timestamp_tests.omg) and the
[Linux loss and wrap captures](../../../tests/tcp_linux/timestamps.md).

## Probe an idle connection

Keepalive is off on every new connection. A trusted caller can opt in
with `connection.set_keepalive(connection, policy, now)`. Use
[`keepalive.defaults()`](keepalive.omg) for two hours of idle time,
75 seconds between probes and nine attempts. Supply all zeros to
disable. A custom policy uses monotonic milliseconds, with at least
1,000 for both `idle` and `interval` and 2–16 probes. Short periods
increase traffic and the risk of disconnecting a slow peer.

- Configure a pending opening or an Open connection. Before establishment,
  the SYN timer still controls retransmission. The idle interval starts
  at establishment or at a successful later configuration.
- Poll through the reported `deadline`. Each probe carries an ACK at
  SND.NXT minus one, modulo 2³², with no payload. `Segment.keepalive`
  identifies it. A probe consumes no sequence number, byte credit or
  retransmission attempt. `connection.keepalive.sent` counts consecutive
  probes and `total` counts probes since opening.
- A current accepted ACK or accepted peer data starts a new idle interval.
  A stale pure ACK cannot postpone the deadline. Delayed polling sends at
  most one probe and starts the response interval from that send. The
  first poll at or after the last unanswered interval gives `TimedOut`.
  There is no retry or automatic reconnection after that transition.
- Queued or outstanding data, either zero window, and shutdown suspend
  liveness checks. Keep polling through ACKs and window changes. The
  local reader reopening a full window restarts the interval at its next
  poll. Persist remains independent. Give the application its own
  deadline if it must complete a request even while a window is closed.

This implements an optional transport signal as described in RFC 1122
section 4.2.3.6. It cannot authenticate a peer or show that a process
is reading. A timeout cannot distinguish path loss, peer failure or
local delay. See the [three Linux peers](../../../tests/tcp_linux/idle.md)
for a deliberate loss in each family.

## Independent listener fixtures

`make check-stack/endpoints/tcp_window` runs offline replays in `test_smoltcp`
and `test_smoltcp_v6`, alongside the two-endpoint and ring tests. See the
[smoltcp reproduction guide](interop.md) for pinned source acquisition
and the exact steps to check both exchanges with a fresh listener. The replay
compares every emitted header, checksum and payload with the fixture
and feeds the independent listener's complete TCP replies to `input`.

### IPv4 loss and flow control

The IPv4 fixture was generated with smoltcp 0.12.0, features `std`, `medium-ip`,
`proto-ipv4` and `socket-tcp` only. The in-memory IP device used MTU 1500
and default checksum handling. The interface used seed 123 at time zero
and 192.0.2.2/24. A TCP socket listened on port 80 with 1,072 receive
bytes, 4,096 transmit bytes and ACK delay disabled. The client used
192.0.2.1 port 49152 and initial sequence 42. To reproduce the exchange,
wrap the client segments in IPv4 and poll the listener at each step.

| Time in ms | Event |
| ---: | --- |
| 0–1 | Handshake with MSS 536 and client window 4,096. |
| 2 | Drop the first 536 bytes. Deliver the second 536 and receive a duplicate ACK. |
| 1,002 | Deliver the retransmitted first segment. The listener acknowledges both and advertises zero. |
| 3,002 | Deliver the final one-byte probe. The listener repeats the zero window. |
| 3,003 | Read 1,072 bytes from the listener and poll for the window update. |
| 3,004 | Retry the last byte and read it. The listener verified the entire 1,073-byte stream. |
| 3,005–3,007 | Send FIN, close the listener after its ACK and acknowledge its FIN. The listener reached Closed. |

The input is zero-filled with bytes 97, 98, 99, 100 and 101 at offsets 0,
535, 536, 1,071 and 1,072 respectively. The fixture uses no live sockets
and the checked-in test needs only Omega.

### IPv6 gaps in both directions

The IPv6 fixture adds the `proto-ipv6` feature. It uses 2001:db8::1 and
2001:db8::2/64 with the same ports and buffers. The listener disables
Nagle's algorithm. Both sides negotiate SACK. The listener sends `a`,
`bb`, `ccc` and `dddd`, delivered to Omega in order 4, 2, 1, 3. The
endpoint reports the newest range first, acknowledges contiguous data
and delivers `abbcccdddd` once.

In the return direction the endpoint makes five two-byte writes. Only
writes 2, 4 and 5 reach smoltcp initially. Each duplicate ACK reports a
single range. Retaining the nearest boundary lets the endpoint repair
write 1 alone. The partial ACK identifies another gap, prompting repair
of write 3. The listener receives `abcdefghij` before any timeout.
