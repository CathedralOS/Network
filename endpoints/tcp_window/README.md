# Windowed TCP over IPv4

Use `network_tcp_window/connection.omg` to simulate a single fixed pair
of IPv4 endpoints with explicit time, loss and backpressure. This package
works on complete TCP segments. It has no network authority. The smaller
[`endpoints/tcp`](../tcp) package keeps its single-segment API. Hosted
applications can use Omega NetworkService for live TCP.

## Driving a connection

1. Start with a fresh `Connection`. Call `open` with the local and remote
   IPv4 addresses and ports, initial sequence number and a passive
   listener flag. Both sides know the complete tuple in advance.
2. Call `poll` repeatedly at one monotonic millisecond timestamp until
   `Segment.size` is zero. Pass exactly the first `size` bytes of each
   nonempty segment to the peer's `input` or model a loss. Poll again
   after each application operation and each input, including ignored
   segments which can elicit ACKs. Schedule the next nonzero `deadline`.
3. The caller checks the IP source, destination and protocol before
   `input`. The endpoint checks the TCP ports, header, options and IPv4
   pseudo-header checksum. Inspect the returned status and connection
   phase. Acceptance can mean buffering above a gap.
4. In Open or CloseWait, `write` copies as much as fits and returns the
   number queued. Keep the remaining suffix. `read` copies only contiguous
   bytes into caller storage and reopens the window. Zero bytes read with
   `incoming.closed` signals the end of the peer's stream.
5. `close` stops new writes and queues FIN after the last cumulative ACK.
   Continue reading and polling through shutdown. Drain any remaining
   bytes before reopening a Closed connection. Discard the connection on
   Reset or TimedOut.

## Bounds and policy

- The transmit ring holds 4,096 bytes across outstanding and unsent data.
  Its frontiers are the first unacknowledged byte, the next unsent byte
  and the end of the queue. Partial ACKs advance only the first frontier.
  The receive ring holds 4,096 bytes including unread data and gaps.
  Each sequence number maps to a slot modulo 4,096, including across
  32-bit sequence wrap. First observed data wins within gaps. Counters
  record matching and conflicting overlaps there. An out-of-order FIN
  waits for all earlier bytes.
- SYN offers a 536-byte MSS. Each send respects a smaller negotiated MSS,
  the unscaled peer window and the congestion window. The congestion
  window starts at four segments, grows by up to one segment per ACK in
  slow start and then by up to one segment per window. Three duplicate
  ACKs trigger one fast retransmission per unacknowledged frontier. A
  timeout reduces the congestion window to one segment.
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
- The model excludes simultaneous open, data in SYN, SACK, scaling,
  timestamps, urgent data, ECN, path MTU discovery and full Reno recovery.
  Multiple losses can require multiple timeouts. Incoming segments over
  4,096 payload bytes are rejected. No Internet deployment or hostile
  peer qualification is claimed.

## Independent listener fixture

`make check-endpoints/tcp_window` runs an offline, byte-for-byte replay in
`test_smoltcp`, alongside the two-endpoint and ring tests. The replay
compares every emitted header, checksum and payload with the fixture
and feeds the independent listener's complete TCP replies to `input`.

The fixture was generated with smoltcp 0.12.0, features `std`, `medium-ip`,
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
