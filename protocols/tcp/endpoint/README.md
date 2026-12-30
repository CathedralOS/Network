# Deterministic TCP endpoint profile

Use this package to simulate two fixed IPv4 peers. Host applications should
use Omega NetworkService for live TCP. This deliberately narrow profile
does not implement general Internet TCP.

- Call open with a fixed route, initial sequence and active/passive choice.
  Each Connection holds one peer. Supply complete, demultiplexed TCP segments
  to input after verifying the IP source and destination match the route.
  TCP ports and the IPv4 pseudo-header checksum are checked here.
- All times are monotonic milliseconds. A nonempty Step.output is one segment
  to enqueue exactly once. Account for an untransmitted output as a dropped
  packet in the simulation. Only consume Step.delivered bytes from the caller's
  receive buffer. Supply at least 536 bytes for full receive capacity.
- Use send with 1–536 bytes. A single pending segment blocks further sends.
  The peer window limits sending. Only in-order segments are delivered.
  Duplicate and out-of-order data elicit a cumulative ACK. No out-of-order
  buffering, selective ACK, partial acknowledgment or window probes.
- Call timer at the next nonzero deadline. Retransmissions retain the original
  bytes and back off at 1, 2, 4 and 8 seconds. The final wait is 16 seconds.
  The profile bounds FIN-WAIT-2 at 60 seconds and TIME-WAIT at 120 seconds.
  Call close for an orderly half-close. Reinitialize after reset or timeout.

The fixed 20-byte header excludes negotiation, options, ECN and urgent data.
No simultaneous open, adaptive RTT estimator, multipacket congestion window,
path MTU discovery or hostile peer qualification is claimed. Tests exercise a
three-way handshake across sequence wrap, loss of an ACK, duplicate suppression,
checksum rejection, receive pressure, retry exhaustion and both close directions.
