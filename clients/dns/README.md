# Single-flight DNS client

Use `{network_dns_client}/client.omg` with the [DNS codec](../../protocols/dns).
The transaction owns the question and final answer. The caller owns transport,
a monotonic clock, ID selection, buffers and timeouts. No I/O is implicit.

1. Zero-initialize a Transaction. Call begin with a fresh ID, A or AAAA, a
   nonzero peer key, current tick and absolute deadline. Zero bytes means no
   send. Otherwise send exactly the returned prefix and save the generation.
2. Report the send completion with sent. WouldBlock before a send commits is
   still pending. Keep the bytes and retry only that pending operation. Report
   failure for a terminal send error. No retry occurs in this library.
3. Map each datagram's verified source endpoint to its peer key. Call receive.
   A true result means Completed. Inspect result.status before using the
   address. Unmatched, invalid or incomplete replies do not complete the slot.
4. Call expire for a scheduled timer or cancel for local cancellation, using
   the original generation. The deadline wins ties with received packets.

Ticks must be nondecreasing. Generations prevent obsolete local completions
from changing a reused slot. They do not appear on the wire. Avoid reusing an ID
while a delayed duplicate could match. In production use unpredictable IDs and
source ports. DNS here provides no authentication or recursive resolution.

[Example](../../examples/loopback/lookup.omg) uses fixed test inputs, a
reserved domain and a documentation address over ephemeral loopback sockets.
