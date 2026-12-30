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

## One-shot local name lookup

Use [mdns.omg](mdns.omg) for a single authorized host on one link.
This is the limited legacy unicast response mode from RFC 6762 sections
5.1 and 6.7. It has no browsing, cache, multicast listener or retry.

1. `query` accepts a single hostname label, literal lowercase `.local`,
   nonzero transaction ID and A or AAAA. Send only the returned prefix.
   Zero means no request. The question uses class IN and clears RD.
2. Send from an ephemeral UDP port to 224.0.0.251 or ff02::fb on port
   5353. Set TTL or hop limit to 255. The name will be visible on the
   local link. Verify authorization before sending it.
3. Check the response's arrival interface, address pair, ports and
   checksum. Discard unrequested responses. Call `approved` with the
   same name and ID and the previously authorized four or sixteen
   address bytes. It accepts one complete unicast message of at most
   512 bytes, with AA and QR set, the matching question and exactly one
   direct IN record. Its TTL must be 1–10 seconds. A zero return
   refuses the response. Never use this result to expand a grant.

The [Cathedral example](../../examples/streams/mqtt/discovery.md)
shows packet checks and Linux Avahi interoperability. Local DNS can
confirm consistency with policy. It cannot authenticate the peer.

## Explicit service selection

[service.omg](service.omg) checks a complete [HTTPS or SVCB
response](../../protocols/dns/#https-and-svcb) against the expected owner,
ID and query type. Supply an independently approved DNS target, port and
a single explicit ALPN ID. SELECTED returns the index and priority of
the lowest-priority-number eligible record, preserving wire order for
ties. A ServiceMode root target means the owner. Omitted HTTPS port
means 443. Other types require an explicit port.

ALIAS requests a separate policy decision before any further lookup.
The selector declines unsupported mandatory keys, including mandatory
address hints, and declines ECH configurations this client cannot use.
It never assumes protocol defaults. NO_MATCH and malformed responses
grant no authority. There is no network access or implicit fallback.

Authorize numeric peers independently after selection. Keep the original
HTTPS origin identity for TLS and HTTP. Neither a target name, an
advertised port nor an address hint expands the set of allowed peers.

## Address-set stub resolver

[resolver.omg](resolver.omg) offers a separate `Lookup` for A and AAAA
RRsets, with [cache.omg](cache.omg) as caller-owned state. The caller
supplies monotonic seconds, fresh IDs, transport, peer authentication and
cancellation. No network or wall-clock service is reachable from this code.

1. Call `begin` with an idle or terminal lookup, cache, hostname, record type,
   `Policy` and current time. The policy requires a nonzero peer key, one
   to three attempts per name and transport, and a positive timeout in
   seconds. Grant TCP fallback explicitly. A cache hit returns immediately
   in `Complete`. Otherwise the phase becomes `Ready`.
2. In `Ready`, inspect `tcp` and `result.canonical` to enforce any
   additional contact and alias policy. Call `prepare` with a fresh ID and
   an output buffer (273 bytes suffices). A nonzero length reserves this
   send and advances `generation`. Send exactly that prefix on the selected
   transport to the authorized peer. TCP output includes the length prefix.
   Keep partial writes pending. Call `sent` once after the entire write or
   a terminal send failure.
3. In `Waiting`, call `receive` with the saved generation, verified peer key,
   actual transport and bytes. A TCP input must be one complete framed
   message. Split reads and pipelines with [stream.omg](../../protocols/dns/stream.omg).
   A UDP reply with matching TC can request a fresh TCP transaction on the
   same peer. Follow-up aliases use that same peer too. This resolver never
   follows a referral to a new server.
4. Call `expire` at the absolute `deadline` in either `Sending` or
   `Waiting`. The deadline wins ties. Check `phase` after each event,
   even if the event returned false. Timeout, send failure or a matching
   server error can return to `Ready`. The caller schedules each retry.
   `cancel` accepts the current generation in any active phase. Stale
   completions cannot affect a later attempt.
5. Only `Complete` makes the result available. Check its status for
   `OK`, `NXDOMAIN` or `NO_DATA`. `Failed`, `Cancelled` and `TimedOut`
   are terminal. The resolver bounds the entire path to eight CNAME hops,
   detects cycles across replies and ages earlier alias TTLs while waiting.

Cache keys include the peer key, name and type. Use a new peer key or clear
the cache when policy, authority or peer identity changes. Eight entries
use round-robin replacement. Positive answers and covering-SOA negatives
expire at the exact TTL boundary. Zero TTL, transport failures and unverified
negative lifetimes cannot create reusable entries. Negative responses are
scoped by type even for NXDOMAIN. Do not share this cache across trust
domains. DNS data has no cryptographic authentication here.

The 54-ID budget covers the original name and eight aliases, up to three
attempts and two transports. The resolver rejects ID reuse within a lookup.
The host must also guard against delayed duplicates across lookups and use
unpredictable production IDs and source ports.

## Authenticated resolver cache

[DoQ](../../hosted/doq/) uses a distinct transport identifier from DoH and DoT.
A matching port and server name alone cannot share their entries.

[session.omg](session.omg) binds an eight-entry answer cache to one
trusted resolver configuration and application partition. A session
belongs to a trusted caller. Never deserialize it from network or
untrusted storage. Use separate sessions for concurrent partitions.

Before lookup check the current authorization, question and endpoint.
Call `admit` with a nonzero partition, a nonzero increasing policy epoch,
the exact peer, authenticated identity, CA path and monotonic seconds.
Within an epoch all inputs must match. Changing partition, protocol,
numeric address, port, scope, grant key, server identity or CA path
requires a new epoch. Increment the epoch whenever policy or the
**contents** of a trust file, provider or system trust store change.
A path alone cannot detect rotations. The first valid operation in a
higher epoch clears existing entries.

Serialize operations with the exclusive mutable session. On revocation
call `revoke(@mutable session, through)` to erase all entries and refuse
replay through that epoch. A stale revocation cannot erase newer grants.
Use the maximum epoch for permanent retirement. A new or reset session
must always receive freshly authorized inputs. No DNS answer grants
permission to contact an address.

## One HTTPS service offer

Prepare a [service.Request](service.omg) with the origin DNS name and port,
an independently approved target and port, and the required explicit ALPN.
`question` builds an ID-zero HTTPS query for a single exclusive encrypted
exchange. `check` accepts the complete response body and selects a compatible
binding. An omitted port retains the original port. With a non-default
origin port use a named target. A root target would denote the prefixed
owner and cannot match an ordinary hostname in this profile.

A [DoH](../../hosted/doh/discover.omg) or [DoT](../../hosted/dot/discover.omg)
lookup returns the transport outcome and a separate selection. Check both.
NO_MATCH can indicate a present but incompatible offer. Only `empty` on
a checked NO_MATCH indicates a narrowly supported negative answer. See
[the fallback policy](../../hosted/routed_https/#discover-a-service).
