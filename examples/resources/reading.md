# Two waiting HTTP clients

The [resource guest](README.md) runs two worker tasks with separate
channels to one TCP provider. Each worker can now wait for a response
without posting an empty read every tick. Owners can release receive
credit independently. The provider still polls the device and accepts
at most one command per worker per turn.

## Where the wait lives

1. The [consumer](consumer.omg) calls
   [`get_when_ready`](../../integrations/cathedral/http/client.omg).
   It checks the origin and writes the request in short prefixes. A
   reused connection gets an immediate idle check before the next GET.
2. The [stream client](../../integrations/cathedral/streams/client.omg)
   sends operation 5 with the requested length and command number.
   It waits on its usual reply channel with the original flow deadline.
3. The [channel endpoint](../../integrations/cathedral/streams/provider.omg)
   tries a read. On `WouldBlock` it records that flow, socket generation,
   command and a 100 ms deadline. It holds no data page between turns.
   Each worker has one slot. The other channel is serviced even when a
   waiting read fails.
4. On subsequent turns the [provider](service/provider.omg) accepts control
   traffic first, so a CLOSE removes the pending operation before it
   can reach a replacement flow. The endpoint rechecks authorization
   and tries the socket again. A response carries the original tag.
   A sample at or past the deadline returns `WouldBlock` without reading.
   After a deferred reply the provider starts another turn before
   considering an [idle wait](waiting.md).

The timeout is a provider scheduling policy. A stalled guest or slow
device can delay the next time sample. The client has a separate
absolute deadline. It must retire the channel after an ambiguous
reply. The [stream API](../../integrations/cathedral/streams/) also
offers immediate reads. Use those with older providers.

## Make both workers wait

Follow the [guest setup](README.md#boot-in-a-fresh-linux-namespace).
From the Network checkout run the following commands.

```bash
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=4 DELAY_MANIFEST=1
make -f examples/cathedral/Makefile tap GUEST=resources IP_VERSION=6 DELAY_MANIFEST=1
```

In the ordinary success scenario nginx serves the manifest at 96 bytes
per second and the asset at 2048 bytes per second. The refusal scenario
stays unchanged. Check `resources.log` in each printed work directory
under `build/network-guest/`. The `Network resource reads` line contains
three counters for the asset and then the same three for the page.

- Deferred counts reads held after the initial socket check.
- Resumed counts those that returned a result before timeout.
- Timed out counts empty replies after a bounded wait.

The seventh value counts service turns starting with both reads
pending. The last two count overlapping turns starting with an asset
or page read pending, respectively. A worker can spend an entire
overlap waiting on one call. The [comparison](compare.mk) requires
each owner to issue a command or have an outstanding read serviced
during those turns. Run `make -f examples/resources/compare.mk check`
to test this condition with synthetic counters.

The [verifier](peer.mk) requires a positive overlap, resumed reads and
timeouts for each owner, balanced totals, successful asset and linked
page delivery and both orderly closures. The logs and channel counts
show broker progress. The packet captures independently show HTTP
and TCP behavior.

| Family | Asset deferred / resumed / timed out | Page deferred / resumed / timed out | Turns with both waiting |
| --- | ---: | ---: | ---: |
| IPv4 | 20 / 4 / 16 | 12 / 2 / 10 | 84 |
| IPv6 | 19 / 3 / 16 | 13 / 3 / 10 | 79 |

In the [IPv6 capture](pending-6.pcap) packets 42, 54 and 64 carry the
manifest response in parts of 96, 96 and 53 bytes. Between the first
two, the asset client acknowledges the next 2048 bytes despite a repeat
of the last segment. Packet 56 then acknowledges the second manifest
segment. Follow the two streams independently.

```bash
make inspect
build/inspect/inspect examples/resources/pending-6.pcap --follow 17 --sequence
build/inspect/inspect examples/resources/pending-6.pcap --follow 34 --sequence
```

These two runs used the candidate build below. Each worker had an
independent permit. Each occupied one socket and produced exactly one
successful stream close. The unsupported coding scenario then released
the cancelled page and completed the other transfer.

## Immediate and deferred reads

Use the [comparison procedure](waiting.md#repeat-the-comparison)
without `DELAY_MANIFEST`. Both builds wait for channel traffic between
idle device polls. Only the candidate requests deferred reads.

- [Baseline](https://github.com/CathedralOS/Network/commit/6a593fd037e9c34a6273e7459d796107fa46f2e4)
  uses immediate reads.
- [Candidate](https://github.com/CathedralOS/Network/commit/76b0a41aca41cf6cc11e456742f269f12bcf27de)
  passed 81 native and Psi comparisons per build. Each ELF measured
  413040 bytes, up 4096. The provider's selected structures grew by
  160 bytes for two endpoints, to 158120 bytes.
- [Runner](https://github.com/CathedralOS/Network/commit/abc478a49cffefaca6729b9f4d03d3662d62bac7)
  uses the same [kernel, compiler and peer versions](README.md#recorded-runs)
  for both builds. See [the clocks](waiting.md#clocks-and-checks) and
  [all runs](reads.tsv). A dash denotes an absent counter or FIN.

Each row gives the median of four launches. CPU and elapsed time are
the provider's, and CPU % uses each launch's individual ratio. Network
spans address acquisition through the asset FIN. First ACK measures the
first manifest payload to its covering ACK. After idle is the slowest
asset ACK after a quiet gap in each run.

| IP | Page | Read | CPU s | Elapsed s | CPU % | Network s | First ACK ms | After idle ms |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | Normal | Immediate | 2.23 | 9.45 | 23.5 | 8.71 | 17.9 | 63.2 |
| 4 | Normal | Deferred | 1.16 | 8.48 | 14.7 | 8.53 | 10.3 | 39.5 |
| 4 | Refused | Immediate | 1.99 | 9.05 | 23.5 | 9.23 | 37.3 | 46.0 |
| 4 | Refused | Deferred | 1.32 | 10.34 | 12.7 | 8.59 | 14.7 | 35.7 |
| 6 | Normal | Immediate | 1.79 | 5.52 | 31.2 | 5.46 | 15.1 | 59.3 |
| 6 | Normal | Deferred | 0.89 | 5.55 | 16.3 | 5.25 | 11.5 | 37.9 |
| 6 | Refused | Immediate | 1.63 | 5.59 | 29.7 | 5.40 | 21.5 | 38.2 |
| 6 | Refused | Deferred | 0.99 | 5.77 | 17.2 | 5.32 | 16.4 | 33.9 |

- All 16 pairs showed fewer IPC wakes and lower CPU for the asset
  client. Median IPC wakes fell from 286 to 56.5. Median CPU charged
  to the asset task fell from 392.3 to 75.0 ms. Its median share of
  its own elapsed time fell from 10.0% to 1.7%. The final four columns
  come from the supervisor and asset rows of each `observed.costs`.
- The provider's CPU share fell in 14 pairs, with a median across
  all launches of 25.7% for immediate reads and 15.6% for deferred
  reads. Elapsed guest time went down in nine pairs and up in seven.
- First ACK and slowest quiet ACK each improved in 12 pairs. The
  largest quiet ACK regression was IPv4 normal round 2, from 18.2 ms
  to 85.2 ms. A fast payload ACK can still follow a slow setup. In
  IPv6 refusal round 2 the candidate saw the SYN+ACK after 264 ms
  and needed 603 ms from SYN to the first payload ACK. The earlier
  [slow ACK evidence](waiting.md#results) remains relevant. This
  shared emulation environment cannot establish a delivery guarantee.
- The first exploratory comparison stopped after six launches. A
  40 ms manifest exchange completed before a waiting asset worker
  issued another command. The guest and HTTP checks passed. The
  original fairness check required a new command during overlap.
  After adding the pending-turn counters we restarted all four
  rounds. Only those 32 new launches appear in the table. The last
  refusal round in each family exercised this case again. IPv4 had
  ten overlapping asset wait turns and IPv6 had thirteen. Both
  transferred the entire asset and closed its socket.
