# Waiting between guest network turns

The [HTTP provider](service/provider.omg) asks the kernel to wake it for an
application request or at the next clock tick. The [wait policy](../cathedral/service/idle.omg)
also lets DHCP, address probes and DNS give up the CPU between polls.
The guest uses its existing clock and channel rights. Other profiles
leave waiting disabled.

## How a turn works

1. Sample the clock. Check address validity. Admit at most one Ethernet
   frame. Visit each active channel once. Poll the socket service for
   one outgoing frame.
2. If the device received a frame, the socket produced a frame or a
   client command advanced, immediately start the next turn. This
   keeps queued data moving even when the other owner stops reading.
3. On an idle turn, build a wait list of the remaining channel receivers.
   Omit inactive endpoints. The kernel checks readiness when entering
   the wait, including a request queued since the last visit. Both
   active owners get a turn after a wake, regardless of the reported
   receiver. During address acquisition there are no receivers yet.
4. Use an absolute deadline one tick after the **start** of the turn.
   Never advance that deadline because a poll took time. A timer wake
   drives another device poll even if all clients were quiet. The
   [VirtIO driver](https://github.com/CathedralOS/Cathedral/blob/cca8bf49a568db15db102940f8e359f5017e2a3a/source/platform/drivers/virtio-net/driver.omg)
   polls receive descriptors. There is no device interrupt subscription
   in this example. A tick is 10 ms. Scheduling and time spent servicing
   packets can delay the next turn beyond that interval.
5. Abort on a wait error, invalid receiver result or invalid clock.
   Ordinary transport timers, owner deadlines, the address lifetime
   and the total turn budget still apply.

Each `Network resource waits` line reports timer returns, IPC returns,
the longest interval from a waiting turn's clock sample to the return
sample in ticks, HTTP service turns, turns with both broker flows open,
and the number of commands handled for each open flow during those
turns. The asset count precedes the page count. A command may receive
`WouldBlock`. Use the verified byte totals, HTTP responses and ACKs
for delivery evidence. The first three counters include acquisition.

## Repeat the comparison

Build the [resource guest](README.md#boot-in-a-fresh-linux-namespace)
at the two Network revisions below, for the same IP family, using the same kernel
and compiler. Keep both generated work directories. Use trusted builds.
Run from a Network checkout containing the updated timing recipe
with the original host environment
including `LAB`, `QEMU` and `OVMF`. Set `BASELINE_WORK` and
`CANDIDATE_WORK` to the two printed guest directories.

```bash
make -f examples/resources/compare.mk compare IP_VERSION=4 \
    BASELINE="$BASELINE_WORK/build/network-guest" \
    CANDIDATE="$CANDIDATE_WORK/build/network-guest"
```

Repeat with the IPv6 work directories and `IP_VERSION=6`.
[The recipe](compare.mk) checks the build records and kernel and bundle
digests, then copies the kernel and each distinct bundle to a new
directory for every pair. Each pair uses a fresh isolated namespace
per mode, checks the DNS and TCP exchange, compares responses, and
compares nginx requests with TShark. Baseline and candidate reverse
order on even rounds. The default is four rounds. `ROUNDS` accepts
3 through 7. The printed directory contains `times.tsv`, tool versions,
build records, captures and guest and peer logs.

To sample ACK delays from the checked-in baseline captures alone,
run `make -f examples/resources/compare.mk sample` with TShark.
Columns after the filename are the manifest delay, number of post-idle
samples, largest post-idle delay, three durations starting at SYN,
quiet sample count and largest delay, whole network exchange and
page handshake delay. Set `CAPTURE=/absolute/path/to/trace.pcap` to
sample one of the same fixture's live captures.

## Clocks and checks

CPU and elapsed columns in [the results](timing.tsv) use the
[provider's guest clock](service/costs.omg), including address acquisition.
The TCP columns use QEMU capture timestamps, which have their own
time base. All durations except `max_ticks` are microseconds. The kernel
[calibrates](https://github.com/CathedralOS/Cathedral/blob/cca8bf49a568db15db102940f8e359f5017e2a3a/source/kernel/boot/uefi/runtime/interrupts/timer.omg#L457)
the [execution clock](https://github.com/CathedralOS/Cathedral/blob/cca8bf49a568db15db102940f8e359f5017e2a3a/source/kernel/boot/uefi/runtime/devices/hw_io.omg#L153)
over five nominal PIT periods. Calibration and scheduling can vary
between emulated boots. Compare the fraction of each guest's elapsed
time charged to its provider and use the packet clock for network
progress. Neither measures host CPU consumption.

- `manifest_ack_us` starts at the first Linux payload segment on
  port 41911 and ends at the first guest cumulative ACK covering it.
  That ACK must precede the asset client's FIN. `manifest_total_us`
  measures from the page client's SYN to that ACK. `page_close_us`
  starts at the same SYN and ends with the guest page FIN. A dash
  means that cancellation ended the session without a FIN.
  `page_syn_ack_us` measures from the guest page SYN to the first
  captured SYN+ACK. This can include delay in QEMU's receive path.
- On port 41910, an idle sample begins on a segment extending the
  asset data after at least 250 ms with no asset payload. The first
  covering ACK ends the sample. Retransmission leaves its original
  start time in place. Each run must include at least one such ACK.
  `max_idle_ack_us` records the slowest. `asset_total_us` measures
  from the asset client's SYN to its FIN.
- A payload gap can occur with older data outstanding. `quiet_samples`
  counts only samples where the guest had acknowledged all earlier
  asset bytes. `max_quiet_ack_us` is the largest such delay, or a dash
  if there were no samples.
- `network_total_us` measures from DHCP Discover or IPv6 Router
  Solicitation to the guest asset FIN.
- Each candidate run must have both timer and IPC wakeups, overlapping
  open flows, and commands from both owners during that overlap.
  Both versions must deliver the complete asset. The `encoded` case
  must reject the unsupported manifest and retire only its session.

## Results

On [Network 9130d7e](https://github.com/CathedralOS/Network/commit/9130d7e521dfcf6df74a3e78acc6dc039d0cbef9)
the provider continuously polled. On
[Network 6a593fd](https://github.com/CathedralOS/Network/commit/6a593fd037e9c34a6273e7459d796107fa46f2e4)
it used the wait policy. The
[comparison runner](https://github.com/CathedralOS/Network/commit/e200c808b21742684fec6997b6023b87a52c0855)
used those two guest builds for each IP family. Replaying the captures
with the current recipe added the quiet, whole exchange and SYN+ACK
columns and reproduced the original six packet measurements exactly.
The kernel, guest compiler and peer versions match the [baseline](README.md#recorded-runs).
The new builds ran 78 native and Psi comparisons each. Each new ELF
occupied 408944 bytes, up 4096. The selected provider structures grew
from 157928 to 157960 bytes.

The table gives medians of four boots per row. CPU % uses each
provider's individual CPU / elapsed ratio. Network spans address
acquisition through the asset FIN. First ACK is the manifest payload
to ACK delay. After idle is the median of each run's slowest ACK after
a quiet gap. For ranges and individual pairs, see [timing.tsv](timing.tsv).

| IP | Page | Provider | CPU s | Elapsed s | CPU % | Network s | First ACK ms | After idle ms |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 | Normal | Poll | 7.61 | 7.79 | 96.9 | 10.67 | 64.5 | 95.0 |
| 4 | Normal | Wait | 3.11 | 9.77 | 34.8 | 9.87 | 31.8 | 192.2 |
| 4 | Refused | Poll | 9.81 | 10.20 | 97.3 | 9.97 | 33.6 | 77.7 |
| 4 | Refused | Wait | 3.32 | 9.70 | 32.7 | 10.08 | 59.3 | 95.1 |
| 6 | Normal | Poll | 6.09 | 6.46 | 95.7 | 5.95 | 62.0 | 58.2 |
| 6 | Normal | Wait | 1.74 | 5.50 | 39.2 | 5.82 | 19.9 | 109.8 |
| 6 | Refused | Poll | 6.10 | 6.45 | 95.0 | 6.33 | 89.1 | 138.4 |
| 6 | Refused | Wait | 2.70 | 6.12 | 40.7 | 5.84 | 34.2 | 105.4 |

- Waiting reduced provider CPU in all 16 matched pairs. Median CPU
  share across all runs went from 96.7% to 37.4%. Waiting ranged
  from 19.7% to 58.4%. Both clients issued commands while the sockets
  overlapped in all 16 waiting boots. Each had 187–735 timer wakes,
  57–371 IPC wakes and a longest wait of one to five ticks.
- The packet span shortened in nine pairs and lengthened in seven.
  The largest increase in guest elapsed time was 4.07 seconds on
  IPv4 normal round 2. On that same pair, the asset SYN to FIN time
  on the packet clock went from 4.25 to 4.15 seconds. Neither clock
  supports a consistent speedup.
- Manifest ACKs were faster in 11 pairs. The slowest quiet ACK got
  worse in 11 pairs, with a median paired increase of 9.1 ms.
  [IPv4 normal round 4](delayed-4.pcap) had a 501 ms example. Packet 92
  carried the final 206 bytes. Linux sent a FIN twice before packet 95
  acknowledged those bytes. This is far longer than the requested
  interval. The driver has one receive descriptor and reads packet
  bytes individually. A capture cannot separate device, emulation,
  scheduling and wakeup delays.
- [IPv6 refusal round 4](retry-6.pcap) in the polling baseline exposed
  a checker error. Linux repeated its SYN+ACK in packets 43 and 45.
  The guest returned 26 as expected. The original checker stopped on
  the duplicate. The [updated checker](peer.mk) allows a matching
  repeat only before further traffic on that flow and records the two
  retry counts in `observed.retries`. All 32 original boots passed
  verification on replay with their nginx logs. No sample was replaced.

The runs shared a host with other workloads. They support enabling
the wait in this example to save CPU. Keep it optional when response
latency matters. A deadline of one tick does not guarantee a delivery
time.
