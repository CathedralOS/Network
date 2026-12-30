# Observe a server clock

Use `{network_ntp_client}/client.omg` for one round trip to an
authorized SNTP server. This pure package does no I/O and changes
no clocks. A successful sample describes the peer's claim. It has
no authenticated UTC provenance and cannot establish certificate
validity, lease freshness or a secure time of day.

See the [Cathedral worker](../../examples/streams/sntp/) for an
isolated exchange with chronyd and offline packet replay.

## One probe

1. Supply a fresh, nonzero 64-bit token and an independent inclusive
   Unix seconds interval in `Probe`. Read `started` and set an
   exclusive deadline using one monotonic millisecond clock.
   Specify its resolution (1–1000 ms). The deadline must be later
   than the start by at most 60000 ms.
2. Call `query` with 48 bytes of storage. Send exactly the returned
   48 bytes to a previously approved connected UDP peer. Zero
   means the parameters or destination were invalid. The token goes
   into the request transmit field. Production callers need their
   own unpredictable tokens and source ports. Echo checking alone
   gives no protection from an observer or an untrusted peer.
3. Pass the complete reply and the same local clock's arrival time
   to `measure`. Stop at the first answer or the deadline. Never
   truncate an extended response to 48 bytes. Check `Sample.status`
   before using the other fields.

Only `Observed` publishes `transmit_unix_ms` and `processing_ms`.
The transmit time describes the server at send, with fractions
rounded down to whole milliseconds. The processing interval uses
the two rounded server stamps. The round trip uses the caller's
clock, including any queueing and scheduling delays. A measurement
below its resolution can return zero. No offset or network delay
symmetry is inferred.

## Refusals

The [wire parser](../../protocols/ntp/) requires NTPv4 with the
48-byte fixed header. Version, trailer or mode profiles outside its
scope return `Unsupported`. Malformed input or a backwards local
clock gives `Invalid`. `Expired` takes precedence over packet
contents. An unexpected server mode or origin token gives
`Unrelated`. A zero stratum with nonzero reference ID gives
`Denied` (including Kiss-o'-Death). Other zero or excessive
strata and leap alarm 3 give `Unsynchronized`.

Zero server timestamps are invalid. Map each 32-bit seconds field
into Unix seconds 0 through 4294967295, spanning the 2036 NTP era
transition. The caller's interval must fit here and span fewer than
2147483648 seconds. Either receive or transmit seconds outside it
give `OutsideWindow`. Wire timestamps alone cannot prove the era.
Reversed timestamps or server processing above the round trip plus
one tick and one millisecond of rounding return `Inconsistent`.

Run `make check-clients/ntp check-protocols/ntp check-analysis/ntp`.
