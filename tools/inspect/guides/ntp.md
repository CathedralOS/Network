# Follow NTP requests and replies

Find the reply to an NTPv4 request and measure how much time passed
on the capture clock. The predicate filters output. It can hide the
query without removing it from the history.

```sh
make inspect
build/inspect/inspect tests/differential/ntp.pcap --ntp --where 'ntp.mode=4'
build/inspect/inspect examples/streams/sntp/alarm-6.pcap --ntp
```

Packet 2 in the first file matches packet 1. The capture shows 1,000,001
microseconds between those packets. The server's timestamps imply
4,563,402,752 units of 2⁻³² seconds, or 1.0625 seconds. The synthetic
values disagree. The command keeps both observations separate. The
second file is an [isolated guest](../../../examples/streams/sntp/)
talking to chronyd. Its reply echoes the right token but reports a leap
alarm, so the guest suppresses its time result.

## Read a row

Each JSON line describes one profiled UDP datagram on port 123.
Use the original file or a pipe. Fields such as `ntp.mode` in
[`--where`](filters.md) address packet evidence. Fields such as
`outcome` describe correlations in this report.

| Field | Interpretation |
| --- | --- |
| `packet`, `first` | Original one-based packet number and first tracked NTP packet for the scoped UDP flow |
| `status`, `udp_checksum_status` | Packet diagnosis and [checksum evidence](../../../analysis/packet/). Codes 1–4 mean absent, valid, mismatch and unverified |
| `captured`, `declared` | UDP payload lengths in bytes |
| `outcome`, `request`, `first_reply` | Pairing result and packet references. Zero means no unique reference |
| `candidates`, `expired`, `pending` | Candidate request numbers, unanswered requests expired by this observation and remaining unanswered count |
| `peer` | Independent server observation. A `sample` has two nonzero ordered timestamps and a usable leap indicator and stratum. Other outcomes include `alarm`, `kiss`, `invalid_stratum`, `missing_time`, `reversed` and `unknown` |
| `kiss_code` | Four uppercase ASCII bytes on a stratum-zero reply, for example `RATE` |
| `origin`, `receive`, `transmit` | Exact unsigned 32.32 words as decimal strings. An echoed transmit word may be a public token |
| `processing_raw` | Server transmit minus receive modulo one era, quoted in 2⁻³² seconds. Null unless a sample was observed |
| `delta_ticks`, `resolution` | Capture-clock difference as a decimal string for a first match with ordered timestamps. Otherwise null. Resolution uses PCAPNG if_tsresol, so 6 means microseconds and 138 means 2⁻¹⁰ seconds |
| `backward`, `evicted`, `history_lost` | Regressing capture timestamp, displaced request number or zero, and whether a candidate may be missing |

Only complete, 48-byte client and server messages can pair. IP fragments
are skipped. The [tracker](../../../analysis/ntp/#pair-messages)
distinguishes repeated identical replies from conflicts, and keeps
each answered request for the rest of its 30-second window. A new
query using the same token in that window makes subsequent matching
replies ambiguous. Only evidence from this capture is available.
A match does not establish peer identity, correct UTC, clock offset
or even delivery to the application.

## Save the pair

Use a stable seekable capture. Select either member of a unique
exchange to keep both full packets in original order. Opening this
subset assigns new packet numbers.

```sh
build/inspect/inspect examples/streams/sntp/observed-4.pcap --ntp --capture-exchanges --where 'ntp.stratum=8' >build/time.pcap
build/inspect/inspect build/time.pcap --ntp
```

The [two-pass verification and metadata policy](captures.md#save-whole-flows-matching-an-event)
applies. Check the exit status before using output. An observed leap
alarm, denial or UDP checksum mismatch remains visible in the export.
A selected partial, ambiguous, unsupported or unanswered message
returns 19 before output. A duplicate or conflicting response to a
selected pair also returns 19 even if the filter hid that response.
Unrelated unresolved traffic can stay outside the selection.

The JSON view tracks 4,096 NTP flows and reports `limit` if no flow
can be assigned. Each interface keeps 16 requests. In the export
pass, the [flow index](filters.md#size-the-flow-index) covers all TCP
and UDP traffic. The default 4,096 entries can be raised with
`--flows N`. Export refuses flow exhaustion, request eviction or
more than 131,072 stored ranges with exit 4. On Linux x86-64 the
JSON example mapped 3,584,000 bytes. Pair export mapped 17,883,136
bytes for the shared UDP workspace and 1,638,400 for the default index.

Run `make -f tests/differential/ntp.mk` after building to compare
both modes with TShark on five local captures and exercise derived
failures. This uses jq and editcap, with no network access.
