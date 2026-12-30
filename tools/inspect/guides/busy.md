# Inspect many active conversations

[Inspector](../README.md) · [Service timeline](timeline.md) · [Stream events](events.md)

Use `--decoders` when a service has many connections. Use `--flows`
when a capture also includes unrelated traffic. For a pipe, size both
before the first packet arrives. The command prints rows as it reads.

```sh
make -f tests/differential/Makefile active-decoders
capture=build/differential/active-decoders/live
build/inspect/inspect "$capture" --decode http 38080 --reorder \
  --decoders 4097 --where 'tcp.stream in {0,4096}'
build/inspect/inspect "$capture" --timeline web:38080 --stats \
  --reorder --decoders 8192 --flows 65536
```

The fixture opens 4,097 TCP connections and sends all requests before
any responses. Two requests arrive out of order. The first command
shows the GET and 204 on both connections, then a summary with
`reorder_released=2` and 8,194 messages before filtering. The timeline
includes SYNs and FINs. A FIN carrying the response has two events.

## Choose limits

| Option | What it counts | Range | Default |
| --- | --- | --- | --- |
| `--decoders N` | Conversations matching the selected service ports | 1 to 65,536 | 4,096 |
| `--flows N` | TCP and UDP conversations in the entire capture | 1 to 1,048,576 | Larger of 4,096 and the requested decoder count |

Put these options after `--reorder` and before `--where`. When specifying
both, use `--decoders` first and allow at least as many flows. Each
conversation retains its slot through the end of the scan, including
after FIN. Filtering output never reduces the number of slots consumed.
The [timeline](timeline.md) shares one decoder budget across all bindings.

`--decoders` works with capture-order application reports, including
[whole-flow export](captures.md#save-whole-flows-matching-an-event).
Packet selection, matched exchanges, object export, DNS fallback,
deferred QUIC attempt lists and single-stream replay use their own
limits. For raw TCP analysis use [`--flows`](tcp.md#size-tcp-analysis).

## Check for missing evidence

- `untracked` counts packets that could not get a global flow identity.
- `decoder_skipped_conversations` and `decoder_skipped_packets` count
  eligible traffic beyond the service budget. The original stream
  numbers of other conversations stay unchanged.
- Either condition returns exit 4, even if all missing connections fall
  outside the predicate. A [whole-flow export](captures.md#save-whole-flows-matching-an-event)
  fails before writing any bytes. JSON and TSV output can be partial.

## Memory and protocol limits

The scanner reserves zeroed virtual memory in groups of 4,096 decoder
slots. An exact limit of 4,097 admits only one connection in the
second group. Each group has separate application scratch space, a
[recent packet history](events.md#check-recent-retransmissions) and,
when requested, a [128-segment queue](reordering.md). Exhausting a
group's pool can fail the scan even if another group has spare space.
For example, [request text](events.md#match-responses-by-request-host-and-path)
has room for one short request per connection and 128 additional
or longer requests per group. The inspector borrows only the fields
named by a predicate or a column. This filter finds the response to
the last connection without printing its path.

```sh
build/inspect/inspect "$capture" --decode web 38080 --reorder \
  --decoders 4097 --where 'web.response.request_path=/4097'
```

A sender starts with 256 bytes of contiguous history. A longer stream
or an overlap promotes it to the 4,096-byte ring, preserving all the
observed bytes. This reduces resident memory for many short requests.
Large responses or many simultaneous gaps can touch more pages.

## Compare against TShark

```sh
make -f tests/differential/Makefile active-decoder-scale
```

The target uses GNU time at `/usr/bin/time`. Set `TIME` to override
that executable. This [offline workload](../../../tests/differential/active-decoders.mk)
uses 65,536 connections and 327,682 packets. It compares all 131,072
HTTP rows, including each packet number, stream ID, method, status
and response's request packet. It also compares all 65,536 linked
Host and path pairs against TShark by joining the request and response
on `http.request_in`. The inspector runs with a 3 MiB stack.

One Linux x86-64 run with GNU time measured the TSV projection below.
Both commands project the frame number, `tcp.stream`, `http.request.method`,
`http.response.code` and `http.request_in`. The inspector uses `--reorder`
and TShark uses `tcp.reassemble_out_of_order:TRUE`.

| Connections | Inspector time | Peak RSS | TShark time | Peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 4,097 | 0.13 s | 8,616 KiB | 0.49 s | 168,440 KiB |
| 65,536 | 2.54 s | 95,272 KiB | 4.75 s | 444,940 KiB |

The separate linked-field test used 114,592 KiB peak RSS for the
inspector to retain and project all 65,536 Host and path pairs. TShark
used 444,440 KiB to produce the source rows. An additional AWK process
joined those rows by request packet and is excluded from that RSS.

These are short requests and empty responses on an offline synthetic
workload. At 65,536 connections, using a full ring from each SYN took
586,912 KiB before the compact prefix was added. Use your own packet
sizes and mix of applications when estimating memory.
