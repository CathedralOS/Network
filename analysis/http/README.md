# HTTP/1.1 evidence from TCP segments

`network_http_observe` joins [TCP observations](../tcp/) to the
[HTTP/1.1 framer](../../protocols/http/). Each `Direction` owns a 4,096-byte
TCP window, a contiguous HTTP prefix and an incremental parser. No socket,
clock or capture handle is required.

## Feeding a capture

1. Select one direction of a connection. Demultiplex, strip link and IP
   headers and apply your checksum policy before calling `push`. Supply
   a nonzero packet ID, the captured TCP segment slice and the original
   TCP length from the enclosing IP header. Exclude link padding.
2. Supply the SYN or, before pushing any payload, call `align` with a
   known HTTP start sequence. Without either, `UNALIGNED` preserves
   transport observations and waits. It never searches arbitrary bytes
   for a plausible request line.
3. For a response to HEAD or CONNECT, set `d.parser.response_to_head` or
   `d.parser.response_to_connect` before feeding that response. The caller
   owns request/response pairing and any interim response handling.
4. On `READY`, inspect `d.parser.message` with byte offsets into `d.prefix`.
   Only the first `d.parser.message.consumed` bytes belong to that message.
   Copy any evidence you need before `consume`, which retires that prefix
   and resets the parser, including its request context. Set the next
   context before calling `poll` for a pipelined suffix.
5. Repeat while `READY`. After a successful protocol switch, consuming
   the message returns control to the caller. Status becomes `HANDOFF`
   and unparsed bytes remain in `d.transport`.

### Mapping a field to packets

The [request test](tests.omg) delivers a CRLF split over packets 11 and
12. The request starts at TCP sequence 1. The first field value starts
at HTTP byte 22, which maps to sequence 23 in packet 12.

```omega
use {network_http_observe}/observe.omg as obs;

// d is an @Direction with a READY message and at least one field.
let offset: u64 = d.parser.message.fields[0].value.offset;
let evidence: |obs|::Source = |obs|::source(d, offset);
```

The returned length runs to the next packet change or message end.
Intersect it with the field length and repeat at the next offset for
a field spanning multiple packets. A zero length means no mapping.
A conflicting overlap before consumption invalidates readiness. Check
the current status before using cached metadata. After retirement a
retransmission starting before the retained window reports `OUTSIDE`.
Past observations cannot establish which bytes a remote endpoint accepted.

## Incomplete or ambiguous input

| Status | Meaning |
| --- | --- |
| `WAIT` | More bytes or an observed FIN are needed. |
| `GAP` | The first unavailable byte is at `d.available`. Out-of-order data or an incomplete capture may still be filled. |
| `END` | FIN and no remaining message bytes. |
| `TRUNCATED` | A TCP header was cut short, or FIN ended an incomplete HTTP message. |
| `CONFLICT` | Differing overlaps, contradictory boundaries or ambiguous sequence order. |
| `RESET` | Observed RST, which does not complete a close-delimited response. |
| `OUTSIDE`, `LIMIT` | Segment outside the retained left edge or capacity exceeded. |
| `INVALID`, `UNSUPPORTED` | Failed TCP or HTTP validation, or unsupported HTTP framing. |

`d.segment` records the most recent transport finding, including the
captured and expected byte counts. A shorter payload can contribute a
prefix. Capture exhaustion alone cannot delimit a response. EOF is passed
to the HTTP parser only after FIN and complete coverage up to that FIN.

Terminal errors set `d.stopped`. The observer preserves evidence and refuses
further parsing, including pipelined bytes after ambiguous framing. It
does not attempt to guess a new boundary. The 4,096-byte window bounds
each retained message, including headers and chunk framing. A full
incomplete prefix reports `LIMIT`.

Run from the repository root.

```sh
omega build --compare-tests --build-dir build/http-observe analysis/http/build.omg
```

The synthetic fixtures test split headers, pipelining, late data before
FIN, chunked and close-delimited bodies, HEAD and upgrade contexts, packet
provenance, conflicts, ambiguous lengths, capture limits and resets.
