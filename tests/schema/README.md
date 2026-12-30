# Export a public result

[tests.omg](tests.omg) shows how to consume public results. It knows
the application schema in [report.proto](report.proto) and imports no
private layout details. The same Omega metadata can drive a different
encoding. The library has no protobuf dependency.

Run `make check-tests/schema` for native and Psi tests. Run
`make -f tests/schema/Makefile` with protoc 3.15 or newer for the
independent byte comparison. From the repository root, inspect a message
with the following command.

```sh
build/check/tests/schema/schema |
  protoc -Itests/schema --decode=network.example.Report report.proto
```

The output describes a captured packet with an HTTP operation that needed
300 bytes of output space. The [input frame](tests.omg) has three stored bytes and an original length of eight. The fixture exports coordinates without copying packet contents.

| Network type | Mapping in this application |
| --- | --- |
| [Capture status](../../analysis/capture/pcap/record.omg) | A protobuf enum reserves zero for unspecified and uses the active case number for known statuses. |
| [HTTP header outcome](../../protocols/http/response_head.omg) | A oneof uses each case number as its field number. Each variant owns a nested message. In Short, field 1 is the required length. In Written, field 1 is the actual length. The empty variants still have a presence tag. |
| [Record coordinates](../../analysis/capture/pcap/record.omg) | An optional field per numbered member preserves zero-valued metadata. Field 10 uses sint64 for the signed clock offset. Field 11 distinguishes a timestamp of zero from an untimed packet. |

[Sum visitation](protobuf.omg) reads the active case number and its
payload. [Record inspection](coordinates.omg) verifies every name and
number against the external schema before emitting in field-number
order. The two scopes are independent. Field 1 in Coordinates carries
the Status enum, whose Packet case is number 3.

The encoder accepts only these shapes. It tests short output, ten-byte
integers and the most negative clock offset. Discard the entire buffer
on error. Treat decoded offsets as untrusted. Verify the capture identity,
section and byte range before opening the referenced bytes.

## Protocol evidence

[records.omg](records.omg) gives the external name map for 145 fields
on 23 DNS, QUIC, TLS and HTTP/2 records. Within each quoted list, the
first name has ID 1. [fields.omg](fields.omg) collects each reflected
name at its declared ID and compares the complete sequence. This test
covers contiguous positive IDs only. A future schema with retired
numbers needs explicit gaps. [flows.omg](flows.omg) uses the same
check for packet, conversation and timing records.

For example, DNS Record field 6 is the data offset and field 7 is the
length. Preserve the input message identity for both. Export only the
initialized portions of a buffer or list. Never dump backing storage.
A decoded HPACK block may contain credentials. Treat it as sensitive
even if names and values use separate ranges. Protocol RFCs still
determine wire bytes. The IDs describe the consumer's record fields.

## Packet reports

[The packet schema](../../tools/inspect/packets.proto) numbers the
coordinates, ten Layer fields and four Field members. Metadata checks
in [flows.omg](flows.omg) cover the two packet types alongside the flow
records. The exporter adds a name after the numbered members.

After `make inspect`, run `make -f tests/schema/packets.mk check`. Decode
with protoc, re-encode and compare bytes. Independently compare the
coordinates, clocks, decode status, DNS hint, layer ranges and every
field with JSON output. Tests include PCAP, PCAPNG, untimed frames,
a pipe, an empty selection and an interrupted capture. The peer suite
runs both report checks. Use `make -f tests/schema/packets.mk scale`
for the larger generated peer comparison.

## TCP segment reports

[segments.omg](segments.omg) checks the ten passive TCP records against
their field names and numbers. The [CLI encoder](../../tools/inspect/views/protobuf/segments.omg)
reads Position, Progress, Time and the repeat, coverage and SACK case numbers
through Omega reflection. A receiving program can use the
[TCP schema](../../tools/inspect/tcp.proto) directly.

After `make inspect`, run `make -f tests/schema/tcp.mk`. Protoc decodes
and re-encodes complete reports for five inputs and a filtered repeat trace. The checks compare
packet links, ACK timing, repeated bytes, stall evidence and totals
against JSON. TShark supplies an independent comparison of sequence,
ACK, window and payload length on 169 segments. The fixture also tests
a filtered recovery, an exhausted flow table and truncation across a
batch boundary. See [reader requirements](../../tools/inspect/guides/protobuf.md#tcp-segments).

The two Linux idle traces also round trip through the expert report.
Each keeps eight probes, eight replies and their sequence links and
capture delays. The [independent test](../differential/tcp-idle.mk)
compares those links and times against raw TShark fields.

The repeat trace in expert mode includes all eight findings on seven packets
and checks the exact code and severity for each. A second selection
matches six segments with no findings. Both must retain a summary.

For a larger check, build `programs` in
[the benchmark Makefile](../benchmarks/capture/Makefile), then run
`make -f tests/schema/tcp.mk scale`. A Linux x86-64 run with 131,072
conversations and 262,144 packets produced 24,960,552 bytes. The
inspector peaked at 180,248 KiB RSS with repeat tracking, up from
169,752 KiB in the earlier run. After decoding the output with
protoc, all 131,072 frame, stream and acknowledged-frame triples matched
TShark in order. This synthetic workload retains one ACK boundary per
sender. Memory use depends on the number and depth of active histories.

## Conversation reports

[flows.omg](flows.omg) looks up the 56 fields across eight record types
by their Omega IDs and checks their semantic names. The packet Endpoint
is declared in evidence.omg and also exported through inspect.omg.
[The CLI schema](../../tools/inspect/conversations.proto) uses those IDs
for the corresponding fields. The same reflection test checks the 18
numbered fields in five [statistics types](../../analysis/statistics/#response-groups).
These types have their own numbering scopes outside the flow schema.
The tool reads the Stage number from
Omega's active case. Its envelope has a separate numbering scope.

After `make inspect` run `make -f tests/schema/conversations.mk check`.
The fixture checks both directions against protoc, preserves stream
numbers through filtering, checks a no-match query and requires a
partial report and exit 4 at capacity one. The [scale test](conversations.mk)
runs with `make -f tests/schema/conversations.mk scale` and compares
every exported reply with TShark after independent protobuf decoding.

## Transfer reports

[Transfer tests](transfers.omg) check 87 IDs on 18 records, four HTTP/3
stream phases, four [transport selections](../../hosted/http3_browser/selection.omg) and eight [handoff](../../hosted/http3/handoff.omg)
phases. Use separate enums for stream and handoff progress. Treat
both local port fields as private by default.
The [HTTP timing fields](../../hosted/http/streaming/timing.omg)
use provider timestamps. The [QUIC report](../../hosted/http3/timing.omg)
uses elapsed microseconds per batch. Do not combine raw clock origins.
In the scheduled HTTP Progress record, field 1 retains the public name
`index` and identifies the job. Project it as `job_index` in an external
schema if desired. Only serialize initialized lengths and approved
header data. Redact or omit sensitive redirect URLs and media parameters.
Results with HTTP status and transport outcome retain their original
numeric values. The field IDs label the members, not their values.

The pinned compiler needs the defining records for field inspection.
The ordinary client continues to use the re-exports in `fetch.omg`.
Omega [#30438](https://github.com/CathedralOS/Omega/pull/30438) adds
reflection through the transparent aliases.

For [EventSource](../../hosted/eventsource/session.omg), fields 1–5 of
`Limits` are header, idle and total time in milliseconds followed by the
encoded and decoded byte limits. Fields 1–7 of `Result` carry phase, reason,
whether this step attempted a connection, transport outcome, HTTP status,
delivered event count and the monotonic retry time in milliseconds. Keep the
clock origin with any persisted time. These numbers describe observations.
A subscription and the authority to resume it stay with the caller.

## Describe a route

[Route tests](routes.omg) visit each active case and compare payload
names in stable-number order. Use those IDs in an external tagged
union, with a separate message per case and zero reserved for unknown.
The record tests also check the nested fields.

| Type | Case IDs | Records |
| --- | --- | --- |
| [HTTP Destination](../../hosted/http/pinning.omg) | System 1, Pinned 2 | [Candidate](../../clients/racing/race.omg) |
| [HTTP/3 Route](../../hosted/http3/fetch.omg) | Direct 1, Alternative 2 | [Entry](../../clients/alt_svc/policy.omg) |
| [Resolver Plan](../../hosted/routed_https/resolution.omg) | ServiceDoH 1, ServiceDoT 2, DoH 3, DoT 4, ReuseDoH 5, ReuseDoT 6 | Service, Candidate, [Scope](../../clients/dns/session.omg) |

The tests import types without granting network access. Export only
the data the recipient needs. Hostnames and numeric addresses can
identify a private destination. Copy only the logical prefix of a
counted buffer. Grant and partition numbers are local references.
On import, require fresh authorization, validate every endpoint and
recheck deadlines against the current clock. A decoded route must
never choose system resolution or open a socket on its own.

## Maintain a stable mapping

Public outcomes in the wire, analysis, client and stack packages use
Omega [numbered cases](https://github.com/CathedralOS/Omega/blob/main/wiki/spec/language/data_and_literals.md).
Look up an ID within its declaring type. Payload field IDs are local to
the containing case. IDs may repeat in other types. For persisted data,
identify the message schema and version separately. A standalone number
cannot identify its type.

- Give new portable cases an unused positive ID. Keep the existing ID
  through renames or reordering. Retire removed numbers in Omega and
  reserve their counterparts in the external schema. Never recycle them.
- Check `has_stable_number` before reading `stable_number`. Keep the
  runtime discriminator, declaration position and protocol constants
  independent of that number. Protocol codecs still own RFC byte values.
- Decide how readers handle missing and future cases before writing a
  format. Preserve unknown data or refuse it explicitly. Never grant a
  capability from a decoded number. Socket handles, in-flight operations
  and process authority stay local.

### Guest and inspector choices

The following case numbers are local to the named declaration. They
let a host describe an observed step without transferring any authority.

| Type | Numbered cases in ascending order |
| --- | --- |
| [Broker Profile](../../examples/cathedral/service/broker.omg) | 1 Single, 2 Pair, 3 Linked, 4 Events |
| [Client Result](../../examples/cathedral/service/client.omg) | 1 Failed, 2 Refused, 3 BadBody, 4 TimedOut, 5 Verified, 6 Resolved, 7 Blocked |
| [Client Step](../../examples/cathedral/service/client.omg) | 1 More, 2 Complete, 3 Failed |
| [DNS Action](../../examples/cathedral/service/question.omg) | 1 Send, 2 Wait, 3 Expired, 4 Limited, 5 Complete |
| [Response Event](../../examples/cathedral/service/responses.omg) | 1 More, 2 Fast, 3 Slow, 4 TimedOut, 5 Failed |
| [Subscription Finish](../../examples/events/subscription/feed.omg) | 1 Retry, 2 Closed, 3 BadID, 4 Media, 5 Failed |
| [Large export Format](../../tools/inspect/views/large/sources.omg) | 1 Raw, 2 Acknowledged, 3 Http, 4 Http2, 5 Events |

The [hosted dialer](../../hosted/racing/dial.omg) retains unnumbered
`Live` and `Progress` cases. They hold pending sockets or a connected
flow. Export an observation about the result instead of serializing a
handle. The guest control protocol and the RFC codecs each retain their
own existing byte encodings.

### Packet export scale

On Linux x86-64 with Omega b74e435, a single local run of the
[scale recipe](packets.mk) wrote 252,234,559 bytes for 262,144
packets in 2.07 seconds. GNU time reported 1,960 KiB peak RSS for
the inspector. This figure excludes generation, the reader and all
reference work. For an independent comparison, the filtered run
selected 8,192 replies. Every decoded packet number and destination
port matched TShark 4.4.19. Recheck on the intended system.

## DNS answer evidence

[`portable_join_evidence`](tests.omg) verifies all 13 field IDs on the
[public record](../../analysis/joins/evidence.omg). Run
`make -f tests/differential/Makefile joins` after `make inspect` to check
[protobuf output](joins.mk) against JSON and the TShark reference.
The test compares every DNS reference in the two capture formats,
round-trips the binary report through protoc, checks partial reports
and repeats a section 32 times to exercise output buffering and isolation.

## Aligned comparisons

The `portable_alignment` case in [tests.omg](tests.omg) checks the
field identifiers of the first packet match and the clock difference.
It also visits every [time direction](../../analysis/capture/pcapng/epoch.omg)
through the public reflection API. [Capture comparisons](../differential/clocks.mk)
check the original packet and timestamp coordinates using TShark.
