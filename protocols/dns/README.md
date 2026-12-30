# DNS message codec

`network_dns` reads and writes a DNS message in caller-owned bytes. Pass the
DNS payload only. Strip surrounding UDP headers or a TCP length prefix first.
All offsets are zero-based from the first ID octet. Ends are exclusive.

## Inspection

| Call in [wire.omg](wire.omg) | Result |
| --- | --- |
| `inspect(bytes)` | Header, counts, first question type and class, and `question_end`. With zero questions the end is 12. |
| `read_name(bytes, start)` | Expanded label sequence, including lengths and root, and encoded end. The first compression target is zero for uncompressed names. |
| `record(bytes, start)` | Resource record fields and RDATA range. Opaque types can be skipped by advancing to `end` on success. |
| `equal(a, b)` | Compares expanded names, ignoring ASCII case (RFC 4343). |

`OK` covers the requested unit only. Before treating `question_end` as the
first answer, check that there is exactly one question and at least one
answer. Header fields survive `SHORT` on the question. An incomplete RDATA
retains its advertised length and offset once the fixed fields are complete.
Use these fields for diagnostics only. `INVALID` covers malformed label or
pointer structure. A partial read alone cannot tell capture loss from a
malformed datagram.

Names follow RFC 1035 §§2.3.4 and 4.1.4. Every pointer targets bytes at
or beyond byte 12 and wholly before the current label run. The decreasing
ceiling excludes cycles, including those through ordinary labels.
The reader handles at most 32 jumps (`LIMIT` beyond that), 63 octets per
label, and 255 expanded octets. The general reader validates the shape of
a suffix, without assuming a known earlier record layout. The address
client additionally checks that the owner pointer references the correct
suffix of the echoed question.

## EDNS options

Walk [records](records.omg) with the provided cursor. For OPT (type 41)
check that it occurs once in the additional section, with a single
zero owner octet. Read [edns.header](edns.omg) from that complete record.
For version zero, call `option(bytes, @item, offset)` starting at
`item.data_offset`. Each Item gives a code and value range. Advance to
its end even for an empty value. End and Invalid are distinct results.
Always bound the number of options processed.

`valid(code, value)` checks wire lengths for cookies, TCP keepalive and
extended errors, plus prefix bounds and unused bits for IPv4 and IPv6
client subnets. Unknown codes and address families remain opaque.
It makes no decision about server support, context, identity or text
encoding. See [packet observation](../../analysis/packet/decode/edns.omg)
for one complete caller. The address client profile below stays strict.

## Address client profile

`query(output, name, id, kind)` writes a recursion-desired IN query for
`A` (1) or `AAAA` (28). `response(output, name, id, address, ttl)` writes a
matching single-answer fixture with a compressed owner and a 4- or
16-octet address. Both return the byte count or zero without modifying
output on failure. The presentation form is a dotted ASCII hostname
without a final dot. Labels contain letters, digits or interior hyphens.
Wire names are more general and preserve binary labels.

The transport owner checks the peer and manages transaction IDs, deadlines
and retries. `answer(bytes, name, id, kind)` checks the echoed question,
ID, response flags and exact message boundaries. Only `OK` carries an
address. TTLs with the high bit set become zero (RFC 2181 §8).

| Result | Meaning |
| --- | --- |
| `MISMATCH` | Wrong transaction or owner, or no matching question |
| `TRUNCATED` | Matching response with the DNS TC flag |
| `NXDOMAIN`, `NO_DATA` | Name error or empty success in the narrow profile |
| `SERVER_ERROR` | Other nonzero base response code |
| `UNSUPPORTED` | Multiple answers, extra sections including EDNS or SOA, or unsupported record type/class |

This profile does no recursion, alias chasing, DNSSEC verification or caching.

## Verification

Run from the repository root.

```sh
omega build --compare-tests --build-dir build/dns protocols/dns/build.omg
```

The suite includes manually specified wire vectors, all incomplete prefixes
of an A response, pointer cycles and jump limits, maximum-length names,
A and AAAA responses, unknown records and transaction refusal paths.

## DNS over TCP

[stream.omg](stream.omg) implements the length prefix from RFC 1035
§4.2.2. Supply the entire retained stream suffix to `decode(bytes, eof)`.
This checks the first two octets and available length in constant time.
It never assumes an application message fits in a single TCP segment.

* `SHORT` needs at least `missing` more octets. Before both prefix octets
  arrive, this counts only what is needed to decode the length.
* `OK` identifies one complete frame. Pass bytes from offset two up to
  `consumed` to the message codec. All DNS compression offsets start there.
  Advance by `consumed` and repeat for pipelined messages.
* `END` is clean EOF. `TRUNCATED` is EOF in the middle of a frame.
  `INVALID` refuses a length smaller than the 12-byte DNS header. No
  failure advances into the caller's bytes.

For writes, `encode(output, payload)` copies a 12–65,535 byte message after
its prefix. For in-place composition, write the DNS message at offset two
and call `prefix(output, length)`. The return value includes both prefix
octets, or zero on failure. The stream layer checks only framing. The
transport remains caller-owned.

## Address sets and aliases

[rrset.omg](rrset.omg) extends the direct client profile for stub
resolution. The caller checks the peer before passing the message,
expected expanded name, ID and type to `addresses`. For TCP, strip the
two-byte framing prefix first. `question` writes an IN A or AAAA query
from expanded labels and preserves binary labels during alias follow-up.

* `OK` provides `count` distinct addresses in first-seen order, the
  canonical owner, the traversed CNAME targets and the shortest TTL over
  the chain and matching address RRset. Owners are compared ignoring
  ASCII case. Answer order does not control chain traversal.
* `FOLLOW` returns the unresolved final target when a positive response
  contains aliases alone. Further contact is a caller decision. `LOOP`
  reports a repeated target in this message. Bound a chain across replies
  separately. Multiple targets at one owner and aliases alongside the
  requested address type are rejected.
* `NO_DATA` and `NXDOMAIN` carry a nonzero cache lifetime only with a
  covering authority SOA. The lifetime uses the lower of SOA TTL and
  MINIMUM (RFC 2308 §5), further capped by the traversed alias TTLs.
  Inspect `status` before using any addresses or TTL.
* Other outcomes use the [wire reader's status codes](wire.omg).
  A matching question with TC set returns `TRUNCATED` before record
  traversal. Mismatched responses and malformed records supply no result.

The bounded profile accepts at most 32 total resource records, eight
aliases and eight distinct addresses. Only the answer section provides
addresses. The authority section can supply a negative SOA. Referral
chasing, EDNS, DNSSEC validation and recursive service are outside this
profile. The wire reader's compression guarantees and limits apply.

## HTTPS and SVCB

[svcb.omg](svcb.omg) provides bounded RFC 9460 record views and direct
IN response matching. For a single packet, pass the original DNS message
and an unmodified `wire.record` result to `svcb.read`. Only OK makes
the complete Binding usable. Priority zero is AliasMode. Preserve the raw
uncompressed TargetName including its root. AliasMode parameters remain
visible after structural checks and cannot produce service offers or hints.

- `parameter(binding, key)` returns presence, mandatory status and the
  exclusive byte range of the value, including unknown keys. Keys are
  strictly increasing. The mandatory list must be sorted, unique,
  nonempty, exclude itself and name parameters that are present.
- `offers(bytes, binding, alpn)` compares explicit length-prefixed protocol
  IDs byte for byte. An empty protocol ID or no-default-alpn without alpn
  is invalid. `port` is present only when `has_port` is true.
- `hint(bytes, binding, IPV4_HINT or IPV6_HINT, index)` exposes the offset,
  length and octets of one wire hint. Zero length denotes absence. Keep
  the packet unchanged for all view operations. Hints are unverified
  evidence and never act as address records or contact permission.

`question` accepts a checked wire Name, ID and type 64 or 65. To preserve
binary labels or service prefixes use an expanded Name from `read_name`.
For direct responses, `answers` matches ID, owner, question, class and
type and checks the complete message boundary. Its Catalog preserves
answer order and the shortest TTL. Only OK exposes usable entries.
The bounded profile allows 32 records overall, eight matching bindings,
16 parameters per binding and 32 ALPN IDs. It declines mixed or multiple
aliases, CNAME lookup, OPT and non-IN records. Negative results have no
cache lifetime. Unknown extensions including ECH remain opaque.

See the [client selector](../../clients/dns/service.omg) and [live
Unbound differential](../../tests/svcb/).

For an HTTPS service, `https_owner` takes an expanded origin name and
its original service port. Port 443 uses the name itself. Other ports
add `_<port>._https.` as two wire labels, with a 255-byte total limit.
A checked Catalog has `empty` set only for NO_DATA with zero answers,
one covering, well-formed IN SOA authority and no additional records.
This is evidence supplied by the resolver. DNSSEC is outside this codec.

## Questions and service records

Use [records.omg](records.omg) after a successful `inspect`. Call
`start` with the header, inspect `section` and call `next` with the
original bytes and a mutable cursor. Stop at `Section::End`, the first
failure or a caller-selected work limit. Each successful step advances
one question or resource record. A short read leaves the cursor on
the same record. A question provides only its owner, type, class and
end. For a strict message boundary also require the final cursor offset
to equal the message size.

[service.omg](service.omg) decodes PTR and SRV targets and TXT strings
without allocating or contacting a peer. For ordinary DNS, use
`Profile::Unicast`. SRV target compression is forbidden by RFC 2782.
For multicast DNS, RFC 6762 permits it. The multicast profile also
masks the high question or record class bit when calling `class_code`.
Check the actual transport before interpreting that bit. OPT carries
a UDP payload size in place of a class and needs separate handling.

- Pass the same bytes and a successful record to `target`. Require OK
  before using the expanded name. An SRV root target indicates that
  the service is unavailable. Selection by weight belongs to the caller.
- For TXT, pass `record.data_offset` to `text`, then the returned
  exclusive end until End. Each String gives an exact half-open byte
  range without its length octet. Empty strings are valid. Values can
  contain zero octets. Reject Invalid even after earlier strings.
- Record parsing supplies no identity, authorization, cache policy or
  evidence that a service is reachable.

## DNS over QUIC framing

[doq.omg](doq.omg) applies the [stream prefix](stream.omg) to a single
question and sets its ID to zero. Call `response` on the entire collected
reply with the QUIC FIN flag. A full message without FIN remains `SHORT`.
The caller still checks the question and records on a successful frame.
See the [hosted resolver](../../hosted/doq/) for stream ownership.
