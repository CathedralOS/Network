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
