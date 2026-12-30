# Observe RESP2 message structure

The [adapter](observe.omg) implements the pure [TCP decoder contract](../dissector/tcp.md)
using the [independent wire reader](../../protocols/resp/). The caller
selects a known RESP2 connection. Each direction needs one zeroed
`State`. Feed contiguous bytes to
`tcp.advance::<|observe|::State, |observe|::Messages>`, or pass the
same type and handler to [the ordered TCP adapter](../streams/extension.omg).
Retain the same state across fragments and pipelined messages.

Requests must be nonempty arrays of non-null bulk strings. The first
argument must contain at least one byte. Other arguments may be empty.
Replies may contain any supported RESP2 value. Each observation covers
one complete top-level message, including nested arrays. Stopping partway
through an array cannot publish its header as a separate reply. The
adapter keeps numeric structure only. It does not expose command names,
keys, arguments, integer values, strings or error text.

| Local code | Constant | Interpretation |
| --- | --- | --- |
| 1 | TYPE | ASCII marker for the top-level type |
| 2 | ARRAY_LENGTH | Direct child count of a non-null array |
| 3 | BULK_LENGTH | Bytes of a non-null bulk reply |
| 4–5 | SIMPLE_LENGTH, ERROR_LENGTH | Bytes of a line excluding marker and CRLF |
| 6 | NULL | Present with value 1 on a null bulk or null array |
| 7 | ITEMS | Tokens including array headers |
| 8 | DEPTH | Maximum number of enclosing arrays |
| 9–10 | BULKS, BULK_BYTES | Non-null bulk count and total binary content length |
| 11–12 | ERRORS, NULLS | Error and null counts across all levels |

Type and declared lengths point to the corresponding marker or digits.
Computed values span the entire message. Root depth is zero. For example,
an array of one binary string and a null has three items, depth one,
one bulk and one null.

Run `make check-analysis/resp` for split, coalesced, pipelined, nested and
malformed messages. [The Redis exercise](../../tests/differential/resp/)
generates both client and server streams.
