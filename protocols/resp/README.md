# RESP2 requests and replies

Import `{network_resp}/request.omg` to write a binary-safe command and
`{network_resp}/wire.omg` to parse replies. These pure modules require
no transport, analysis or reporting packages. The caller owns all
buffers and decides which commands may be sent to a service.

## Build a command

```omega
mutable output: [u8; 256];
mutable writer: |request|::Writer = |request|::begin(@mutable output[..], 2);
let ok: bool8 = |request|::append(@mutable writer, @mutable output[..], "GET")
    && |request|::append(@mutable writer, @mutable output[..], "fixture");
let size: u64 = |request|::length(@writer);
```

The count includes the command name. Append exactly that many arguments
to the same output. Check `ok`, `size != 0` and `size <= output.length`
before sending `@output[..size]`. An append checks space for the entire
argument and its framing before writing. Failure leaves the completed
prefix intact. The caller can retry with a larger buffer containing
that prefix. Even an empty string has a six-byte encoding. Embedded
NUL and CRLF bytes are ordinary data.

## Read replies incrementally

1. Start with a zeroed `wire.Reader` per direction. Pass a contiguous
   slice of new bytes to `wire.next(@mutable reader, bytes)`.
2. Advance by `item.consumed` bytes **from this call**. On `More`, keep
   the reader and supply the next slice. An unfinished value at EOF
   leaves `reader.length != 0`.
3. On `Token`, inspect the table below. `item.offset` and `item.length`
   cover the token including framing. `item.body` and `item.size`
   indicate its content. Offsets start at the beginning of the current
   top-level message. The reader retains no string bytes. Keep input
   slices when the application needs those values.
4. An array produces a header token followed by each child in order.
   `depth` counts enclosing arrays. `complete` on a token marks the end
   of the top-level message, including all its children. Continue with
   any remaining bytes in the **same slice** for pipelined replies.
5. Stop on `Invalid`, `Unsupported` or `Limit`. A stopped reader cannot
   resynchronize. A valid error reply is a token of kind `ERROR`.

| Kind | Wire marker | Content |
| --- | --- | --- |
| SIMPLE | `+` | Single line |
| ERROR | `-` | Single line |
| INTEGER | `:` | Decimal digits including any sign. Use `negative` and `magnitude` for the signed 64-bit value |
| BULK | `$` | Binary string. `absent` identifies the `-1` length and distinguishes it from an empty string |
| ARRAY | `*` | Decimal child count in `magnitude`. An absent array has no children |

For either absent kind, the content span points to the encoded `-1`.
Array and bulk lengths are canonical decimal. The reader limits lines
to 65,535 content bytes, arrays to 65,535 children each and 16 levels,
bulk strings to 8 MiB and a top-level message to 16 MiB including
framing. The writer enforces the same limits. Inline commands and
RESP3 are outside this profile. No command semantics are inferred.

Run `make check-protocols/resp`. The [independent peer exercise](../../tests/differential/resp/)
sends a ten-command pipeline and checks the exact binary reply.
