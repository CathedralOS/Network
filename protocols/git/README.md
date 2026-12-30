# Git packet lines

Import `{network_git}/packet_line.omg` for
[pkt-line framing](https://git-scm.com/docs/gitprotocol-common#_pkt_line_format).
The four-byte hexadecimal prefix includes itself in the declared
length. The upper bound is 65,520 bytes, leaving 65,516 payload bytes.

| Prefix | Kind | Physical bytes |
| --- | --- | --- |
| `0000` | Flush | 4 |
| `0001` | Delimiter | 4 |
| `0002` | ResponseEnd | 4 |
| `0003` | Invalid | No line |
| `0004` through `fff0` | Data, including a possible empty payload | The encoded length |

Use one zeroed `Reader` per direction. Pass the next contiguous byte
slice to `next(@mutable reader, bytes)`. On `More`, supply more input.
A nonzero `reader.length` at EOF means an incomplete line. On
`Complete`, inspect `kind`, `encoded` and `payload`. Advance by
`consumed` bytes **of the current slice** and continue from there.
The reader retains no payload bytes. Preserve the original slices
when their contents matter. Stop on `Invalid` or `Limit`.

`write(@mutable output[..], kind, bytes)` returns the physical byte
count. Control packets require empty content. An unsuitable buffer
or invalid request returns zero before writing. Data is binary.
Supply any desired LF yourself. The reader accepts either hex case.
The writer uses lowercase.

There is no dependency on transport, object storage or inspection.
Choose whether the current phase uses packet lines before invoking
the reader. An unframed pack stream needs a different reader.
For a passive example, see the [v2 observer](../../analysis/git/).
Run `make check-protocols/git`.
