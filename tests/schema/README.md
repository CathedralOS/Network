# Export a public result

[tests.omg](tests.omg) is a consumer of two Network packages. It knows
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
300 bytes of output space. This synthetic pair demonstrates two mappings.

| Network type | Mapping in this application |
| --- | --- |
| [Capture status](../../analysis/capture/pcap/record.omg) | A protobuf enum reserves zero for unspecified and uses the active case number for known statuses. |
| [HTTP header outcome](../../protocols/http/response_head.omg) | A oneof uses each case number as its field number. Each variant owns a nested message. In Short, field 1 is the required length. In Written, field 1 is the actual length. The empty variants still have a presence tag. |

The encoder uses `reflect.visit_active_fields` for the active case and
its payload. It implements just these two shapes and sizes, including
ten-byte uint64 values. It rejects unnumbered or unknown cases in these
types. A new shape requires a new mapping and tests. This fixture supplies
no general-purpose encoder or decoder.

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
