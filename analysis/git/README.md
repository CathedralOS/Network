# Observe a Git v2 upload-pack exchange

The [line observer](observe.omg) implements the
[TCP decoder contract](../dissector/tcp.md) over the
[packet-line reader](../../protocols/git/). Choose an explicit
cleartext service port. Feed ordered bytes to `Lines` with a separate
zeroed `State` for each direction.

This profile recognizes [Git protocol v2](https://git-scm.com/docs/protocol-v2)
in the native Git transport. It expects a client service request
starting with `git-upload-pack ` and ending in the double-NUL separator,
`version=2` and NUL. The server direction independently requires a
`version 2` advertisement. The client marker is a request only.
A missing or different advertisement leaves that direction unsupported.
The observer checks fixed markers without retaining the repository path,
ref names, object IDs or pack data.

| Code | Observation | Wire evidence |
| --- | --- | --- |
| 1 | LENGTH | Encoded length on data lines |
| 2 | PACKET_TYPE | 0 flush, 1 delimiter or 2 response end |
| 3 | PAYLOAD_LENGTH | Data length after subtracting the prefix |
| 4 | VERSION | Server advertisement of version 2 |
| 5 | SERVICE | Client upload-pack request, value 1 |
| 6 | COMMAND | 1 ls-refs, 2 fetch, 0 other command at a request boundary |
| 7 | PACKFILE | Marker at the beginning of a server response section |
| 8 | SIDEBAND | Channel 1 pack bytes, 2 progress, 3 fatal error |
| 9 | SIDEBAND_LENGTH | Binary bytes after the channel marker |

Commands are checked at the first request line and after a flush.
Delimiters in a request introduce arguments, which never become new
commands. A response delimiter or flush opens a new section. Only the
clear `packfile` marker at a section start enables channel parsing.
A control packet ends that section.

The profile is structural. It cannot establish valid repository state,
transfer success or negotiated sideband-all. It does not parse SSH,
HTTP, TLS, Git receive-pack or an unframed pack stream. Run
`make check-analysis/git` for every split of a service request, commands
and their arguments, coalesced controls, nested channel bytes and
unsupported greetings.
