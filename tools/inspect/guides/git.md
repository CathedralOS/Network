# Follow native Git v2 packet lines

[Inspector guide](../README.md) · [Observation rules](../../../analysis/git/) · [Peer comparison](../../../tests/differential/git/)

Use this profile for a known cleartext Git service speaking protocol v2.
The example trace includes a ref listing and a bare clone. Select the
connection containing the fetch command, then count its pack bytes.

```sh
gzip -dc tests/differential/git/v2.pcap.gz >build/git.pcap
build/inspect/inspect build/git.pcap --decode git 19418 --tsv tcp.stream,git.number,git.command --where 'git.command'
build/inspect/inspect build/git.pcap --decode git 19418 --tsv git.start_packet,git.sideband_length --where 'tcp.stream=1 && git.sideband_control_code=1'
```

The first command reports ls-refs in both streams and fetch in stream 1.
Packet 80 contains two channel-1 lines totaling 166 bytes followed by a
flush. These lengths cover the channel contents, without the one-byte
channel ID or four-byte header.

| Field | Interpretation |
| --- | --- |
| `git.number`, `git.offset`, `git.start_packet` | One-based line number per sender, zero-based byte offset and original first packet |
| `git.client`, `packet` | 1 toward the selected port, 0 from it. Packet predicates apply to the completion frame |
| `git.wire_length` | Total bytes of any physical line, including the four-byte prefix |
| `git.packet_type` | Control value. 0 flush, 1 delimiter, 2 response end |
| `git.length`, `git.payload_length` | Data lines only. Encoded length and bytes following the prefix |
| `git.version`, `git.service` | Server version advertisement 2 or client upload-pack request 1 |
| `git.command` | 1 ls-refs, 2 fetch, 0 other command |
| `git.packfile` | Present on the packfile section marker |
| `git.sideband_control_code`, `git.sideband_length` | 1 pack data, 2 progress, 3 fatal error. Bytes following the channel ID |

`git_summary` counts all lines before filtering. Each direction requires
its own greeting. An unrecognized greeting, malformed length, partial
line or transport error appears in the directional counters. The maximum
physical packet line is 65,520 bytes. The scanner tracks up to 4,096
conversations and supports [recent repeats](events.md#check-recent-retransmissions).
These observations cannot prove that a transfer succeeded or that the
repository contents are valid.

Use [`--expert`](diagnostics.md#locate-a-failed-resp2-command-or-git-packet-line)
to locate a rejected packet line or a truncated final line at FIN.

For [ordered replay](events.md#replay-complete-resp2-messages-and-git-packet-lines),
select a complete connection by its first packet. The following query
finds both pack data lines in packet 80, preserving the original TCP
stream number.

```sh
build/inspect/inspect build/git.pcap --follow 41 --large --decode git --tsv tcp.stream,git.sideband_length --where 'git.sideband_control_code=1'
```

A pack can span many lines. Each individual line, including its header,
must fit the same 65,520-byte limit. This profile excludes Git over
SSH and HTTP, other protocol versions and sideband-all interpretation.

Default reports omit paths, refs, object IDs, pack data and free text.
Explicit byte columns
and capture export may expose the complete repository. With
`--capture` only the completion frames of selected messages are
saved. Use [whole-flow export](captures.md#save-whole-flows-matching-an-event)
on a stable input for the rest of the connection.
