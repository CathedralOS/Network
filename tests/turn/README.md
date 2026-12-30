# TURN peer and replay

Run `make -f tests/turn/Makefile check` with the [client prerequisites](../../clients/turn/).
Each loopback route exercises a separate authenticated allocation, lifetime
refresh, single peer permission, request and reply, ChannelBind, renewal,
two ChannelData round trips and explicit deletion.
A valid response with a mismatched control or relay family must leave the
transaction pending. The fixture uses public, disposable test credentials.

| Client port | Control address | Relay and independent peer address |
| --- | --- | --- |
| 30636 | 127.0.0.1 | 127.0.0.1 |
| 30638 | ::1 | ::1 |
| 30640 | 127.0.0.1 | ::1 |
| 30642 | ::1 | 127.0.0.1 |
| 30644 | 127.0.0.1 | 127.0.0.1, expired nonce |

## Expire a challenge

The extra IPv4 route waits 4.5 seconds before CreatePermission against
a private coturn 4.6.1 with a two-second nonce lifetime. The server
returns a 438 without MESSAGE-INTEGRITY. The test checks that the
integrity-required policy refuses this reply. An explicit compatibility
retry still has to match the source, realm, pending ID, method and
deadline. It refuses a repeated ID, wrong grant, insufficient output and
another retry. A separate [signed fixture](expiry.omg) checks the strict
path, a different realm and a wrong key with a valid fingerprint.

Record the extra route inside the disconnected namespace with
`tcpdump -U -p -ni lo -c22 -w renewal.pcap 'udp port 30644'` before
running `exercise`. Compress with `gzip -n`. The checked-in recording
has 22 packets and zero reported drops. [Replay](renewal.awk) checks
the error and reply links, replacement nonce and ID, peer port and
integrity attributes with TShark. Nonces and IDs in this test are
disposable fixtures. The client checks the success MAC separately.

## Bound channels

`channels.pcap.gz` contains 80 frames. In a disconnected network namespace
with only loopback up, build the original `program` target at bae01a2. Start the Network capture
tool with `--loopback 30635 100 4` and run the `exercise` target. Compress
capture output with `gzip -n`. The original run timed out after four seconds
with 80 frames written and zero reported drops. The offline `replay` target
checks all eight request and response links with two-pass TShark. It also
checks the peer family, peer port, channel ID and exact payloads. The seven
request bytes and five reply bytes each cost four additional UDP payload
bytes when sent in a channel.

## Unbound indications

The earlier exercise at f59d7ba omitted the channel phase.
`dual.pcap.gz` contains only the synthetic client and coturn 4.6.1 server
datagrams on UDP 30635. In a private network namespace with only loopback
enabled, run the Network capture tool with `--loopback 30635 64 4` before
`make -f tests/turn/Makefile exercise` after building `program`. The timer
ends capture after the four exchanges. Compress standard output with
`gzip -n`. Relay ports, timestamps and server challenges vary by run.
Never enable loopback relay in an exposed server.

Run `make -f tests/turn/Makefile replay` offline with gzip, awk and TShark
to check the 48 frame sequence, XOR addresses, requested families, ports
and lifetimes. Frames 13, 21 and 22 also supply byte vectors for the
[wire tests](../../protocols/turn/tests.omg).

The second capture `standard.pcap.gz` comes from the same procedure with
the server, client and capture filter all set to port 3478 in place of
30635. All 48 frames were written, with zero reported drops. This makes
the default port classification reproducible without a forced decode.
Run `make inspect` then `make -f tests/differential/Makefile turn`.
The comparison associates each TShark address with its attribute type
and checks 16 projected values per frame including absent values.
It also selects IPv6 Send and Data indications and a mixed-family relay.
