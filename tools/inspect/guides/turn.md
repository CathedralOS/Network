# Follow a TURN channel

Supply the UDP service port explicitly. Only one endpoint may use that
port. The inspector reads both directions in capture order on a pipe or
a file. Give it the control traffic even if you want only the relay data.

```sh
make inspect
gzip -dc tests/turn/channels.pcap.gz |
  build/inspect/inspect /dev/stdin --turn 30635 --where 'udp.stream=2 && frame.number=54'
```

Packet 54 carries five bytes from the server on channel 16385. Its
`request` and `response` point to the ChannelBind at packets 51 and 52,
which requested peer port 30637. If you extract packet 54 alone, its
channel is unknown. The packet predicate controls output while the
history still sees earlier records. Predicates use the original packet
classifier, so the explicit port does not install STUN fields for a
nonstandard port.

Each line is one JSON object. `packet` and `flow_first` are original
one-based packet numbers. Requests start as `pending`. Both a success
and an error can be `matched`. An ordered pair of timestamps adds
`delay_ticks` in the interface's `resolution` (PCAPNG if_tsresol).
A duplicate request makes its transaction ambiguous. A repeated reply
points to the first reply and adds no delay. Missing requests and
reversed direction have separate statuses. Unrecognized datagrams and
IP fragments are skipped. Short, invalid, unsupported and over-budget
messages do not install bindings.

A channel link requires a timed, successful bind with one observed peer
port. The link ends at 600 seconds from the request, a missing or
regressing channel timestamp, a replacement attempt, a successful new
allocation or a successful zero-lifetime refresh. A late success can
still match its request after the channel was retired. A duplicate
allocation, refresh or bind request clears the flow's channel links.
Treat links as evidence from the visible traffic. This view cannot
establish authentication, permission lifetime or delivery. It omits
payload contents, credentials and transaction IDs.

The [tracker](../../../analysis/stun/timeline.omg) keys transactions by
scoped UDP conversation, method and all 96 ID bits. It retains up to
4,096 flows, 8,192 transactions with a 64-slot probe bound and 1,024
flow/channel pairs including retired pairs. A history limit stops the
scan with exit 4 even when the triggering packet is filtered out.
An individual message limit is reported on its row.

Run `make -f tests/differential/Makefile turn-events` after building.
The [coturn recording](../../../tests/turn/) supplies 80 packets across
four flows. TShark verifies request links and delays for 28 replies.
Separate checks verify all 16 channel links, isolated PCAPNG sections,
an orphaned packet and pressure with 8,193 different transaction IDs.
