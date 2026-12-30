# Wire formats

Choose the protocol named by the incoming bytes. For a DNS datagram,
[wire.omg](dns/wire.omg) reads the message. For a TCP stream,
[stream.omg](dns/stream.omg) first finds the message boundary. For a
complete exchange follow the [client](../clients/dns/) or the
[passive observer](../analysis/dns/).

See the [package index](../docs/packages.md) for links by layer. Each
directory here is a separate build. Keep validation against the supplied
slice here and decisions about retries and authority with the caller.
