# Wire formats

Choose the protocol named by the incoming bytes. For a DNS datagram,
[wire.omg](dns/wire.omg) reads the message. For a TCP stream,
[stream.omg](dns/stream.omg) first finds the message boundary. For a
complete exchange follow the [client](../clients/dns/) or the
[passive observer](../analysis/dns/).

- **L2–L3 and tunnels:** [ethernet](ethernet/), [arp](arp/), [ipv4](ipv4/),
  [ipv6](ipv6/), [ndp](ndp/), [icmp](icmp/), and [tunnel](tunnel/) (QinQ, MPLS,
  GRE, VXLAN, Geneve, WireGuard, IPsec ESP/AH/IKEv2, DHCPv6, LLDP, BGP, TUN,
  and 802.11 Radiotap).
- **L4 and encrypted framing:** [udp](udp/), [tcp](tcp/), [tls](tls/) (record
  protection, keylog, RFC 5280 X.509 DER, JA3/JA4+), and [quic](quic/) (v1/v2
  headers, frames, and packet protection).
- **L7 web, messaging, and infrastructure:** [http](http/), [http2](http2/),
  [http3](http3/) (Dynamic QPACK + pure HTTP/3 server), [sse](sse/),
  [websocket](websocket/) (including pure WebSocket server), [dns](dns/),
  [dhcp](dhcp/), [ntp](ntp/), [mqtt](mqtt/), [resp](resp/), [git](git/),
  [stun](stun/), [turn](turn/), [url](url/), and [app_wire](app_wire/)
  (gRPC/Protobuf, SSH, PostgreSQL, MySQL, SMB2/3, SMTP, IMAP, SOCKS5, SIP,
  RTP/RTCP, DTLS).

See the [package index](../docs/packages.md) for links by task. Each directory
here is a separate build with `reaches none`. Keep validation against the
supplied slice here and decisions about retries and authority with the caller.
