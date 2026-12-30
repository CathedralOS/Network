# Packages by task

| Task | Packages |
| --- | --- |
| Read and write frames | [Ethernet and VLAN](../protocols/ethernet/), [ARP](../protocols/arp/), [IPv4](../protocols/ipv4/), [IPv6](../protocols/ipv6/), [ICMP](../protocols/icmp/) |
| Check transport bytes | [Internet helpers](../core/internet/), [UDP](../protocols/udp/), [TCP, options and sequence arithmetic](../protocols/tcp/) |
| Exchange messages | [DNS](../protocols/dns/), [DHCPv4](../protocols/dhcp/), [HTTP/1.1](../protocols/http/), [HTTP/2](../protocols/http2/), [HTTP/3 streams](../protocols/http3/), [WebSocket](../protocols/websocket/), [MQTT 3.1.1](../protocols/mqtt/), [RESP2](../protocols/resp/), [Git packet lines](../protocols/git/), [TLS record framing](../protocols/tls/) |
| Drive clients | [DNS transactions](../clients/dns/), [DHCP leases](../clients/dhcp/), [host datagrams](../integrations/omega/), [staggered dual-stack dial](../hosted/racing/) |
| Prepare a browser request | [URL](../protocols/url/), [IDNA](../hosted/idna/), [PSL](../hosted/psl/), [HSTS](../hosted/hsts/), [Alt-Svc](../clients/alt_svc/), [cookies](../clients/cookies/), [private cache](../clients/cache/), [CORS](../hosted/cors/) |
| Authorize HTTPS | [Browser profiles](../hosted/navigation/), [HTTP/3](../hosted/http3_browser/), [DNS over TLS](../hosted/dot/), [DNSSEC](../hosted/dnssec/), [validated TCP and QUIC destinations](../hosted/validated_navigation/) |
| Establish a session | [MQTT](../clients/mqtt/), [WebSocket opening](../clients/websocket/), [WebSocket over HTTP/2](../clients/websocket/http2/), [secure WebSocket client](../hosted/wss/), [browser WebSocket upgrades](../hosted/wss_browser/), [STUN Binding](../clients/stun/), [authenticated Binding](../clients/stun_auth/), [ICE Lite and consent](../clients/ice_lite/), [TURN relay](../clients/turn/), [authoritative DNS exercise](../examples/resolver/) |
| Manage an IP path | [Address admission](../stack/configuration/), [Reassembly](../stack/reassembly/), [neighbors](../stack/neighbor/), [routes](../stack/routing/), [path MTU](../stack/pmtu/), [transport](../stack/transport/), [socket service](../stack/sockets/), [QUIC delivery](../stack/quic/) |
| Read and write captures | [PCAP](../analysis/capture/pcap/), [PCAPNG](../analysis/capture/pcapng/) |
| Find evidence | [Statistics](../analysis/statistics/), [Packet fields](../analysis/packet/), [predicates](../analysis/query/), [DNS to TCP joins](../analysis/joins/), [Inspector CLI](../tools/inspect/), [portable schemas](../tests/schema/) |
| Add a TCP stream decoder | [Versioned interface](../analysis/dissector/tcp.md), [ordered message evidence](../analysis/streams/extension.omg), [RESP2](../analysis/resp/), [Git v2](../analysis/git/) |
| Add a UDP decoder | [Versioned observation contract](../analysis/dissector/), [NTPv4 wire reader](../protocols/ntp/), [NTP packet evidence](../analysis/ntp/), [STUN evidence](../analysis/stun/) |
| Reconstruct conversations | [Bidirectional accounting and TCP follow](../analysis/conversations/), [TCP byte provenance](../analysis/tcp/), [DNS correlation](../analysis/dns/), [HTTP stream evidence](../analysis/http/), [HTTP, WebSocket and TLS over TCP](../analysis/streams/) |
| Simulate or integrate | [Link scheduling](../stack/simulation/link/), [multi-link simulation](../stack/simulation/topology/), [socket lab](../examples/simulation/), [TCP endpoint](../stack/endpoints/tcp/), [Cathedral provider](../integrations/cathedral/), [guest DNS and HTTP](../tests/cathedral_stack/), [end-to-end replay](../tests/replay/) |
