# Pure SOCKS5 client (`clients/socks5`)

[client.omg](client.omg) implements a pure (`reaches none`) RFC 1928 SOCKS5
proxy client with RFC 1929 username/password subnegotiation and RFC 1928 §7
UDP ASSOCIATE relay datagram framing:

- `write_greeting` / `parse_method_choice`: method negotiation (`NO_AUTH`,
  `USERPASS`, refusing `NO_ACCEPTABLE` and non-SOCKS5 versions).
- `write_userpass_auth` / `parse_auth_reply`: RFC 1929 authentication.
- `write_request` / `parse_reply`: `CONNECT` and `UDP_ASSOCIATE` across IPv4,
  domain name, and IPv6 addresses, refusing non-zero `RSV` and non-zero reply
  codes.
- `write_udp_packet` / `parse_udp_packet`: unfragmented UDP relay framing
  (refusing `FRAG != 0` and non-zero `RSV`) with proved payload slice bounds.

Run `make check-clients/socks5` from the repository root.
