# Tunneling, VPN, and L2-L3 Infrastructure Wire Codecs

Pure (`reaches none`), formally verified wire header decoders for cloud,
tunneling, VPN, control-plane, and wireless framing. All decoded offsets and
spans are proved within caller-supplied bytes with zero host I/O.

## Modules

- [encap.omg](encap.omg): MPLS label stacks (RFC 3032, up to 8 stacked labels),
  GRE (RFC 2784/2890 checksum/key/sequence), VXLAN (RFC 7348), Geneve
  (RFC 8926 with bounded TLV option walking), and raw Linux TUN / `tun_pi`
  headers. (802.1ad QinQ double-VLAN tags live in
  [protocols/ethernet/wire.omg](../ethernet/wire.omg).)
- [vpn.omg](vpn.omg): WireGuard (Types 1-4: Handshake Initiation, Response,
  Cookie Reply, Transport Data), IPsec ESP (RFC 4303), IPsec AH (RFC 4302),
  and IKEv2 (RFC 7296 over UDP 500 or NAT-T UDP 4500 with optional 4-byte
  non-ESP marker and payload chain walking).
- [infra.omg](infra.omg): DHCPv6 (RFC 8415 client/server/relay + options),
  LLDP (IEEE 802.1AB TLV chain), BGP-4 (RFC 4271 OPEN/UPDATE/NOTIFICATION/
  KEEPALIVE/ROUTE-REFRESH), and 802.11 Radiotap (DLT 127) + 802.11 MAC header.
- [tests.omg](tests.omg): Native + Psi unit tests and adversarial refusal paths.

## Verification

```sh
omega --check --verify protocols/tunnel/build.omg
make check-protocols/tunnel
```
