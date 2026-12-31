# Internet wire primitives

Import the network_internet package by path. All pure machines declare
`reaches none` and expose explicit contracts.

- [bytes.omg](bytes.omg) reads and writes big-endian 16-, 32-, 48- and
  64-bit words. Prove the full field fits before calling them. The
  preconditions use subtraction so offsets near the end of the integer
  range do not wrap.
- [span.omg](span.omg) defines shared wire-length domains (`MacAddress`,
  `Ipv4HeaderLength`, `Ipv4PayloadLength`, `Ipv6PayloadLength`,
  `TcpHeaderLength`, `QuicVarInt`, `QuicVarIntWidth`, `NonZeroPort`) and
  overflow-free span containment predicates (`fits`, `within`,
  `slice_fits`, `end_offset`, `remaining`, `contains`).
- [checksum.omg](checksum.omg) implements the RFC 1071 folded
  one's-complement sum. Pass a zero seed for a plain message, or the
  matching pseudoheader sum for UDP and TCP. Complement the sum once
  when encoding. A received message including the checksum should sum
  to 0xffff. An odd final byte is the high byte of a word padded with
  zero. When composing chunks, every chunk before the last must have
  even length.
- [address.omg](address.omg) stores IPv4 in the first four octets of an
  IP value followed by twelve zero bytes. IPv6 fills the array. Associate
  scope and zone with the caller's route or cache entry. The basic
  unicast predicate does not decide whether an address is reachable or
  authorized.
- [utf8.omg](utf8.omg) validates RFC 3629 UTF-8 scalars incrementally
  across transport boundaries and refuses corrupt cursor states.

Run `omega build --compare-tests --build-dir build/internet core/internet/build.omg`
from the repository root. Coverage includes RFC 1071 section 3, odd tails,
end-around carry, unaligned 16/32/48/64-bit fields, checked span bounds
near `u64` limits and incremental UTF-8 cursor transitions.
