# TCP segment wire format

`network_tcp` imports only the Internet byte and checksum helpers.

* [wire.omg](wire.omg) reads and writes the RFC 9293 §3.1 segment format.
  `decode(bytes)` needs an exact TCP slice from the enclosing IP layer.
  `total_length` is the supplied length. Inspect `status` before using
  `header_length` as the payload offset. A short option region preserves
  the fixed header. Reserved bits are visible in the low twelve control
  bits of the view. The writer accepts only the low nine (including AE).
* `encode_ipv4` and `encode_ipv6` expect prefilled options and payload in the
  destination slice. Pass a `View` with the ports, sequence, acknowledgment,
  flags, window, urgent pointer, and aligned header length from 20 to 60.
  The functions derive total length and checksum, ignoring the view's status
  and prior checksum. Rejected writes preserve the buffer.
* `verify_ipv4` and `verify_ipv6` take the actual upper-layer addresses and
  a complete segment. Never verify a fragment or shortened capture as if
  complete. An incomplete fixed/options header, malformed options or excess
  length gives `UNVERIFIED`. Interpret a `MISMATCH` in context of capture
  offload. A zero checksum can be valid. The non-jumbo limits are 65,515
  TCP bytes over IPv4 and 65,535 over IPv6. IP options or extension headers
  can further reduce those budgets.
* [options.omg](options.omg) processes the options slice alone, excluding
  fixed header and payload. Start at zero and advance to `next` only on
  `OK`. Stop on `DONE` or error. Unknown well-framed options retain their
  offset and length. MSS and window shift are in `value`, timestamps in
  `value` and `echo`. For SACK, `value` is the block count and `block`
  returns the raw edges (RFC 2018). Zero padding is required after EOL.
  The MSS, window scale, timestamp, SACK-permitted and SACK writers take
  exact output ranges. `sack` accepts one to four blocks with forward
  modular intervals shorter than half of sequence space. The writer uses
  the left and right edges, ignoring the decoder's status field.
  Option negotiation and endpoint semantics remain with the caller.
* [serial.omg](serial.omg) computes unsigned distances and advances modulo
  2³². Compare ordering only within a half-space. Exactly opposite values
  are ambiguous and neither comes before the other.

Run from the repository root.

```sh
omega build --compare-tests --build-dir build/tcp protocols/tcp/build.omg
```

Tests include independent odd-length checksum vectors for both IP versions,
a zero checksum, wraparound ordering, SACK, timestamps, unknown options,
and malformed or truncated input.
