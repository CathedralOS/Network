# NTPv4 fixed header

`{network_ntp}/wire.omg` reads an NTP payload from a borrowed byte slice
using the format in [RFC 5905 section 7.3](https://www.rfc-editor.org/rfc/rfc5905#section-7.3).
Use `read(bytes)` and check the returned `View.status`. For version 4 in
modes 1–5, exactly 48 bytes give `Complete`. A shorter prefix gives
`Short`. Extra bytes give `Unsupported` with the fixed header preserved.
Reserved mode 0 is invalid. Other versions and control or private modes
are unsupported. Only the first-byte bit groups are read for those profiles.

`exponent(raw)` converts the poll and precision bytes to signed values.
Delay, dispersion, reference ID and the four timestamp words remain in
their wire representations. No clock, era choice, authentication,
synchronization policy or time conversion is involved.

`query(output, token)` writes a 48-byte client request. It leaves
short buffers and zero-token requests untouched and returns zero.
On success it returns 48 and stores the nonzero token in the
transmit field. See [SNTP](../../clients/ntp/) for reply checks.

Run `make check-protocols/ntp` at the repository root. Tests cover a
handwritten response, all proper prefixes, signed exponent boundaries
and unsupported profiles. See [the separate adapter](../../analysis/ntp/)
for observed packet fields.
