# Same-host HTTP/3 advertisements

[policy.omg](policy.omg) decides when an authenticated HTTPS response
can supply a UDP port hint. [field.omg](field.omg) parses the value.
There is no I/O in this package. An advertisement cannot grant contact.

1. Start a zeroed Entry for one canonical HTTPS DNS origin and nonzero
   caller-selected partition. The partition must change when the caller,
   trust configuration or network changes. Discard the slot on revocation.
2. After authenticating a complete origin response, require a single
   Alt-Svc field and pass the value to learn. Supply the response's
   current age including cache residence and the current monotonic time
   in seconds. Never populate a slot from a packet capture or from page
   content. An unrelated origin, partition, unauthenticated response,
   backwards update time or malformed offer cannot replace the slot.
3. For each use, independently authorize the origin, numeric address
   and UDP port. Check permits with fresh monotonic time. The caller
   must use one nondecreasing clock and serialize all access. The
   [HTTP/3 client](../../hosted/http3/) checks again in batch_via.
   Limit approval to the lifetime of the operation. On status 421 retire
   that alternative. Any retry needs its own authorization.

This RFC 7838 subset accepts `h3=":443"`, an optional decimal ma
parameter and `clear`. The default and maximum lifetime are one day,
reduced by response age. A zero remaining lifetime removes the hint.
The accepted field length is at most 256 bytes and port syntax is one
to five decimal digits in the range 1–65535. The profile declines lists,
other hosts, persistence across network changes and unknown extensions.
Use a fresh slot when switching origins. This is a caller-owned hint,
with no automatic fallback, persistent storage or retry policy.
