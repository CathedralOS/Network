# Shared UDP delivery for QUIC

Use [dispatch.omg](dispatch.omg) in a trusted provider with one table per
local binding. This implements the prefix ownership rule from
[Cathedral's QUIC routing design](https://github.com/CathedralOS/Cathedral/blob/main/wiki/design/part_3_communication/01_networking.md#quic-routing-and-the-classifier-discipline).
The [wire reader](../../protocols/quic/) has no access to the table,
sockets, endpoint state or keys.

1. Serialize calls and keep `Table` private. Check the channel's authority
   to use this binding first. Supply a trusted nonzero owner, a fresh
   12-byte random suffix per connection and a monotonic deadline within
   the grant to `issue`. The issuer assigns one exclusive four-byte prefix
   per connection. Use the returned 16 bytes as the client's local
   connection ID. A caller cannot choose the prefix.
2. Pass one entire UDP payload and monotonic milliseconds to `route`.
   On `Complete`, immediately dispatch the original datagram and its
   addresses to the named owner and prefix. Check the sender and local
   binding independently. Only the endpoint authenticates packets and
   validates paths. Never authorize a sender or release data on the
   strength of an ID. Recheck grants and the route before delayed delivery.
3. Call `retire` with the authenticated owner and exact prefix on
   individual close. Call `revoke` on loss of authority to discard
   every ID for the owner, even if time is unavailable. At expiry the
   slot is reusable and the old ID stops matching. The table rejects
   clock rollback. Never reset it while old authority is live.

Only the low five bits choose a candidate. All 16 bytes must match.
There are 32 registrations and a limit of four per owner. Registration
checks up to 32 slots for quota and up to 32 for space. No lookup
allocates. Skipped and retired prefixes are never issued again in this
table. On 32-bit exhaustion retire the binding. Use fresh random suffixes
even after a restart. Sequential prefixes reveal allocation order. Keep
shared bindings inside an explicit privacy group. This profile excludes
server Initial admission, arbitrary peer IDs, connection ID rotation,
migration policy and automatic five-tuple fallback. A private table does
not install rules in Cathedral or replace its broker.

Run `make check-stack/quic`. [Tests](tests.omg) cover exact expiry,
reused slots, stale closes, cross-owner attempts, revocation with a live
neighbor, quota and table exhaustion, conflicting coalesced packets,
changed suffixes and the last assignable prefix.
