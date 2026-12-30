# Per-reader flow control

[credit.omg](credit.omg) tracks one request on a dedicated pair of
endpoints. [The provider](../provider.omg) supplies the tag, absolute
deadline and monotonic milliseconds. The caller's identity comes from
the channel. The numeric tag only checks attribution.

| Input | Effect |
| --- | --- |
| START with zero counters | Permit one page |
| A page issued | Charge the delivered bytes and page count, arm a five-second acknowledgement deadline |
| ACK matching both counters and the request tag | Permit the next page |
| CANCEL with current counters | Stop this request |
| A duplicate, stale, unknown or noncanonical record | Reject this request |
| A deadline reached | Stop even when a matching ACK is queued |
| FINISHED after terminal notification | Confirm final counts before closing the sender |

Call `advance` on every tick, including when there is no input. Only
one page may be outstanding. Terminal state stays fixed and can never
issue another page. On physical endpoint loss the provider separately
reclaims the account without transmitting a reset.

## Consume a stream

[subscription.omg](subscription.omg) keeps the subscriber's status,
delivered event count and consumed entity bytes separate from the
provider's page counters. Call `begin` once with the validated HTTP
status, unique media value and deadline. Pass only fresh entity bytes
to `consume`, marking the final slice. The observer accepts at most 256
bytes. A full budget before message completion, excess input, refusal or
decoder failure is terminal. The caller must retire the stream. Later
bytes cannot restart delivery.

Run [the tests](tests.omg) from Network's root.

```bash
omega build --compare-tests --build-dir build/credit examples/sharing/control/build.omg
```
