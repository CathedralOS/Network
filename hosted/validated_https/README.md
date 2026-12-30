# HTTPS with local DNSSEC validation

This opt-in package verifies each permitted address family through
[hosted DNSSEC](../dnssec/) before contacting a target. It uses the
[direct HTTPS adapter](../routed_https/#use-authorized-endpoints-directly)
for the final race, TLS verification and either one HTTP/1.1 exchange or an anonymous HTTP/2 group. Ordinary
routed requests have no dependency on libunbound.

## Calling the adapter

See [fetch.omg](fetch.omg), [the example](../../tests/validated_https/main.omg)
and its [build grants](../../tests/validated_https/build.omg).
Call `fetch.get` with the following arguments in order.

1. An independently authorized canonical HTTPS origin, the original URL
   with an ASCII domain, and the TLS CA for that origin. An empty origin
   CA selects the system store.
2. The resolver identity grant, granted numeric resolver endpoint,
   DNS authentication name, absolute replacement TLS CA file and separate
   absolute DNS trust anchor file. Follow the [DNSSEC contract](../dnssec/#application-contract),
   including authorization for alias and validation questions.
3. The current [numeric endpoint grants](../../clients/racing/), routed
   HTTPS options and mutable response buffer. Every endpoint must use
   the original URL port.

For incremental processing use `fetch.stream::<State, Sink>`. Replace
the output buffer with a body limit and mutable state. The same
[delivery contract](../routed_https/#incremental-delivery) applies.
Check `result.https.outcome` before using the buffer or committing
streamed data. A successful exchange still requires HTTP status handling.

## Stream an HTTP/2 group

Use [group.stream](group.omg) for one to eight anonymous GETs with
a single DNSSEC validation step and one HTTP/2 connection. See
[the test application](../../tests/validated_https/group.omg) for the
controller, consumer and required grants. Use `dnssec.configure` for
the resolver and supply its independently authorized name on each call.

The origin, numeric endpoints and [entire list of resources](../routed_https/#stream-a-group)
are checked before resolver contact. The group calls `dnssec.watch`
for the permitted families together. This opt-in path includes the
controller's StandardInput grant. The controller can stop resolution
before any questions, while waiting or after cleanup before dialing.
The body consumer can cancel the whole group during delivery.

A bogus answer from either family blocks the whole exchange. Intersect
validated addresses with current grants. The earliest TTL among families
contributing candidates limits the entire group from the start of the
call, including validation. A zero TTL leaves no time for a grouped
request. The original total deadline always applies too.

Check `validation` for the resolver outcome, `candidates` for the
intersection size and `signed_until_ms` for its monotonic expiry.
`https` carries the group outcome and per-request evidence. On timeout
a completed sibling and partial body counts remain visible. Discard
partial work and never reuse the recorded endpoint as a grant.

## Single-request evidence and boundaries

The `ipv4` and `ipv6` fields report each local validator's outcome.
Zero means no lookup started for that family. A SECURE outcome allows
inspection of the corresponding `ipv4_status` or `ipv6_status` for OK,
NO_DATA or NXDOMAIN. The nested HTTPS response describes the direct
exchange. Its DNS query counter stays zero. Provider validation can
involve several questions per lookup.

The adapter checks origin, options, trust path syntax and endpoint
grants before resolving. Only permitted families are queried, with
the preferred one first. A validated NO_DATA can leave the other
family eligible. NXDOMAIN stops resolution. Bogus or unsigned data
for **either** queried family aborts the entire request. No partial
address set can authorize a connection. There is no downgrade to a
different resolver, DNS profile, service binding or plaintext.

Only exact address intersections survive. The adapter rechecks the
original URL grant and endpoint port before dialing and uses the URL
host for SNI, certificate verification and Host, including for a signed
CNAME. One monotonic budget covers both lookups and the exchange.
Keep grants and trust inputs valid for the call. The [native provider
limits](../dnssec/#provider-and-lifecycle) also apply.

## Test

Run `make -f tests/validated_https/Makefile trace` with the DNSSEC
fixture dependencies, nginx, strace and both loopback families.
Reserve TCP ports 30765, 30767 and 30768. Run separately from the
DNSSEC fixture. The lab signs a fresh local zone with ldns and changes
one AAAA record after signing. It checks that a secure A followed by
a bogus AAAA makes no connection. It also checks an unsigned name,
validated NXDOMAIN, invalid grants, replacement origin trust, a
certificate for the alias target only, an excluded endpoint with a
valid certificate, streaming cancellation and both address families.
The test compares all DNS questions and nginx requests, then checks
all 92 connections and matching closes, including the [validated browser
pool](../validated_navigation/) on HTTP/2. The combined test also requires
the browser dependencies for IDNA and public suffixes. The group
fixture checks both IP families, rejection before DNS, cancellation
between validation and dial, a corrupted AAAA record, a zero TTL and
partial delivery at the two-second alias deadline.
