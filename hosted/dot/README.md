# DNS over TLS

[resolve.omg](resolve.omg) implements strict authenticated A and AAAA
lookups on Linux x86-64. See [the example](../../tests/dot/main.omg)
and [its build grants](../../tests/dot/build.omg). This profile uses
the [shared DNS client](../../clients/dns/), [nonblocking TCP
dialer](../racing/) and [OpenSSL flow adapter](../tls_flow/).

## Request

Call `resolve.resolve(grant, endpoint, server, ca, name, kind, timeout_ms)`.

- Supply an independent grant for the resolver's authentication name.
  It must exactly match `server`, a lowercase ASCII DNS name. This name
  controls SNI and certificate verification. The client never resolves it.
- Provide one approved [Candidate](../../clients/racing/) with its
  numeric IPv4 or IPv6 address, scope, port and nonzero caller-issued
  grant. A typical service uses TCP port 853. The caller authorizes the
  name and endpoint together, including disclosure of the requested name
  and all alias follow-ups, for the entire call.
- Use an empty CA argument for system trust or an absolute path to a
  replacement PEM bundle. Protect provider settings and these files.
  The service requires a matching DNS SAN, TLS 1.2 or higher and exact
  ALPN `dot`. A peer that omits ALPN is outside this strict profile.
- Supply a DNS host name, A or AAAA, and a monotonic timeout of
  1–300000 ms shared across TCP connections, TLS and all DNS exchanges.
  A native provider call can overrun the deadline.

The client opens a fresh authenticated connection per question and
sends a single [length-prefixed DNS message](../../protocols/dns/).
It retains up to 65537 bytes including the two-byte length, accepts
one response and closes the socket on every return. TC does not trigger
a retry. There is no ambient name lookup, plaintext fallback or transport
downgrade. Connection reuse, pipelining and DNSSEC validation are outside
this profile.

## Results

Check `outcome` before using any answer. OK includes positive answers
and authoritative negative results. Inspect `answer.status` for OK,
NO_DATA or NXDOMAIN and use `count`, `addresses` and `hops` for the
resolved set and alias path. The resolver follows up to eight alias hops
and checks each reply's ID, question, record bounds and chain. Each
question uses a fresh ID within the lookup. TLS authenticates the peer.

The result includes a conservative remaining DNS TTL. Time spent on
the network reduces it, including time on alias lookups. By default, `resolve` carries
no answers to later calls.

Use `resolve_cached` with a mutable [DNS session](../../clients/dns/#authenticated-resolver-cache)
and a Scope before the usual arguments to reuse approved answers.
Declare the pure DNS client as a direct build dependency. See
[the cached lookup example](../../tests/dot/main.omg). A hit has
`cached` true, remaining TTL, zero attempts and zero TLS diagnostics.

Use a new epoch whenever the partition, numeric peer, grant, name, CA
file contents or system trust change. Revoke prior epochs explicitly.
The service checks the current grant and configuration on every call,
including hits. DoH and DoT cannot share entries. Callers independently
authorize every contact to a returned address.

## Independent lab

Run `make -f tests/dot/Makefile` with OpenSSL 3 and a DoT-capable Unbound
that negotiates `dot` (tested with 1.26.2). The UNBOUND override accepts
an absolute executable path. Reserve IPv4 and IPv6 loopback ports
30740–30747. No service queries external names.

The lab checks exact Unbound query logs for A and AAAA, an alias, a loop
and negative answers. Invalid grants, peers and names fail before contact.
A deliberately misleading certificate common name verifies SAN policy.
OpenSSL peers test missing ALPN, a deadline, TC, a mismatched ID, an
invalid record length and truncated data. With strace, the optional
`trace` target checks all 24 TCP connections, their closure and the
absence of datagram sockets.

## HTTPS service lookup

Call [discover.lookup](discover.omg) with the resolver grant, endpoint,
authentication name, CA file, a [service.Request](../../clients/dns/#one-https-service-offer)
and timeout in milliseconds. This uses one fresh authenticated connection
with the same ALPN and identity checks as an address query. Check the
transport outcome first, then inspect the selection. It neither follows
targets nor opens a connection to the advertised service.
