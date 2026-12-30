# Authoritative loopback DNS interoperability

Exercise the [stub resolver](../../clients/dns/resolver.omg) against an
independent dnsmasq instance on 127.0.0.1 port 15355. No upstream resolver
or host DNS settings are used. This fixture needs dnsmasq with IPv6 address
records and authoritative DNS enabled. Tested with Debian dnsmasq 2.91 and
ldns drill 1.8.4 on Linux x86-64.

From the repository root, start the peer in its own terminal as an ordinary
user. Keep it on loopback and stop it with Ctrl+C after the checks.

```sh
dnsmasq --no-daemon --conf-file=examples/resolver/dnsmasq.conf
```

Check the local authority separately with drill. Inspect the AA flag,
the CNAME and both A answers, the IPv6 address, and the NXDOMAIN authority
SOA. The last pair exercises a UDP response with TC followed by a complete
TCP reply. The long synthetic canonical name pushes the eight AAAA records
past the traditional 512-byte UDP limit.

```sh
drill -p 15355 @127.0.0.1 www.example.test A
drill -p 15355 @127.0.0.1 api.example.test AAAA
drill -p 15355 @127.0.0.1 absent.example.test A
drill -p 15355 @127.0.0.1 large.example.test AAAA
drill -t -p 15355 @127.0.0.1 large.example.test AAAA
```

Run the Omega client with the same listener.

```sh
omega build --build-dir build/resolver-example examples/resolver/build.omg
timeout 15 build/resolver-example/resolver </dev/null
```

The client checks the configured peer, AA flag, TTL, alias traversal,
both IPv4 records in either order, the IPv6 address, an NXDOMAIN cache hit
with its aged TTL, and all eight AAAA records after an authorized switch
to TCP. The process exits zero only if the assertions and socket closures
succeed. The fixture uses deterministic transaction IDs and scripted
monotonic seconds. Its one-second readiness waits and bounded transfer
attempts guard real socket operations. Production callers supply their
own unpredictable IDs, verified endpoint identity and elapsed time.
