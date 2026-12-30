# Local HTTPS and SVCB differential

Run `make -f tests/svcb/Makefile` with an absolute UNBOUND override
if needed. Unbound listens only on 127.0.0.1 port 30760, with a static
fixture zone and refusal everywhere else. The synthetic fixed transaction
IDs are for this test only.

[main.omg](main.omg) sends three questions through the Omega datagram
provider. The application checks the sender and compares the complete
wire answers with [independent ldns drill fixtures](../../protocols/dns/svcb_cases.omg).
It exercises an HTTPS alternative, an alias and a root-target SVCB record.
The client verifies ALPN, explicit target and port grants and rejects
alternate grants. The harness checks the exact three Unbound questions.
Neither address hint nor target triggers a connection.

The reference bytes came from Unbound 1.26.2 and ldns drill 1.8.4. To
inspect them, start Unbound in a private working directory with the
absolute [fixture configuration](unbound.conf) path and use these commands
while it runs. The first two bytes are the per-query transaction ID.

```sh
drill -w svc.hex -p 30760 @127.0.0.1 svc.fixture.test HTTPS
drill -w alias.hex -p 30760 @127.0.0.1 alias.fixture.test HTTPS
drill -w other.hex -p 30760 @127.0.0.1 other.fixture.test SVCB
```

The normal lab uses the recorded packets without requiring drill.
