# Redis interoperability

## Replay the checked recording

Run `make inspect` and `make -f tests/differential/Makefile resp`.
[The recording](redis.pcap.gz) contains 22 local packets from the lab
below with Redis 8.0.2 and zero reported drops. The
[offline check](check.mk) rejects traffic outside its address and port
scope. TShark decodes RESP independently. Compare complete command
arrays and binary argument lengths, then compare all reply bytes and
token counts per server frame. A partial array can appear in TShark on
both the first frame and the reassembled frame. Only the latter has a
complete bulk argument in this example.

[Additional generated segments](negative.awk) check a verified repeat,
a conflicting repeat, missing bytes, partial input, malformed arrays,
RESP3, reset and a size beyond the decoder budget. See the
[inspector guide](../../../tools/inspect/guides/resp.md) for examples.

## Record a fresh session

Run `make -f tests/differential/resp/Makefile live` at the repository root
on Linux with Omega, Redis Server, redis-cli, libpcap, iproute2, jq,
Bash and unprivileged user and network namespaces.

[The Omega producer](pipeline.omg) uses the [RESP2 request writer](../../../protocols/resp/)
and stdout. The [lab](Makefile) creates a new private network namespace,
brings up only loopback and starts a fresh server bound to 127.0.0.1
port 16379 with persistence disabled. No running server is needed.
[Capture](../../../tools/capture/) records up to 128 filtered frames for
four seconds. Each run gets a new directory under `build/differential/resp`.

The shell splits the opening PING at byte nine. The second write ends
the PING and supplies the remaining nine commands. SET and GET preserve
a value containing NUL and CRLF. INCR exercises an integer reply. MGET
returns a binary value and a null. EXEC replies with a nested array.
The final INCR on a nonnumeric value returns an error. All 144 reply
bytes must match the [parser test](../../../protocols/resp/tests.omg).
A separate redis-cli connection verifies PING again. The exercise was
checked against Redis 8.0.2. Other versions may use different error text.
