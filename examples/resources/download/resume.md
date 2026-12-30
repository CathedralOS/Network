# Resume after a TCP grant expires

A device-free Cathedral [worker](../resume.omg) downloads the first
4096 bytes of the same [16,421-byte object](README.md). The TCP grant
expires while the worker is parked. A separately approved connection
continues with If-Range from the saved offset. A second application
fetches its own 8192-byte asset throughout the first phase.

The application keeps its URL, known total size, strong ETag, committed
offset and one 4096-byte block. The HTTP [adapter](../../../integrations/cathedral/http/#resume-a-download)
has separate bounded parser buffers. The lab discards each verified
block when the next one is committed. There is no persistent file,
credential or automatically renewed permission. The traffic stays
inside the [isolated TAP](../../sharing/tap.md). The test ETag cannot
authenticate a public origin.

## Follow the handoff

1. The [provider](../service/provider.omg) grants one connection on
   local port 41911 for at most eight seconds. The worker accepts
   `bytes 0-4095/16421` and the strong tag `"6553f100-4025"`, then
   parks for 820 kernel ticks (8.2 seconds) from this successful read.
   The provider continues to service the independent asset on 41910.
2. On reaching the first deadline, the provider checks for one
   expired socket, an empty owner account and no unfinished channel
   command. It [retires the binding](../service/checkpoint.omg) and
   withdraws both IPC grants. It sends no FIN or reset on the expired
   socket. A later Linux FIN on that tuple cannot start a new request.
3. The provider may grant one new connection to the same worker and
   peer at local port 41912 for at most 18 seconds within the live
   interface lease. The worker requires a fresh OPEN for a new HTTP session. The provider
   checks the new socket generation and both new grant identities,
   then attempts a stale cancel. The worker submits CHECK and CLOSE
   for the original flow. All three must fail before the worker sends
   HTTP on the second stream.
4. The worker has four requests on the new session. It passes
   the same private checkpoint to the adapter, so the first request is
   for `bytes=4096-8191` with the saved tag in If-Range. A successful
   run verifies three 4096-byte blocks and a final 37 bytes. On either
   refusal the first block must remain unchanged and the provider
   submits one reset only on 41912.

| Mode | Second stream | Bytes accepted in all | Exit |
| --- | --- | ---: | ---: |
| `ranges` | Four matching 206 responses | 16421 | 0 |
| `replacement` | nginx selects a different file and returns 200 | 4096 | 66 |
| `changed` | Deliberately inconsistent 206 with the correct range and length but ETag `"6553f100-4026"` | 4096 | 66 |

The controlled `changed` peer sends exactly 4096 copies of the byte
`Q`. Those bytes can reach the HTTP adapter. They must never replace
the first block in the caller's destination.

## Reproduce

Use the [download prerequisites](README.md#run-on-both-families).
The same worker runs against all three nginx modes.

```sh
make -f examples/cathedral/Makefile tap GUEST=resources DOWNLOAD=1 PATH_MSS=1 RESUME=1 IP_VERSION=4
make -f examples/cathedral/Makefile tap GUEST=resources DOWNLOAD=1 PATH_MSS=1 RESUME=1 IP_VERSION=6
```

For offline verification, run

```sh
make inspect
make -f examples/resources/download/peer.mk replay
cat build/guest-download-resume-ranges-6.prefix
```

The `.prefix` row gives the original and resumed SYN packet numbers
and HTTP bytes sent and received on the first connection. The
[sequence check](sequence.awk) requires an acknowledged first response
and no client traffic on the old tuple after the new SYN. It checks
both streams separately before comparing the complete ordered HTTP
requests and response bytes. The inspector refuses complete object
export for the expired connection. On success it exports the four
objects on the resumed connection. Packet evidence cannot establish
grant expiry or application acceptance. The [live checks](resume.awk)
use serial markers alongside nginx and TShark.

## Recorded runs

The recorded IPv4 guest was built from Network
`b2899f7a801420228d865204811e5f01bf1ac332` and IPv6 from
`b53caea28e1aa82aefd72c609243aabe3a27e022`. The intervening change
corrected verifier columns and required the complete first ACK. Both
used Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each build passed 124
native and interpreter comparisons and yielded a 511344-byte ELF.
The same guest images ran in fresh namespaces with the additional
changed-tag fixture. The replays use inspector built with Omega
`b74e4359739bf9552b03f121240c735c51a1c224`. The [provider tests](../../../integrations/cathedral/streams/tests.omg)
also exercise the millisecond before expiry, the exact deadline and
reuse of the same slot by the same owner. A stale write, cancel and
CLOSE must leave the new socket active with zero charged bytes.

Each recorded retirement occurred at the exact deadline below. The
first connection sent 104 and received 4370 HTTP bytes. The concurrent
worker received all 8412 HTTP bytes including headers. Slot and
generation are reported by the provider. They can vary across boots.

| Family | Case | Deadline (ms) | Old and new slot / generation | Original and resumed SYN | Second write / read | Reset |
| --- | --- | ---: | --- | --- | --- | ---: |
| IPv4 | [ranges](resume-ranges-4.pcap.gz) | 12550 | 1/3 to 0/4 | 16, 84 | 560 / 13431 | — |
| IPv4 | [replacement](resume-replacement-4.pcap.gz) | 12570 | 1/3 to 0/4 | 17, 87 | 134 / 250 | 103 |
| IPv4 | [changed](resume-changed-4.pcap.gz) | 12520 | 1/3 to 0/4 | 16, 84 | 134 / 4327 | 106 |
| IPv6 | [ranges](resume-ranges-6.pcap.gz) | 9280 | 1/3 to 0/4 | 20, 94 | 560 / 13431 | — |
| IPv6 | [replacement](resume-replacement-6.pcap.gz) | 9290 | 0/2 to 0/4 | 17, 87 | 134 / 250 | 102 |
| IPv6 | [changed](resume-changed-6.pcap.gz) | 9290 | 0/2 to 0/4 | 19, 92 | 134 / 4327 | 118 |
