# Put a binary file in nginx and read it back

The [application](../upload.omg) writes a file through a Cathedral
broker stream. A different guest task fetches an 8192-byte asset while
the upload runs. Only the [provider](../service/provider.omg) can
operate the network device. The exercise uses synthetic binary records
and an isolated, cleartext Linux peer. The authenticated IPC channel
does not authenticate the network.

## How to recognize a successful transfer

1. Each worker has its own channel, stream grant and deadline. The
   application first checks that an off-origin PUT is denied locally
   with both request slots still available. It then requests
   `http://omega.invalid:18184/drop/records.bin`. The provider grants
   access to this service. The [HTTP client](../../../clients/http/)
   enforces the origin at the caller.
2. The [adapter](../../../integrations/cathedral/http/#send-a-binary-put)
   writes a 150-byte header followed by 1024 eight-byte records.
   Each record contains a four-digit counter from 0000 through 1023,
   a zero, byte 255 and CRLF. nginx stores the bytes through its DAV
   module. On 201 the application sends a 107-byte GET on the same
   connection. A 200 response, exact byte comparison and orderly
   closure are all required.
3. Socket credit limits the upload to 256 unacknowledged bytes. Each
   body offer is at most 512 bytes. A full body needs at least
   32 calls to WRITE, including at least 31 short writes. Until the
   150-byte HTTP header is acknowledged the first body write may
   have only 106 bytes of credit. IPC charges the offered page
   even when TCP can only queue part of it. The adapter probes
   readiness before every body write. During a stall it can send
   a 12-byte READY request and wait for credit without charging
   another body page. The 65,536-byte-per-second permit stays fixed.
4. In the loss case, a namespace-local Linux INPUT rule discards
   the first 256-byte body segment. QEMU records both attempts.
   [Replay](capture.mk) requires an identical sequence and payload.
   The application queues **8192 bytes once**. A TCP retry adds
   no request, broker charge or duplicated bytes to the file.
5. With a directory at the requested path, nginx rejects the complete
   upload with 409. The client cancels the connection and never sends
   a GET. In the early case nginx allows only 4096 bytes. Its 413
   arrives after the header. The guest sees the stream become readable
   during a body probe and reports `Disconnected`. It does
   not parse an unsolicited status as a successful exchange. The
   capture and nginx error log independently establish the 413.

Cancellation retires the guest socket without FIN or reset. Each refusal
must leave the other task able to finish. The early trace depends on
the timing of this local peer. If a response crosses an outgoing chunk,
already confirmed writes cannot be recalled. The live check
compares the queued count with the observed prefix.
No outgoing payload may acknowledge the early response.

## Replay the evidence

Use the Network compiler and gzip from the repository root.

```bash
make inspect
make -f examples/resources/upload/peer.mk replay
read -r asset sender first_body repeated selected sequence sent <build/put-retry-4.flows
build/inspect/inspect build/put-retry-4.pcap --follow "$sender" --full --http
build/inspect/inspect build/put-retry-4.pcap --follow "$sender" --large --decode http \
  --tsv http.request.method,http.content_length --where http.request.method
```

Use the followed stream for the repeated segment. It checks matching
overlap before replay. Stream replay also checks the two request
methods. The refusal traces have no complete TCP close. Raw export
must decline them. The fixture checks the observed request prefix and
response status directly from ordered, checksummed segments.

| IPv4 | IPv6 | Server result | Guest exit |
| --- | --- | --- | ---: |
| [Upload](upload-4.pcap.gz) | [Upload](upload-6.pcap.gz) | 201, then GET 200 | 0 |
| [Retry](retry-4.pcap.gz) | [Retry](retry-6.pcap.gz) | One dropped segment, 201, then GET 200 | 0 |
| [Directory](conflict-put-4.pcap.gz) | [Directory](conflict-put-6.pcap.gz) | 409 after the complete PUT | 52 |
| [Early](early-4.pcap.gz) | [Early](early-6.pcap.gz) | 413 before the body finishes | 57 |

## Boot the guest

Use [the pinned guest setup](../../cathedral/README.md#build-the-kernel)
and [isolated TAP prerequisites](../../sharing/tap.md). Require nginx
with `--with-http_dav_module`, TShark and the iptables statistic and
length matches. Run as a regular user. Every boot uses a separate
user and network namespace with loopback, one TAP and no default route.
The peer writes only under its new per-boot directory. The scripts
stop if they cannot isolate the interface or install the drop rule.

Run the first command with Network’s compiler. Run the TAP commands
with the guest compiler. This host supports IPv6 filtering with
`ip6tables-nft`. Its legacy filter table is unavailable.

```bash
make -f examples/cathedral/Makefile check GUEST=resources UPLOAD=1 IP_VERSION=6
make -f examples/cathedral/Makefile tap GUEST=resources UPLOAD=1 IP_VERSION=4
IP6TABLES=ip6tables-nft make -f examples/cathedral/Makefile tap GUEST=resources UPLOAD=1 IP_VERSION=6
```

The [live checks](peer.mk) compare nginx’s file, request log and
TShark’s request and response bodies. In the early case nginx can
still be lingering on the incomplete request at teardown. Check its
error log and the independent 413 even if access logging has not
finished. Verify the Linux drop count, retransmission and TCP sequence
against the captured pair. The [guest log](../upload.omg) counts body
probes, write calls, offered bytes, acknowledged bytes and short writes.
The separate provider account includes request headers.

## Recorded measurements


Both 458096-byte guest ELFs came from Network
[84df408](https://github.com/CathedralOS/Network/tree/84df408eb84cca528f0b7a0e1a96c275fdbdf5ec),
Cathedral `cca8bf49a568db15db102940f8e359f5017e2a3a` and guest Omega
`e1b53fc4de40737f5fd1a0b9bbd7af8f96fcf3e2`. Each build passed
95 native/Psi comparisons. These are single runs with QEMU 10.0.13,
nginx 1.26.3 and TShark 4.4.19. The provider accounted for 158208 bytes
of selected state. [Task CPU and elapsed times](../README.md) include
connection setup and concurrent work. Host contention affects both.

| Case | SYNs, asset and PUT | First body and retry frames | Probes | Writes | Broker bytes written / read | Provider CPU / elapsed µs |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| IPv4 upload | 16, 26 | 38 | 43 | 32 | 8449 / 8586 | 9868411 / 15873382 |
| IPv4 retry | 15, 26 | 37, 46 | 100 | 32 | 8449 / 8586 | 3775872 / 8160159 |
| IPv4 directory | 15, 32 | 37 | 36 | 32 | 8342 / 291 | 2743393 / 8356904 |
| IPv4 early | 15, 26 | none | 1 | 0 | 150 / 0 | 2480756 / 8378520 |
| IPv6 upload | 18, 29 | 51 | 42 | 32 | 8449 / 8586 | 15112664 / 17943543 |
| IPv6 retry | 16, 30 | 39, 50 | 87 | 32 | 8449 / 8586 | 7705560 / 10165669 |
| IPv6 directory | 19, 29 | 42 | 35 | 32 | 8342 / 291 | 1886338 / 3979594 |
| IPv6 early | 17, 31 | none | 1 | 0 | 150 / 0 | 1890715 / 4515141 |

In all six complete uploads the application offered a total of 16128
body bytes across 32 writes. The broker accepted 8192 bytes, returning
31 short writes. Both retry traces show the dropped bytes again at
sequence 1140850839. These counts cover the upload stream only. The
other connection can have independent retransmissions. In both early
runs only the 150-byte header reached the peer.
