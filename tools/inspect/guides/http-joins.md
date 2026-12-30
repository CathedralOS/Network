# Trace a DNS lookup through HTTP response headers

Use `--joins --http PORT` on a cleartext HTTP/1.1 service. It links
[DNS and TCP evidence](joins.md) to the first request and its first
final response on each selected connection. Use a packet predicate
to select the opening TCP packet. Keep the original capture when
recording packet and stream numbers.

```sh
build/inspect/inspect examples/resources/resources-4.pcap --joins --http 18184 --where 'tcp.stream=0'
build/inspect/inspect examples/resources/resources-6.pcap --joins --http 18184 --latency
```

In the IPv4 trace, DNS reply 13 precedes SYN 16. The request begins
on packet 18 and its header completes on 22. Response headers finish
on packet 24, 856 microseconds later. The body continues through
packet 89. Compare with TShark with body reassembly disabled.

```sh
tshark -nr examples/resources/resources-4.pcap -o http.desegment_body:FALSE \
  -Y 'tcp.stream==0 and http.response' -Tfields \
  -e frame.number -e http.request_in -e http.response.code -e http.time
```

## Read the HTTP evidence

The `http` object keeps packet numbers for the first and last bytes
of each head. `client_first` and `client_packet` delimit the request.
`server_first` and `server_packet` delimit the final response.
`payload_packets` includes intermediate headers and verified repeats.
A 100 or 103 increments `interim`. A 101 completes this observation
as `switch`. Pipelined requests and later responses do not replace it.

- `method` is a recognized verb or `other`. `code` is the final response
  status. `connect_port` appears for a valid authority-form CONNECT.
  A successful 2xx CONNECT reports `status: connect`. A denial is an
  ordinary `response`. The observer stops before interpreting tunnel data.
- `host` compares the origin-form Host name with the original DNS questions.
  The comparison ignores case and the optional port. IP literals,
  authority-form CONNECT and absolute proxy targets report `unsupported`.
  The TCP peer can be a proxy, even when a Host name agrees.
- `doh_headers` can be `request`, `response`, `both` or `none`. A POST
  must have a single `application/dns-message` Content-Type and a
  chunked or at least 12-byte declared body. A GET must have one exact
  DNS Accept field, no body and a single unpadded base64url-shaped
  `?dns=` value of at least 16 characters. A 200 response to GET or
  POST must have a single DNS Content-Type. Matching headers do not
  establish a valid DNS message or a secure transport.

The metadata omits authorization, cookies, names, URLs, query values,
custom verbs and payloads. No decryption or DNS body parsing occurs.
For complete HTTP objects and subsequent requests see [stream
inspection](applications.md).

## Compare phases

`--latency` uses the same [six distributions](joins.md#compare-service-phases)
as TLS, with the request header in place of ClientHello and the final
response header in place of the TLS reaction. `http.time` measures
header completion to header completion, including interim responses
and any intervening upload. The end-to-end interval requires one
unambiguous live answer agreeing with Host. Missing DNS still permits
independent TCP and HTTP measurements. Use
[`--by FIELD`](joins.md#group-phases-by-an-opening-packet-field)
to break down those six phases by the opening TCP packet.

## Export a sensitive trace

**This export includes full original frames.** It can reveal credentials,
DNS and Host names, cookies, query strings, coalesced bodies, pipelined
requests or tunnel bytes. Keep the result private. The metadata
commands above avoid exporting those bytes.

```sh
build/inspect/inspect examples/resources/resources-4.pcap --joins --http 18184 --capture --where 'tcp.stream=0' >build/headers.pcap
```

The export adds only the HTTP evidence packets to [the DNS and TCP
opening](joins.md#save-the-referenced-packets). A body-only segment,
later ACK or unrelated tunneled packet is omitted. It is a header
trace and may have intentional gaps in body data. Keep the original
metadata if the old packet numbers matter. Check the exit code before
using the new file.

The [TLS evidence rules](joins.md#retain-the-first-tls-reply) apply
to packet order, byte verification, incomplete selections and the
128-packet limit. This profile reserves an additional 64 buffers of
32 KiB each for split headers. A flow releases its slot after a complete
head. At most eight informational responses may precede the final
response. `http_limited` counts affected flows. Resource limits set
exit 4. An incomplete, reordered or conflicting selected exchange
refuses capture output with exit 9.
