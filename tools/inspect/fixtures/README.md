# Inspector fixtures

Run `make inspect` from the Network root. The [command checks](../../../tests/inspect.mk)
compare generated output with the files here. Captures use local test traffic.
The [TShark suite](../../../tests/differential/) adds independent comparisons.

| Input | What to check |
| --- | --- |
| [TCP](tcp.pcap) | `--follow 1 --hex` produces [spans and disputed bytes](follow.jsonl). Complete binary export must fail. |
| [Directional export](export.pcap) | `--follow 1 --sequence` and both raw directions |
| [Two protocols](application.pcap) | HTTP starts at packet 1 and TLS at packet 9 |
| [TLS hellos](hello.pcap) | [TLS event fields](../../../tests/differential/events.mk) on port 38443 |
| [HTTP/1](objects.pcap) | `--follow 1 --objects` produces the [response catalog](objects.jsonl) |
| [HTTP/2](http2.pcap) | [Frame, header and object checks](../../../tests/differential/http2-objects.mk) on port 38082 |
| [Encoded HTTP/1](encoded-http.pcap) and [encoded HTTP/2](encoded-http2.pcap) | [Decoded representations](../../../tests/differential/encoded.md) and rejected compressed bodies |
| [Two layers over HTTP/1](pairs-http.pcap) and [HTTP/2](pairs-http2.pcap) | [Ordered coding pairs](../../../tests/differential/encoded.md#two-layers) and rejected representations |
| [Fragments](fragments.pcapng) | `--reassemble` produces [packet evidence](fragments.jsonl) |
| [Multiple sections](section-selection.pcapng) | `--capture --where frame.contains=450000` writes this [packet subset](section-subset.pcapng) |
