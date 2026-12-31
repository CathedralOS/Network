# Explain recorded traffic

[Capture readers](capture/) provide PCAP and PCAPNG records (including DSB
decryption secrets) and timestamps. Begin with
[packet inspection](packet/inspect.omg) when you already have a frame.
[Predicates, bounded regex, and arithmetic queries](query/) select evidence.
Keep the unfiltered input available to stateful analysis so earlier packets can
explain a match.

- For a packet pair follow [DNS correlation](dns/).
- For a DNS reply followed by a TCP opening, check [connection evidence](joins/).
- For a connection follow [conversation accounting and O(1) packet index](conversations/),
  [TCP reconstruction](tcp/), [application messages](streams/), and
  [QUIC/HTTP/3 analysis](quic/).
- For traffic over time start with [statistics](statistics/).
- For port-agnostic detection or build-time extensions see
  [heuristic protocol dispatch and dissectors](dissector/).

The [inspector](../tools/inspect/) owns files, decryption providers, indexed
sessions, live streaming, and reports. A partial record may still contain
evidence; preserve its status when projecting it.
