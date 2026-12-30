# Explain recorded traffic

[Capture readers](capture/) provide bytes and timestamps. Begin with
[packet inspection](packet/inspect.omg) when you already have a frame.
[Predicates](query/predicate.omg) select evidence. Keep the unfiltered
input available to stateful analysis so earlier packets can explain a match.

- For a packet pair follow [DNS correlation](dns/).
- For a DNS reply followed by a TCP opening, check [connection evidence](joins/).
- For a connection follow [conversation accounting](conversations/),
  [TCP reconstruction](tcp/) and [application messages](streams/).
- For traffic over time start with [statistics](statistics/).
- Add [TCP stream messages](dissector/tcp.md) or [UDP datagrams](dissector/) with a build-time decoder.

The [inspector](../tools/inspect/) owns files and reports. A partial
record may still contain evidence. Preserve its status when projecting it.
