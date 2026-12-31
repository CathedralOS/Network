# Operate a link

Start at [socket admission](sockets/service.omg) for guest fixed-slot bounds,
at [scalable socket pools and SYN cookies](sockets/scalable.omg) for
caller-sized pools and wildcard listeners, or at [the driver](sockets/driver.omg)
for a frame or timer. [Transport](transport/) connects
[configuration](configuration/), [routing](routing/), [neighbors](neighbor/),
[path MTU](pmtu/), and [IGMP/MLD multicast](multicast/) with the chosen
endpoint. [Reassembly](reassembly/) handles IPv4/IPv6 fragments before
transport delivery.

- **TCP byte streams:** [simple endpoint](endpoints/tcp/) for controlled labs
  and [High-BDP windowed TCP](endpoints/tcp_window/) (caller-sized rings up to
  16 MiB, Window Scaling, ECN, RFC 6675 SACK, NewReno/CUBIC/BBR pacing).
- **QUIC routing and pure transport:** [shared UDP prefix table](quic/dispatch.omg)
  and [pure RFC 9000/9002 QUIC v1/v2 transport state machine](quic/transport.omg).

Follow TCP state into [simulated links](simulation/),
[stack benchmarks](../tests/benchmarks/stack/), or the
[Linux peer](../tests/tcp_linux/). For deployment see the
[Cathedral integration](../integrations/cathedral/).
