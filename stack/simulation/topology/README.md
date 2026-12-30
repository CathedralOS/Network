# Deterministic point-to-point networks

Start with a zeroed `Network` from [network.omg](network.omg). Connect
two distinct free port numbers (0–15) with a [link configuration](../link/)
for each direction. Keep the returned cable handles. A generation of zero
signals refusal. Eight cables can operate at once.

- `send` copies one frame onto a direction with caller-selected delay and
  loss. Loss still occupies wire time. Queues hold 16 frames per direction.
- `next` previews the earliest arrival across all ports. A zero token means
  there is no pending frame. Compare the arrival with your next timer.
- `advance` delivers one frame through an inclusive absolute horizon, or
  returns Idle and advances the shared clock to that horizon. Repeat until
  Idle before firing a timer. Arrival ties use source port number and then
  send order. A short output leaves the delivery pending and time unchanged.
- `disconnect` at either end discards both queues and invalidates both
  handles. Reconnect with fresh handles. A late send on the old cable fails.
- `counters` reports lifetime totals by sending port, including queued
  frames discarded at disconnection. Bytes count accepted transmissions
  including intentional loss. Totals saturate at the maximum u64 value.

The caller owns endpoint state, packet forwarding, timers, observation,
and the choice of tick unit. Replay the same sequence of inputs to reproduce
the same ordering. See [tests.omg](tests.omg) for simultaneous arrivals,
rewiring and backpressure. Run `make check-stack/simulation/topology` at the root.
