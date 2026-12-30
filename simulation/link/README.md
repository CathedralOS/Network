# Deterministic simplex link

A zeroed Link starts at tick 0. Use one per direction. Each send copies
1–1,536 bytes into one of 16 bounded slots, queues behind previous
serialization work and spends ceil(bytes / bytes_per_tick) ticks on the wire.
The caller supplies propagation delay and loss for each transmission.
Dropped frames consume wire time but no slot. Nonzero tokens break arrival
ties in submission order. Delays can reorder packets.

Read next to find the earliest arrival (zero token means none). Advance to
an absolute horizon to receive a single delivery or move the clock there.
Call again for ties. NoSpace leaves state intact. Respect the returned size
when reusing an output buffer. Overflow and queue exhaustion refuse new
work without changing link state.

Replay from the same initial state with identical operation order, bytes,
clock horizons, buffer sizes and loss/delay inputs. No implicit randomness,
network permissions, hardware or wall clock. The link models serialization
and propagation only. The caller models protocol timeouts and framing costs.
