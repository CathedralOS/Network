# Nonblocking dual-stack TCP race

`network_hosted_racing` adapts the [pure scheduler](../../clients/racing)
to Omega nonblocking sockets, readiness polling and the monotonic clock.
It needs only Network, NetworkInitiateContact and TimeHost services.
It does no name resolution, application data transfers or TLS.

1. Use `dial.begin(candidates, preferred, delay_ms, timeout_ms)`. Keep
   the state mutable and the candidate grants under caller control.
   Start with `dial.Live::Idle {}`.
2. Call `dial.step(@mutable state, sockets, budget_ms)`. A zero budget
   polls without waiting. Each call starts at most one attempt or waits
   for readiness, bounded by the budget, stagger and deadline. Recheck
   all applicable grants before each call.
3. On More, pass its returned sockets to the next step with the exact
   same state. To stop or revoke, call `dial.cancel(@mutable state, sockets)`.
   Keep the pair private and together. Never reconstruct pending socket
   handles or modify the schedule.
4. On Open, the caller owns the winning nonblocking ConnectedFlow and
   must close it. The adapter has closed all losing sockets. Failed is
   terminal. Inspect the scheduler status for timeout or invalid inputs.

The adapter watches two pending sockets together, favors the earlier
attempt if both become ready and checks the socket error before declaring
success. A late success after the deadline is closed. Use a short poll
budget when cancellation latency matters.

## Independent verification

On Linux x86-64 with IPv6 loopback enabled, run the local nginx fixture.

```sh
make -f tests/racing/Makefile
make -f tests/racing/Makefile trace
```

Use `NGINX_BIN=/absolute/path/to/nginx` when needed. Port 30640 listens
only on IPv4, 30641 only on IPv6 and 30642 on both. Keep 30643 unused for
the refusal case. The [Omega client](../../tests/racing/main.omg) starts
with the unavailable family in each fallback case and uses both listeners
in an overlapping race. A separate race cancels both pending sockets.
Only winners exchange HTTP bytes. The fixture checks the exact nginx log.
The optional strace target verifies ten nonblocking connects, a two-socket
poll, refused connection status and ten closes on this Linux provider.

The pinned compiler includes the [scalar loan fix](https://github.com/CathedralOS/Omega/pull/30268)
for minimal connection-only applications. On the former f0013bcf
baseline the larger socket fixture passed but compiling the status poll
in isolation failed. See [the regression](https://github.com/CathedralOS/Omega/pull/30279).
