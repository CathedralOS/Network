# ICE Lite interoperability

Run `make -f tests/ice/Makefile` from Network with the same dependencies
as [authenticated STUN](../../clients/stun_auth/). With no arguments the
test makes no network calls. It replays three independent aioice 0.10.1
packets and exercises sender rejection, role mismatch, a short output,
stale tickets, failed and repeated sends, nomination, revocation, time
reversal and expiry. The test password and transaction IDs are public
fixtures. Never use them for real peers.

## Optional full agent

The lab below uses the unmodified Python aioice package as the independent
controlling peer. Install python3-aioice and iproute2. Enable unprivileged
user namespaces. Run only in a fresh network namespace. Its sole link is
loopback. The test application accepts the full agent's ephemeral port,
binds 127.0.0.1 port 30671 and permits only 127.0.0.2 at that port.
It uses simulated ticks and an external timeout. No external STUN or TURN
service is configured.

```bash
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
ip addr add 127.0.0.2/32 dev lo
timeout 15 python3 - <<'PY'
import asyncio, aioice, socket
async def check():
    c = aioice.Connection(ice_controlling=True, use_ipv6=False,
                          local_username="right")
    c.remote_is_lite = True
    c.remote_username = "left"
    c.remote_password = "fixtureShortTermPassword"
    await c.gather_candidates()
    print(c.local_candidates, flush=True)
    peer, = c.local_candidates
    assert peer.host == "127.0.0.2"
    p = await asyncio.create_subprocess_exec("build/ice/ice", str(peer.port))
    try:
        await asyncio.sleep(.15)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.sendto(b"nominated", ("127.0.0.1",30671))
        await c.add_remote_candidate(aioice.Candidate(
            foundation="1", component=1, transport="udp", priority=2130706431,
            host="127.0.0.1", port=30671, type="host"))
        await c.add_remote_candidate(None)
        await asyncio.wait_for(c.connect(), 6)
        await c.send(b"nominated")
        assert await asyncio.wait_for(p.wait(), 3) == 0
        print("ICE nomination passed")
    finally:
        if p.returncode is None:
            p.kill()
            await p.wait()
        await c.close()
asyncio.run(check())
PY
LAB
```

On the recorded local run TShark observed six UDP datagrams. First an
unrelated sender sent the marker. Then a check and success were followed
by a nomination and success. The full agent delivered the marker on the
selected socket. The two Binding requests carried 88 and 92 payload
bytes, the second including USE-CANDIDATE. Both successes carried 64
bytes. These lengths exclude the UDP header.
