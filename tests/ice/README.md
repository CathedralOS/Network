# ICE Lite interoperability

Run `make -f tests/ice/Makefile` from Network with the same dependencies
as [authenticated STUN](../../clients/stun_auth/). With no arguments the
test makes no network calls. It replays three independent aioice 0.10.1
packets and exercises sender rejection, role mismatch, a short output,
stale tickets, failed and repeated sends, nomination, revocation, time
reversal and expiry. [Consent checks](checks.omg) compare the complete
outgoing request with [aioice vectors](vectors.omg), test all eight slots,
reject stale or premature replies, and distinguish 400, verified 403 and
403 under the wrong key. [Reflection](schema.omg) verifies all five case
IDs and the error field. The test passwords and transaction IDs are public
fixtures. Never use them for real peers.

## Optional full agent

The lab below uses the unmodified Python aioice package as the independent
controlling peer. Install python3-aioice and iproute2. Enable unprivileged
user namespaces. Run only in a fresh network namespace. Its sole link is
loopback. The test application accepts the full agent's ephemeral port,
binds 127.0.0.1 port 30671 and permits only 127.0.0.2 at that port.
It uses a monotonic clock, system randomness and an external timeout. No external STUN or TURN
service is configured.

```bash
unshare --user --map-root-user --net bash <<'LAB'
set -eu
ip link set lo up
ip addr add 127.0.0.2/32 dev lo
timeout 15 python3 - <<'PY'
import asyncio, aioice, socket
async def check():
    controller = aioice.Connection(ice_controlling=True, use_ipv6=False,
                          local_username="right", local_password="remoteshorttermpassword")
    controller.remote_is_lite = True
    controller.remote_username = "left"
    controller.remote_password = "fixtureShortTermPassword"
    await controller.gather_candidates()
    print(controller.local_candidates, flush=True)
    peer, = controller.local_candidates
    assert peer.host == "127.0.0.2"
    process = await asyncio.create_subprocess_exec("build/ice/ice", str(peer.port))
    try:
        await asyncio.sleep(.15)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as other:
            other.sendto(b"nominated", ("127.0.0.1",30671))
        await controller.add_remote_candidate(aioice.Candidate(
            foundation="1", component=1, transport="udp", priority=2130706431,
            host="127.0.0.1", port=30671, type="host"))
        await controller.add_remote_candidate(None)
        await asyncio.wait_for(controller.connect(), 6)
        await controller.send(b"nominated")
        started = asyncio.get_running_loop().time()
        assert await asyncio.wait_for(controller.recv(), 9) == b"consented"
        elapsed = asyncio.get_running_loop().time() - started
        assert 3.98 <= elapsed < 9, elapsed
        assert await asyncio.wait_for(process.wait(), 3) == 0
        print("ICE nomination and two consent checks passed")
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
        await controller.close()
asyncio.run(check())
PY
LAB
```

On the recorded local run TShark observed eleven UDP datagrams. First an
unrelated sender sent the marker. Then a check and success were followed
by a nomination and success. The full agent delivered the marker on the
selected socket. The two Binding requests carried 88 and 92 payload
bytes, the second including USE-CANDIDATE. Both successes carried 64
bytes. The controlled client then sent two 68-byte `right:left` checks
with distinct IDs 4.810338 seconds apart. Both received matching 64-byte
successes. The controlled client sent its nine-byte reply only after the
second success. These lengths exclude the UDP header. Timing and the
number of checks from the full agent can vary with the two independent
random intervals.
