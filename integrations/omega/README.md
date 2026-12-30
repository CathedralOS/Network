# Hosted datagrams

Add this package with Network and NetworkReceive permissions and the bundled
system dependency. The caller owns the socket, selects the peer and handles
sends. See [the loopback example](../../examples/loopback/main.omg).

`receive` sets the socket nonblocking and leaves it that way. It waits once
(up to 2,147,483,647 ms, zero for a poll). A readiness race can return
WouldBlock. Use a buffer one byte larger than the largest accepted datagram,
up to 65,536 bytes. A full buffer is refused because recvfrom can silently
truncate. After any error ignore the buffer. Socket errors are returned to the
caller. No background tasks, DNS, retransmissions or implicit peer selection.

`same_peer` compares family, canonical address octets, port and scope. The
caller must authenticate any higher-level identity separately.

From the repository root on Linux x86-64, test empty poll, oversized record,
recovery on the next datagram and peer matching on ephemeral loopback ports.

```sh
omega build --build-dir build/loopback examples/loopback/build.omg
timeout 5 build/loopback/loopback
```
