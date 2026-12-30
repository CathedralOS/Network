# TCP state

The socket driver uses the [windowed endpoint](tcp_window/connection.omg).
Follow a write into poll and feed acknowledgments or deadlines back into
the connection. See the [peer traces](tcp_window/interop.md) for recovery.
The [single-segment endpoint](tcp/) remains available for small simulations.
[Wire parsing](../../protocols/tcp/) is shared with passive observers.
