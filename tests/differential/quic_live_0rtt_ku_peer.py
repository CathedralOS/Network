#!/usr/bin/env python3
"""Run a live independent aioquic HTTP/3 server and client over loopback UDP
through a local UDP wire-capture tap, exercising:
  1. Connection 1: multi-generation 1-RTT Key Phase updates (0 -> 1 -> 0 -> 1,
     generations 0..3 on both client and server) and TLS 1.3 NewSessionTicket issuance.
  2. Connection 2: live 0-RTT session-ticket resumption sending an HTTP/3 GET
     in real 0-RTT packets before ServerHello completes, followed by 1-RTT traffic.

Produces live_0rtt_ku.pcap + live_0rtt_ku.keylog for PCAPNG DSB injection and
inspect_decoded vs TShark differential verification.
"""

import asyncio
import os
import socket
import ssl
import subprocess
import sys

from aioquic.asyncio import QuicConnectionProtocol, connect, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated
from aioquic.tls import SessionTicket

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_decrypt_gen as qg

RESPONSES = {
    b"/gen0": b"h3-live-gen0-phase0\n",
    b"/gen1": b"h3-live-gen1-phase1\n",
    b"/gen2": b"h3-live-gen2-phase0\n",
    b"/gen3": b"h3-live-gen3-phase1\n",
    b"/early": b"h3-live-0rtt-early-resumed\n",
    b"/after": b"h3-live-1rtt-after-0rtt\n",
}


class TicketStore:
    def __init__(self) -> None:
        self.tickets: dict[bytes, SessionTicket] = {}

    def add(self, ticket: SessionTicket) -> None:
        self.tickets[ticket.ticket] = ticket

    def pop(self, label: bytes) -> SessionTicket | None:
        return self.tickets.pop(label, None)


class LiveH3Server(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3: H3Connection | None = None

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated):
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for h3_event in self._h3.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                headers = dict(h3_event.headers)
                path = headers.get(b":path", b"/")
                body = RESPONSES.get(path)
                if body is not None:
                    self._h3.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"text/plain"),
                            (b"content-length", str(len(body)).encode()),
                        ],
                    )
                    self._h3.send_data(h3_event.stream_id, body, end_stream=True)
                else:
                    self._h3.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[(b":status", b"404")],
                        end_stream=True,
                    )
                self.transmit()


class LiveH3Client(QuicConnectionProtocol):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._h3: H3Connection | None = None
        self._waiters: dict[int, asyncio.Future[tuple[dict[bytes, bytes], bytes]]] = {}
        self._headers: dict[int, dict[bytes, bytes]] = {}
        self._bodies: dict[int, bytearray] = {}

    def ensure_h3(self) -> H3Connection:
        if self._h3 is None:
            self._h3 = H3Connection(self._quic)
        return self._h3

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated) and self._h3 is None:
            self._h3 = H3Connection(self._quic)
        if self._h3 is None:
            return
        for h3_event in self._h3.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                self._headers[h3_event.stream_id] = dict(h3_event.headers)
                self._bodies.setdefault(h3_event.stream_id, bytearray())
                if h3_event.stream_ended and h3_event.stream_id in self._waiters:
                    fut = self._waiters.pop(h3_event.stream_id)
                    if not fut.done():
                        fut.set_result((self._headers[h3_event.stream_id], bytes(self._bodies[h3_event.stream_id])))
            elif isinstance(h3_event, DataReceived):
                self._bodies.setdefault(h3_event.stream_id, bytearray()).extend(h3_event.data)
                if h3_event.stream_ended and h3_event.stream_id in self._waiters:
                    fut = self._waiters.pop(h3_event.stream_id)
                    if not fut.done():
                        fut.set_result((self._headers.get(h3_event.stream_id, {}), bytes(self._bodies[h3_event.stream_id])))

    async def get(self, path: bytes) -> tuple[dict[bytes, bytes], bytes]:
        h3 = self.ensure_h3()
        stream_id = self._quic.get_next_available_stream_id()
        fut: asyncio.Future[tuple[dict[bytes, bytes], bytes]] = asyncio.get_running_loop().create_future()
        self._waiters[stream_id] = fut
        h3.send_headers(
            stream_id=stream_id,
            headers=[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"live.h3.test"),
                (b":path", path),
            ],
            end_stream=True,
        )
        self.transmit()
        return await asyncio.wait_for(fut, timeout=5.0)


class UdpTap(asyncio.DatagramProtocol):
    """Multi-session loopback UDP tap preserving each client's ephemeral source port."""

    def __init__(self, server_addr: tuple[str, int], frames: list[bytes], tap_port: int):
        self.server_addr = server_addr
        self.frames = frames
        self.tap_port = tap_port
        self.transport: asyncio.DatagramTransport | None = None
        self.backends: dict[tuple[str, int], asyncio.DatagramTransport] = {}
        self.loop = asyncio.get_running_loop()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        assert isinstance(transport, asyncio.DatagramTransport)
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        self.frames.append(
            qg.wrap_eth_ip_udp(b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", addr[1], self.tap_port, data)
        )
        backend = self.backends.get(addr)
        if backend is not None:
            backend.sendto(data, self.server_addr)
        else:
            asyncio.ensure_future(self._open_backend(addr, data))

    async def _open_backend(self, client_addr: tuple[str, int], first_data: bytes) -> None:
        tap = self

        class Backend(asyncio.DatagramProtocol):
            def datagram_received(self, data: bytes, _addr: tuple[str, int]) -> None:
                tap.frames.append(
                    qg.wrap_eth_ip_udp(
                        b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01", tap.tap_port, client_addr[1], data
                    )
                )
                assert tap.transport is not None
                tap.transport.sendto(data, client_addr)

        if client_addr not in self.backends:
            tr, _ = await self.loop.create_datagram_endpoint(Backend, local_addr=("127.0.0.1", 0))
            self.backends[client_addr] = tr
        self.backends[client_addr].sendto(first_data, self.server_addr)

    def close_all(self) -> None:
        for tr in self.backends.values():
            tr.close()
        if self.transport is not None:
            self.transport.close()


def pick_free_udp_port() -> int:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


async def run_live(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    key_path = os.path.join(out_dir, "live.key")
    cert_path = os.path.join(out_dir, "live.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=live.h3.test",
            "-keyout",
            key_path,
            "-out",
            cert_path,
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    server_port = pick_free_udp_port()
    tap_port = pick_free_udp_port()
    while tap_port == server_port:
        tap_port = pick_free_udp_port()

    frames: list[bytes] = []
    loop = asyncio.get_running_loop()
    ticket_store = TicketStore()

    srv_cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    srv_cfg.load_cert_chain(cert_path, key_path)
    server = await serve(
        "127.0.0.1",
        server_port,
        configuration=srv_cfg,
        create_protocol=LiveH3Server,
        session_ticket_fetcher=ticket_store.pop,
        session_ticket_handler=ticket_store.add,
    )

    tap_proto = UdpTap(("127.0.0.1", server_port), frames, tap_port)
    await loop.create_datagram_endpoint(lambda: tap_proto, local_addr=("127.0.0.1", tap_port))

    saved_tickets: list[SessionTicket] = []
    keylog_path = os.path.join(out_dir, "live_0rtt_ku.keylog")

    with open(keylog_path, "w") as keylog_file:
        # Connection 1: 4 key generations (0 -> 1 -> 2 -> 3, key_phase 0 -> 1 -> 0 -> 1) + NewSessionTicket
        cli_cfg1 = QuicConfiguration(
            is_client=True,
            alpn_protocols=H3_ALPN,
            server_name="live.h3.test",
            verify_mode=ssl.CERT_NONE,
            secrets_log_file=keylog_file,
        )
        async with connect(
            "127.0.0.1",
            tap_port,
            configuration=cli_cfg1,
            create_protocol=LiveH3Client,
            session_ticket_handler=saved_tickets.append,
        ) as client1:
            h0, b0 = await client1.get(b"/gen0")
            assert h0.get(b":status") == b"200" and b0 == RESPONSES[b"/gen0"], (h0, b0)

            for path in (b"/gen1", b"/gen2", b"/gen3"):
                client1._quic.request_key_update()
                h, b = await client1.get(path)
                assert h.get(b":status") == b"200" and b == RESPONSES[path], (path, h, b)
                # Ensure ACK for the previous generation completes before the next key update
                await asyncio.sleep(0.03)

            client1.close()
            await asyncio.sleep(0.05)

        assert saved_tickets, "aioquic server did not emit a NewSessionTicket"
        ticket = saved_tickets[-1]
        assert ticket.max_early_data_size and ticket.max_early_data_size > 0, ticket

        # Connection 2: live 0-RTT session-ticket resumption (early GET before ServerHello + 1-RTT GET)
        cli_cfg2 = QuicConfiguration(
            is_client=True,
            alpn_protocols=H3_ALPN,
            server_name="live.h3.test",
            verify_mode=ssl.CERT_NONE,
            session_ticket=ticket,
            secrets_log_file=keylog_file,
        )
        async with connect(
            "127.0.0.1",
            tap_port,
            configuration=cli_cfg2,
            create_protocol=LiveH3Client,
            wait_connected=False,
        ) as client2:
            # Queue HTTP/3 GET immediately while handshake is still in flight -> sent in 0-RTT packets!
            early_task = asyncio.create_task(client2.get(b"/early"))
            await client2.wait_connected()
            he, be = await early_task
            assert he.get(b":status") == b"200" and be == RESPONSES[b"/early"], (he, be)
            ha, ba = await client2.get(b"/after")
            assert ha.get(b":status") == b"200" and ba == RESPONSES[b"/after"], (ha, ba)
            client2.close()
            await asyncio.sleep(0.05)

        keylog_file.flush()

    tap_proto.close_all()
    server.close()

    keylog_text = open(keylog_path, "r", encoding="ascii").read()
    assert "CLIENT_EARLY_TRAFFIC_SECRET" in keylog_text, f"missing CLIENT_EARLY_TRAFFIC_SECRET in keylog:\n{keylog_text}"
    qg.write_pcap(os.path.join(out_dir, "live_0rtt_ku.pcap"), frames)
    with open(os.path.join(out_dir, "live_port.txt"), "w") as handle:
        handle.write(f"{tap_port}\n")
    print(f"Generated live aioquic 4-gen KU + 0-RTT resumption capture ({len(frames)} frames, port {tap_port})", flush=True)


if __name__ == "__main__":
    asyncio.run(run_live(sys.argv[1]))
