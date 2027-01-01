#!/usr/bin/env python3
"""Run a live independent aioquic HTTP/3 server and client over loopback UDP
through a local UDP wire-capture tap, producing a real PCAP + SSLKEYLOGFILE
for PCAPNG DSB injection and inspect_decoded vs TShark differential verification."""

import asyncio
import gzip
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

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_decrypt_gen as qg

PLAIN_BODY = b"<h1>Cathedral Live HTTP/3</h1>\n"
JSON_BODY = b'{"peer":"aioquic","protocol":"h3","dsb":true}\n'
GZIP_BODY = gzip.compress(JSON_BODY, mtime=0)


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
                if path == b"/plain":
                    self._h3.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"text/plain"),
                            (b"content-length", str(len(PLAIN_BODY)).encode()),
                        ],
                    )
                    self._h3.send_data(h3_event.stream_id, PLAIN_BODY, end_stream=True)
                elif path == b"/compressed":
                    self._h3.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"application/json"),
                            (b"content-encoding", b"gzip"),
                            (b"content-length", str(len(GZIP_BODY)).encode()),
                        ],
                    )
                    self._h3.send_data(h3_event.stream_id, GZIP_BODY, end_stream=True)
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

    def quic_event_received(self, event) -> None:
        if isinstance(event, ProtocolNegotiated):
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
        assert self._h3 is not None
        stream_id = self._quic.get_next_available_stream_id()
        fut: asyncio.Future[tuple[dict[bytes, bytes], bytes]] = asyncio.get_running_loop().create_future()
        self._waiters[stream_id] = fut
        self._h3.send_headers(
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
        return await fut


class UdpTap(asyncio.DatagramProtocol):
    """Transparent 127.0.0.1 UDP tap recording every wire datagram into a PCAP list."""

    def __init__(self, server_addr: tuple[str, int], frames: list[bytes], tap_port: int):
        self.server_addr = server_addr
        self.frames = frames
        self.tap_port = tap_port
        self.client_addr: tuple[str, int] | None = None
        self.transport: asyncio.DatagramTransport | None = None

    def connection_made(self, transport) -> None:
        self.transport = transport

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        assert self.transport is not None
        c_ip = bytes([127, 0, 0, 1])
        s_ip = bytes([127, 0, 0, 1])
        if addr == self.server_addr:
            if self.client_addr is not None:
                self.frames.append(qg.wrap_eth_ip_udp(s_ip, c_ip, self.tap_port, self.client_addr[1], data))
                self.transport.sendto(data, self.client_addr)
        else:
            self.client_addr = addr
            self.frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, addr[1], self.tap_port, data))
            self.transport.sendto(data, self.server_addr)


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

    srv_cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN)
    srv_cfg.load_cert_chain(cert_path, key_path)
    server = await serve("127.0.0.1", server_port, configuration=srv_cfg, create_protocol=LiveH3Server)

    tap_transport, _ = await loop.create_datagram_endpoint(
        lambda: UdpTap(("127.0.0.1", server_port), frames, tap_port),
        local_addr=("127.0.0.1", tap_port),
    )

    keylog_path = os.path.join(out_dir, "http3_live.keylog")
    with open(keylog_path, "w") as keylog_file:
        cli_cfg = QuicConfiguration(
            is_client=True,
            alpn_protocols=H3_ALPN,
            verify_mode=ssl.CERT_NONE,
            secrets_log_file=keylog_file,
        )
        async with connect(
            "127.0.0.1",
            tap_port,
            configuration=cli_cfg,
            create_protocol=LiveH3Client,
        ) as client:
            h1, b1 = await client.get(b"/plain")
            assert h1.get(b":status") == b"200" and b1 == PLAIN_BODY, (h1, b1)
            h2, b2 = await client.get(b"/compressed")
            assert h2.get(b":status") == b"200" and b2 == GZIP_BODY, (h2, b2)
            client.close()
            await asyncio.sleep(0.05)
        keylog_file.flush()

    tap_transport.close()
    server.close()

    qg.write_pcap(os.path.join(out_dir, "http3_live.pcap"), frames)
    with open(os.path.join(out_dir, "live_port.txt"), "w") as handle:
        handle.write(f"{tap_port}\n")
    with open(os.path.join(out_dir, "live_plain.expected"), "wb") as handle:
        handle.write(PLAIN_BODY)
    with open(os.path.join(out_dir, "live_gzip.expected"), "wb") as handle:
        handle.write(GZIP_BODY)
    with open(os.path.join(out_dir, "live_json.expected"), "wb") as handle:
        handle.write(JSON_BODY)


if __name__ == "__main__":
    asyncio.run(run_live(sys.argv[1]))
