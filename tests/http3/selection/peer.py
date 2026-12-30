"""Independent loopback HTTP/3 peer or silent UDP endpoint."""
import asyncio
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated


class Datagram(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        if len(data) >= 1200:
            print("initial", flush=True)
        if mode == "noise":
            self.transport.sendto(b"?", address)


class Origin(QuicConnectionProtocol):
    http = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            self.http = H3Connection(self._quic)
        if self.http:
            for request in self.http.handle_event(event):
                if isinstance(request, HeadersReceived):
                    headers = dict(request.headers)
                    print(headers[b":method"].decode(), headers[b":authority"].decode(),
                          headers[b":path"].decode(), headers.get(b"cookie", b"-").decode(), flush=True)
                    if mode != "stall":
                        asyncio.get_running_loop().call_later(0.55, self.respond, request.stream_id)

    def respond(self, stream):
        self.http.send_headers(stream, [(b":status", b"200"), (b"content-type", b"text/html"),
                                        (b"set-cookie", b"ignored=1; Secure")])
        self.http.send_data(stream, b"active", end_stream=True)
        self.transmit()


async def main():
    if mode in ("stall", "untrusted", "success"):
        config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
        config.load_cert_chain("leaf.pem", "leaf.key")
        await serve(peer, 35462, configuration=config, create_protocol=Origin)
    else:
        await asyncio.get_running_loop().create_datagram_endpoint(Datagram, local_addr=(peer, 35462))
    print("ready", flush=True)
    await asyncio.Future()


peer, mode = sys.argv[1:]
asyncio.run(main())
