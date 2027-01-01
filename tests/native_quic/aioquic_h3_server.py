#!/usr/bin/env python3
"""Minimal independent local-loopback aioquic HTTP/3 server for live UDP
interoperability verification of pure-Omega `clients/quic_native` (zero
libquiche, zero OpenSSL in the Omega client)."""

import asyncio
import os
import sys

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated, QuicEvent

RESPONSE_BODY = b"hello-from-aioquic-to-pure-omega-quic\n"


class H3InteropProtocol(QuicConnectionProtocol):
    def __init__(self, *args, on_close, do_key_update: bool = False, **kwargs):
        super().__init__(*args, **kwargs)
        self._http = None
        self._on_close = on_close
        self._do_key_update = do_key_update

    def quic_event_received(self, event: QuicEvent) -> None:
        if isinstance(event, ConnectionTerminated):
            self._on_close()
            return
        if self._http is None:
            self._http = H3Connection(self._quic)
        for h3_event in self._http.handle_event(event):
            if isinstance(h3_event, HeadersReceived):
                headers = dict(h3_event.headers)
                path = headers.get(b":path", b"")
                method = headers.get(b":method", b"")
                if method == b"GET" and path == b"/omega-h3":
                    self._http.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[
                            (b":status", b"200"),
                            (b"content-type", b"text/plain"),
                            (b"content-length", str(len(RESPONSE_BODY)).encode()),
                        ],
                    )
                    if self._do_key_update:
                        self.transmit()
                        self._quic.request_key_update()
                    self._http.send_data(
                        stream_id=h3_event.stream_id,
                        data=RESPONSE_BODY,
                        end_stream=True,
                    )
                else:
                    self._http.send_headers(
                        stream_id=h3_event.stream_id,
                        headers=[(b":status", b"404")],
                        end_stream=True,
                    )
                self.transmit()


async def run_server(
    cert_path: str,
    key_path: str,
    port_file: str,
    retry: bool,
    key_update: bool,
    v1_only: bool,
    allow_0rtt: bool,
) -> None:
    from aioquic.quic.packet import QuicProtocolVersion

    cfg = QuicConfiguration(
        is_client=False,
        alpn_protocols=H3_ALPN,
    )
    if v1_only:
        cfg.supported_versions = [QuicProtocolVersion.VERSION_1]
    cfg.load_cert_chain(cert_path, key_path)
    done_event = asyncio.Event()
    expected_closes = 2 if allow_0rtt else 1
    closes = 0
    tickets = {}

    def on_close() -> None:
        nonlocal closes
        closes += 1
        if closes >= expected_closes:
            done_event.set()

    def create_protocol(*args, **kwargs):
        return H3InteropProtocol(*args, on_close=on_close, do_key_update=key_update, **kwargs)

    def save_ticket(ticket) -> None:
        tickets[ticket.ticket] = ticket

    def fetch_ticket(ticket_id: bytes):
        return tickets.get(ticket_id)

    server = await serve(
        "127.0.0.1",
        0,
        configuration=cfg,
        create_protocol=create_protocol,
        retry=retry,
        session_ticket_handler=save_ticket if allow_0rtt else None,
        session_ticket_fetcher=fetch_ticket if allow_0rtt else None,
    )
    sock = server._transport.get_extra_info("socket")
    bound_port = sock.getsockname()[1]
    tmp_file = port_file + ".tmp"
    with open(tmp_file, "w", encoding="ascii") as handle:
        handle.write(f"{bound_port}\n")
    os.replace(tmp_file, port_file)

    try:
        await asyncio.wait_for(done_event.wait(), timeout=15.0)
    except asyncio.TimeoutError:
        pass
    finally:
        server.close()


def main() -> None:
    if len(sys.argv) < 4:
        sys.stderr.write("usage: aioquic_h3_server.py CERT_PEM KEY_PEM PORT_FILE [--retry] [--key-update] [--v1-only] [--0rtt]\n")
        sys.exit(2)
    flags = set(sys.argv[4:])
    asyncio.run(
        run_server(
            sys.argv[1],
            sys.argv[2],
            sys.argv[3],
            "--retry" in flags,
            "--key-update" in flags,
            "--v1-only" in flags,
            "--0rtt" in flags,
        )
    )


if __name__ == "__main__":
    main()
