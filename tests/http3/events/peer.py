"""Independent HTTP/3 EventSource peer for the two isolated loopbacks."""
import asyncio
import gzip

from aioquic.asyncio import QuicConnectionProtocol, serve
from aioquic.h3.connection import H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ProtocolNegotiated

FIRST = "retry: 150\nid: π\ndata: first\n\n".encode()
SECOND = b"id:\ndata: next\n\n"
# (path, expected credential, Last-Event-ID, new credential)
STEPS = [
    (b"/feed?q", None, None, b"again"),
    (b"/feed?q", None, "π".encode(), b"stop"),
    (b"/refuse", None, None, b"move"),
    (b"/decline", None, None, b"cancel"),
    (b"/page", None, None, b"start"),
    (b"/events", b"start", None, b"again"),
    (b"/events", b"again", "π".encode(), b"reset"),
    (b"/events", b"reset", None, b"stop"),
    (b"/omit", None, None, b"omit"),
    (b"/move", b"stop", None, b"move"),
    (b"/invalid", b"stop", None, b"invalid"),
    (b"/cancel", b"stop", None, b"cancel"),
    (b"/idle", b"stop", None, b"idle"),
    (b"/silent", b"stop", None, None),
]


class Peer(QuicConnectionProtocol):
    http = None

    def quic_event_received(self, event):
        if isinstance(event, ProtocolNegotiated):
            assert event.alpn_protocol == "h3"
            self.http = H3Connection(self._quic)
        if self.http:
            for message in self.http.handle_event(event):
                if isinstance(message, HeadersReceived):
                    assert message.stream_id == 0 and message.stream_ended
                    self.reply(message.headers)

    def reply(self, headers):
        fields = dict(headers)
        assert len(fields) == len(headers)
        path, cookie, cursor, updated = self.steps.pop(0)
        assert fields[b":path"] == path, (path, fields)
        assert fields[b":method"] == b"GET" and fields[b":scheme"] == b"https"
        assert fields[b":authority"] == b"fixture.test:35462"
        assert fields.get(b"cookie") == (b"token=" + cookie if cookie else None), fields
        assert fields.get(b"last-event-id") == cursor, fields
        assert b"origin" not in fields
        if path != b"/page":
            assert fields[b"accept"] == b"text/event-stream"
            assert fields[b"cache-control"] == b"no-cache"
            assert b"gzip" in fields[b"accept-encoding"]
        print(self.host, path.decode(), flush=True)
        if path == b"/silent":
            return
        response = [(b"set-cookie", b"token=" + updated + b"; Secure; HttpOnly; Path=/")]
        if updated in (b"stop", b"omit"):
            self.http.send_headers(0, [(b":status", b"204"), *response], end_stream=True)
        elif path in (b"/move", b"/refuse"):
            self.http.send_headers(0, [(b":status", b"307"), (b"location", b"/never"), *response], end_stream=True)
        else:
            media = b"text/html" if path == b"/page" else b"text/event-stream"
            body = b"Page" if path == b"/page" else FIRST
            if updated == b"again":
                response.append((b"content-encoding", b"gzip"))
                body = gzip.compress(FIRST)
            elif updated == b"reset":
                body = SECOND
            elif path == b"/invalid":
                response.append((b"content-type", b"text/event-stream"))
            elif path in (b"/cancel", b"/decline"):
                body += SECOND
            self.http.send_headers(0, [(b":status", b"200"), (b"content-type", media), *response])
            self.http.send_data(0, body[:2], end_stream=False)
            self.http.send_data(0, body[2:], end_stream=path != b"/idle")
        self.transmit()


async def main():
    config = QuicConfiguration(is_client=False, alpn_protocols=["h3"])
    config.load_cert_chain("cert.pem", "key.pem")
    for host in ("127.0.0.1", "::1"):
        factory = type("Loopback", (Peer,), {"steps": STEPS.copy(), "host": host})
        await serve(host, 35462, configuration=config, create_protocol=factory)
    print("ready", flush=True)
    await asyncio.Future()


asyncio.run(main())
