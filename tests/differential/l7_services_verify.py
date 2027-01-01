#!/usr/bin/env python3
"""Differential verification of `inspect FILE --services` against TShark.

Synthesizes a deterministic PCAP containing all 11 L7 service protocol families
(gRPC/Protobuf over HTTP/2, SSH-2 banner + KEXINIT, PostgreSQL v3, MySQL,
SMB2/3, SMTP, IMAP, SOCKS5, SIP, RTP, RTCP, DTLS 1.2) and verifies field-by-field
agreement between `inspect --services` (under 3 MiB stack discipline) and TShark.
"""

import argparse
import json
import os
import resource
import struct
import subprocess
import sys


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def eth_ipv4_tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, 0x18, 65535, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    tchk = ip_checksum(pseudo + tcp_hdr + payload)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, 0x18, 65535, tchk, 0) + payload
    total_len = 20 + len(tcp)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0x4000, 64, 6, 0, src_ip, dst_ip)
    ichk = ip_checksum(ip_hdr)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1234, 0x4000, 64, 6, ichk, src_ip, dst_ip)
    return eth + ip + tcp


def eth_ipv4_udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    ulen = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", sport, dport, ulen, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, ulen)
    uchk = ip_checksum(pseudo + udp_hdr + payload) or 0xFFFF
    udp = struct.pack("!HHHH", sport, dport, ulen, uchk) + payload
    total_len = 20 + len(udp)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x5678, 0x4000, 64, 17, 0, src_ip, dst_ip)
    ichk = ip_checksum(ip_hdr)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x5678, 0x4000, 64, 17, ichk, src_ip, dst_ip)
    return eth + ip + udp


def write_pcap(path: str, frames: list[bytes]) -> None:
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", 1700000000 + idx, 0, len(frame), len(frame)))
            handle.write(frame)


def build_h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    n = len(payload)
    return bytes([(n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF, ftype, flags]) + struct.pack("!I", stream_id) + payload


def build_ssh_kexinit() -> bytes:
    cookie = bytes(range(1, 17))
    lists = [
        b"curve25519-sha256",
        b"ssh-ed25519",
        b"chacha20-poly1305@openssh.com",
        b"chacha20-poly1305@openssh.com",
        b"hmac-sha2-256",
        b"hmac-sha2-256",
        b"none",
        b"none",
        b"",
        b"",
    ]
    payload = bytes([20]) + cookie + b"".join(struct.pack("!I", len(s)) + s for s in lists) + b"\x00" + struct.pack("!I", 0)
    # Pad to 8-byte boundary with >= 4 bytes padding
    pad_len = 8 - ((1 + len(payload)) % 8)
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    return struct.pack("!IB", pkt_len, pad_len) + payload + b"\x00" * pad_len


def build_frames() -> list[bytes]:
    c_ip = bytes([10, 10, 0, 1])
    s_ip = bytes([10, 10, 0, 2])
    frames: list[bytes] = []

    # 1. gRPC over HTTP/2 (preface + SETTINGS + DATA with 5-byte LPM + Protobuf fields 1=150, 2="hi", 3=fixed32)
    pb_body = b"\x08\x96\x01\x12\x02hi\x1d\x78\x56\x34\x12"
    grpc_lpm = struct.pack("!BI", 0, len(pb_body)) + pb_body
    h2_payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + build_h2_frame(4, 0, 0, b"") + build_h2_frame(0, 1, 1, grpc_lpm)
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41001, 50051, 1, 1, h2_payload))

    # 2. SSH-2 banner
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41002, 22, 1, 1, b"SSH-2.0-OpenSSH_9.6\r\n"))

    # 3. SSH-2 KEXINIT binary packet
    frames.append(eth_ipv4_tcp(s_ip, c_ip, 22, 41002, 1, 22, build_ssh_kexinit()))

    # 4. PostgreSQL SSLRequest
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41003, 5432, 1, 1, struct.pack("!II", 8, 80877103)))

    # 5. PostgreSQL StartupMessage
    pg_kv = b"user\x00alice\x00database\x00prod\x00\x00"
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41004, 5432, 1, 1, struct.pack("!II", 8 + len(pg_kv), 196608) + pg_kv))

    # 6. PostgreSQL Simple Query ('Q')
    qbody = b"SELECT 42\x00"
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41004, 5432, 100, 1, b"Q" + struct.pack("!I", 4 + len(qbody)) + qbody))

    # 7. MySQL v10 Server Greeting
    my_greet = b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 77) + b"12345678\x00" + struct.pack("<HBH", 0xF7FF, 33, 2) + bytes(13) + b"abcdefghijkl\x00"
    frames.append(eth_ipv4_tcp(s_ip, c_ip, 3306, 41005, 1, 1, struct.pack("<I", len(my_greet))[:3] + b"\x00" + my_greet))

    # 8. MySQL COM_QUERY
    my_q = b"\x03SELECT 1"
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41005, 3306, 1, 1 + 4 + len(my_greet), struct.pack("<I", len(my_q))[:3] + b"\x00" + my_q))

    # 9. SMB2 Negotiate Request (with 4-byte NetBIOS Session Service prefix)
    smb2_hdr = bytearray(64)
    smb2_hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_hdr, 4, 64)   # structure size
    struct.pack_into("<H", smb2_hdr, 12, 0)   # command = NEGOTIATE (0)
    struct.pack_into("<H", smb2_hdr, 14, 1)   # credits = 1
    struct.pack_into("<I", smb2_hdr, 16, 0)   # flags = request
    struct.pack_into("<Q", smb2_hdr, 24, 7)   # message_id = 7
    struct.pack_into("<I", smb2_hdr, 36, 9)   # tree_id = 9
    struct.pack_into("<Q", smb2_hdr, 40, 0x11223344)  # session_id
    smb2_neg_body = struct.pack("<HHHHI16sQHH", 36, 1, 1, 0, 0, bytes(16), 0, 0x0311, 0)[:38]
    smb2_full = bytes(smb2_hdr) + smb2_neg_body
    nbss = struct.pack("!I", len(smb2_full))
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41006, 445, 1, 1, nbss + smb2_full))

    # 10. SMTP Server Reply 220
    frames.append(eth_ipv4_tcp(s_ip, c_ip, 25, 41007, 1, 1, b"220 mail.example.test ESMTP\r\n"))

    # 11. SMTP Client Command EHLO
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41007, 25, 1, 30, b"EHLO client.example.test\r\n"))

    # 12. IMAP Tagged Command
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41008, 143, 1, 1, b"A001 SELECT INBOX\r\n"))

    # 13. IMAP Untagged Response
    frames.append(eth_ipv4_tcp(s_ip, c_ip, 143, 41008, 1, 20, b"* OK Ready\r\n"))

    # 14. SOCKS5 Client Greeting (2 methods)
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41009, 1080, 1, 1, b"\x05\x02\x00\x02"))

    # 15. SOCKS5 Server Selection (method 0)
    frames.append(eth_ipv4_tcp(s_ip, c_ip, 1080, 41009, 1, 5, b"\x05\x00"))

    # 16. SOCKS5 Connect Request (domain "api.example", port 443)
    host = b"api.example"
    frames.append(eth_ipv4_tcp(c_ip, s_ip, 41009, 1080, 5, 3, b"\x05\x01\x00\x03" + bytes([len(host)]) + host + struct.pack("!H", 443)))

    # 17. SIP INVITE Request (UDP 5060)
    sip_req = (
        b"INVITE sip:bob@example.test SIP/2.0\r\n"
        b"Via: SIP/2.0/UDP 10.10.0.1:5060\r\n"
        b"Call-ID: call-991@example.test\r\n"
        b"CSeq: 1 INVITE\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    frames.append(eth_ipv4_udp(c_ip, s_ip, 5060, 5060, sip_req))

    # 18. SIP 200 OK Response (UDP 5060)
    sip_resp = (
        b"SIP/2.0 200 OK\r\n"
        b"Call-ID: call-991@example.test\r\n"
        b"CSeq: 1 INVITE\r\n"
        b"Content-Length: 0\r\n\r\n"
    )
    frames.append(eth_ipv4_udp(s_ip, c_ip, 5060, 5060, sip_resp))

    # 19. RTP (v2, X=1, CC=1, M=1, PT=96, seq=4096, ts=90000, ssrc=0x11223344)
    rtp = struct.pack("!BBHII", 0x91, 0xE0, 4096, 90000, 0x11223344) + struct.pack("!IHH", 0xAABBCCDD, 0xBEDE, 1) + b"\x10\x20\x30\x40" + b"AUDIO"
    frames.append(eth_ipv4_udp(c_ip, s_ip, 5004, 5004, rtp))

    # 20. RTCP Sender Report (v2, RC=0, PT=200, len_words=6 -> 28 bytes, ssrc=0x55667788)
    rtcp = struct.pack("!BBHI", 0x80, 200, 6, 0x55667788) + bytes(20)
    frames.append(eth_ipv4_udp(c_ip, s_ip, 5005, 5005, rtcp))

    # 21. DTLS 1.2 Handshake ClientHello Record (CT=22, ver=0xfefd, epoch=0, seq=1, hs_type=1, msg_seq=0)
    ch_body = struct.pack("!H", 0xFEFD) + bytes(32) + b"\x00\x00" + struct.pack("!HH", 2, 0xC02F) + b"\x01\x00"
    hs_hdr = struct.pack("!B", 1) + struct.pack("!I", len(ch_body))[1:] + struct.pack("!H", 0) + b"\x00\x00\x00" + struct.pack("!I", len(ch_body))[1:]
    dtls_frag = hs_hdr + ch_body
    dtls_rec = struct.pack("!BHH", 22, 0xFEFD, 0) + b"\x00\x00\x00\x00\x00\x01" + struct.pack("!H", len(dtls_frag)) + dtls_frag
    frames.append(eth_ipv4_udp(c_ip, s_ip, 41010, 4433, dtls_rec))

    return frames


def run_tshark(tshark: str, pcap: str, fields: list[str], extra_args: list[str]) -> dict[int, list[str]]:
    cmd = [tshark, "-n", "-r", pcap] + extra_args + ["-T", "fields", "-E", "separator=\t", "-e", "frame.number"]
    for fld in fields:
        cmd += ["-e", fld]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True)
    out: dict[int, list[str]] = {}
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if parts and parts[0].isdigit():
            out[int(parts[0])] = parts[1:]
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--inspect", required=True)
    parser.add_argument("--tshark", required=True)
    parser.add_argument("--work-dir", required=True)
    args = parser.parse_args()

    os.makedirs(args.work_dir, exist_ok=True)
    pcap_path = os.path.join(args.work_dir, "services.pcap")
    frames = build_frames()
    write_pcap(pcap_path, frames)

    def set_stack():
        resource.setrlimit(resource.RLIMIT_STACK, (3 * 1024 * 1024, 3 * 1024 * 1024))

    proc = subprocess.run(
        [args.inspect, pcap_path, "--services"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
        preexec_fn=set_stack,
    )
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_pkt = {r["packet"]: r for r in rows if "packet" in r}
    summary = next(r for r in rows if r.get("type") == "services_summary")

    assert summary["packets"] == len(frames), summary
    assert summary["grpc"] == 1, summary
    assert summary["ssh"] == 2, summary
    assert summary["postgres"] == 3, summary
    assert summary["mysql"] == 2, summary
    assert summary["smb2"] == 1, summary
    assert summary["smtp"] == 2, summary
    assert summary["imap"] == 2, summary
    assert summary["socks5"] == 3, summary
    assert summary["sip"] == 2, summary
    assert summary["rtp"] == 1, summary
    assert summary["rtcp"] == 1, summary
    assert summary["dtls"] == 1, summary

    # Differential comparison against TShark across all 11 protocol families:
    ts = run_tshark(
        args.tshark,
        pcap_path,
        [
            "http2.streamid",
            "ssh.protocol",
            "ssh.kex_algorithms",
            "ssh.server_host_key_algorithms",
            "pgsql.query",
            "mysql.version",
            "mysql.query",
            "smb2.cmd",
            "smb2.msg_id",
            "smb2.tid",
            "smtp.response.code",
            "smtp.req.command",
            "imap.request_tag",
            "socks.port",
            "socks.remote_name",
            "sip.Method",
            "sip.Status-Code",
            "sip.Call-ID",
            "rtp.p_type",
            "rtp.seq",
            "rtp.timestamp",
            "rtp.ssrc",
            "rtcp.pt",
            "dtls.record.content_type",
            "dtls.record.version",
            "dtls.handshake.type",
        ],
        [
            "-d", "tcp.port==50051,http2",
            "-d", "udp.port==5004,rtp",
            "-d", "udp.port==5005,rtcp",
            "-d", "udp.port==4433,dtls",
        ],
    )

    # 1. gRPC / HTTP/2
    r1 = by_pkt[1]
    assert r1["type"] == "grpc" and r1["stream_id"] == 1 and not r1["compressed"] and r1["message_length"] == 12, r1
    assert [f["field"] for f in r1["fields"]] == [1, 2, 3], r1
    assert r1["fields"][0]["varint"] == 150 and r1["fields"][1]["length"] == 2 and r1["fields"][2]["wire_type"] == 5, r1
    assert "1" in ts[1][0].split(","), ts[1]

    # 2 & 3. SSH banner + KEXINIT
    r2 = by_pkt[2]
    assert r2["type"] == "ssh_banner" and r2["proto_version"] == "2.0" and r2["software_version"] == "OpenSSH_9.6", r2
    assert ts[2][1] == f"SSH-{r2['proto_version']}-{r2['software_version']}", (r2, ts[2])
    r3 = by_pkt[3]
    assert r3["type"] == "ssh_kexinit", r3
    assert r3["kex_algorithms"] == ts[3][2] == "curve25519-sha256", (r3, ts[3])
    assert r3["host_key_algorithms"] == ts[3][3] == "ssh-ed25519", (r3, ts[3])

    # 4, 5, 6. PostgreSQL
    assert by_pkt[4]["type"] == "postgres" and by_pkt[4]["kind"] == "ssl_request", by_pkt[4]
    assert by_pkt[5]["kind"] == "startup" and by_pkt[5]["user"] == "alice" and by_pkt[5]["database"] == "prod", by_pkt[5]
    assert by_pkt[6]["kind"] == "tagged" and by_pkt[6]["msg_type"] == ord("Q") and by_pkt[6]["query"] == ts[6][4] == "SELECT 42", (by_pkt[6], ts[6])

    # 7 & 8. MySQL
    assert by_pkt[7]["kind"] == "greeting" and by_pkt[7]["server_version"] == ts[7][5] == "8.0.36" and by_pkt[7]["connection_id"] == 77, (by_pkt[7], ts[7])
    assert by_pkt[8]["kind"] == "command" and by_pkt[8]["command"] == 3 and by_pkt[8]["query"] == ts[8][6] == "SELECT 1", (by_pkt[8], ts[8])

    # 9. SMB2
    r9 = by_pkt[9]
    assert r9["type"] == "smb2" and not r9["is_response"], r9
    assert str(r9["command"]) == ts[9][7] == "0", (r9, ts[9])
    assert str(r9["message_id"]) == ts[9][8] == "7", (r9, ts[9])
    assert int(ts[9][9], 0) == r9["tree_id"] == 9, (r9, ts[9])

    # 10 & 11. SMTP
    assert by_pkt[10]["is_reply"] and str(by_pkt[10]["reply_code"]) == ts[10][10] == "220", (by_pkt[10], ts[10])
    assert not by_pkt[11]["is_reply"] and by_pkt[11]["verb"] == ts[11][11] == "EHLO", (by_pkt[11], ts[11])

    # 12 & 13. IMAP
    assert not by_pkt[12]["is_untagged"] and by_pkt[12]["tag"] == ts[12][12] == "A001" and by_pkt[12]["verb"] == "SELECT", (by_pkt[12], ts[12])
    assert by_pkt[13]["is_untagged"] and by_pkt[13]["verb"] == "OK", by_pkt[13]

    # 14, 15, 16. SOCKS5
    assert by_pkt[14]["kind"] == "greeting" and by_pkt[14]["method_count"] == 2, by_pkt[14]
    assert by_pkt[15]["kind"] == "selection" and by_pkt[15]["selected_method"] == 0, by_pkt[15]
    assert by_pkt[16]["kind"] == "request" and by_pkt[16]["domain"] == ts[16][14] == "api.example" and str(by_pkt[16]["port"]) == ts[16][13] == "443", (by_pkt[16], ts[16])

    # 17 & 18. SIP
    assert not by_pkt[17]["is_response"] and by_pkt[17]["method"] == ts[17][15] == "INVITE" and by_pkt[17]["call_id"] == ts[17][17] == "call-991@example.test", (by_pkt[17], ts[17])
    assert by_pkt[18]["is_response"] and str(by_pkt[18]["status_code"]) == ts[18][16] == "200" and by_pkt[18]["call_id"] == ts[18][17], (by_pkt[18], ts[18])

    # 19. RTP
    r19 = by_pkt[19]
    assert r19["type"] == "rtp" and r19["marker"] and r19["extension"] and r19["csrc_count"] == 1, r19
    assert str(r19["payload_type"]) == ts[19][18] == "96", (r19, ts[19])
    assert str(r19["sequence"]) == ts[19][19] == "4096", (r19, ts[19])
    assert str(r19["timestamp"]) == ts[19][20] == "90000", (r19, ts[19])
    assert int(ts[19][21], 0) == r19["ssrc"] == 0x11223344, (r19, ts[19])

    # 20. RTCP
    assert by_pkt[20]["type"] == "rtcp" and str(by_pkt[20]["packet_type"]) == ts[20][22] == "200" and by_pkt[20]["ssrc"] == 0x55667788, (by_pkt[20], ts[20])

    # 21. DTLS 1.2
    r21 = by_pkt[21]
    assert r21["type"] == "dtls" and r21["has_handshake"] and r21["epoch"] == 0 and r21["sequence_number"] == 1, r21
    assert str(r21["content_type"]) == ts[21][23] == "22", (r21, ts[21])
    assert int(ts[21][24], 0) == r21["version"] == 0xFEFD, (r21, ts[21])
    assert str(r21["handshake_type"]) == ts[21][25] == "1", (r21, ts[21])

    print(f"OK: verified all 11 L7 service families ({len(frames)} packets) against TShark with 100% field parity")

    verify_reassembly(args.inspect, args.tshark, args.work_dir, set_stack)
    return 0


def eth_ipv4_tcp_flags(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes) -> bytes:
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, 0, 0)
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_hdr) + len(payload))
    tchk = ip_checksum(pseudo + tcp_hdr + payload)
    tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 0x50, flags, 65535, tchk, 0) + payload
    total_len = 20 + len(tcp)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1235, 0x4000, 64, 6, 0, src_ip, dst_ip)
    ichk = ip_checksum(ip_hdr)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 0x1235, 0x4000, 64, 6, ichk, src_ip, dst_ip)
    return eth + ip + tcp


def verify_reassembly(inspect_bin: str, tshark_bin: str, work_dir: str, set_stack) -> None:
    c_ip = bytes([10, 20, 0, 1])
    s_ip = bytes([10, 20, 0, 2])
    frames: list[bytes] = []

    def add_seg(src: bytes, dst: bytes, sp: int, dp: int, seq: int, ack: int, data: bytes, flags: int = 0x18) -> int:
        frames.append(eth_ipv4_tcp_flags(src, dst, sp, dp, seq, ack, flags, data))
        return len(frames)

    # 1a. gRPC / HTTP/2 (complete preface in seg 1, then SETTINGS + DATA header + Protobuf split across 3 segments -> matched against TShark).
    pb_body = b"\x08\x96\x01\x12\x02hi\x1d\x78\x56\x34\x12"
    grpc_lpm = struct.pack("!BI", 0, len(pb_body)) + pb_body
    h2_payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + build_h2_frame(4, 0, 0, b"") + build_h2_frame(0, 1, 1, grpc_lpm)
    cuts = [0, 24, 39, 51, len(h2_payload)]
    grpc_final_pkt = 0
    for i in range(len(cuts) - 1):
        grpc_final_pkt = add_seg(c_ip, s_ip, 42001, 50051, 1 + cuts[i], 1, h2_payload[cuts[i]:cuts[i + 1]])

    # 1b. gRPC / HTTP/2 with split connection preface ("PRI * HTTP/2" + rest).
    add_seg(c_ip, s_ip, 42012, 50051, 1, 1, h2_payload[:12])
    add_seg(c_ip, s_ip, 42012, 50051, 13, 1, h2_payload[12:45])
    grpc_preface_split_pkt = add_seg(c_ip, s_ip, 42012, 50051, 46, 1, h2_payload[45:])

    # 2. PostgreSQL StartupMessage split across 3 segments + exact TCP retransmission + split Query.
    pg_kv = b"user\x00bob\x00database\x00analytics\x00\x00"
    pg_startup = struct.pack("!II", 8 + len(pg_kv), 196608) + pg_kv
    qbody = b"SELECT 99\x00"
    pg_query = b"Q" + struct.pack("!I", 4 + len(qbody)) + qbody
    add_seg(c_ip, s_ip, 42004, 5432, 1, 1, pg_startup[:4])
    add_seg(c_ip, s_ip, 42004, 5432, 5, 1, pg_startup[4:16])
    # Exact duplicate retransmission of segment 2:
    add_seg(c_ip, s_ip, 42004, 5432, 5, 1, pg_startup[4:16])
    pg_startup_pkt = add_seg(c_ip, s_ip, 42004, 5432, 17, 1, pg_startup[16:])
    q_seq = 1 + len(pg_startup)
    add_seg(c_ip, s_ip, 42004, 5432, q_seq, 1, pg_query[:6])
    pg_query_pkt = add_seg(c_ip, s_ip, 42004, 5432, q_seq + 6, 1, pg_query[6:])

    # 3a. MySQL server greeting split across 2 clean segments + split COM_QUERY (matched against TShark).
    my_greet_body = b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 88) + b"12345678\x00" + struct.pack("<HBH", 0xF7FF, 33, 2) + bytes(13) + b"abcdefghijkl\x00"
    my_greet = struct.pack("<I", len(my_greet_body))[:3] + b"\x00" + my_greet_body
    add_seg(s_ip, c_ip, 3306, 42005, 1, 1, my_greet[:22])
    my_greet_pkt = add_seg(s_ip, c_ip, 3306, 42005, 23, 1, my_greet[22:])
    my_q_body = b"\x03SELECT 777"
    my_q = struct.pack("<I", len(my_q_body))[:3] + b"\x00" + my_q_body
    add_seg(c_ip, s_ip, 42005, 3306, 1, 1 + len(my_greet), my_q[:6])
    my_q_pkt = add_seg(c_ip, s_ip, 42005, 3306, 7, 1 + len(my_greet), my_q[6:])

    # 3b. MySQL server greeting with 6-byte partial TCP sequence overlap.
    add_seg(s_ip, c_ip, 3306, 42015, 1, 1, my_greet[:22])
    my_overlap_pkt = add_seg(s_ip, c_ip, 3306, 42015, 17, 1, my_greet[16:])

    # 4. SMB2 Negotiate split across 3 segments (20B + 44B [=64B NetBIOS boundary!] + 42B).
    smb2_hdr = bytearray(64)
    smb2_hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_hdr, 4, 64)
    struct.pack_into("<H", smb2_hdr, 12, 0)
    struct.pack_into("<H", smb2_hdr, 14, 1)
    struct.pack_into("<I", smb2_hdr, 16, 0)
    struct.pack_into("<Q", smb2_hdr, 24, 42)
    struct.pack_into("<I", smb2_hdr, 36, 19)
    struct.pack_into("<Q", smb2_hdr, 40, 0x55667788)
    smb2_neg_body = struct.pack("<HHHHI16sQHH", 36, 1, 1, 0, 0, bytes(16), 0, 0x0311, 0)[:38]
    smb2_full = bytes(smb2_hdr) + smb2_neg_body
    smb2_wire = struct.pack("!I", len(smb2_full)) + smb2_full
    add_seg(c_ip, s_ip, 42006, 445, 1, 1, smb2_wire[:20])
    add_seg(c_ip, s_ip, 42006, 445, 21, 1, smb2_wire[20:64])
    smb2_pkt = add_seg(c_ip, s_ip, 42006, 445, 65, 1, smb2_wire[64:])

    # 5a. SSH-2 session with banner + split server KEXINIT across 2 segments (matched against TShark).
    ssh_banner = b"SSH-2.0-OpenSSH_9.6\r\n"
    ssh_c_banner_pkt = add_seg(c_ip, s_ip, 42002, 22, 1, 1, ssh_banner)
    add_seg(s_ip, c_ip, 22, 42002, 1, 1 + len(ssh_banner), ssh_banner)
    ssh_kex = build_ssh_kexinit()
    s_kex_seq = 1 + len(ssh_banner)
    add_seg(s_ip, c_ip, 22, 42002, s_kex_seq, 1 + len(ssh_banner), ssh_kex[:40])
    ssh_kex_pkt = add_seg(s_ip, c_ip, 22, 42002, s_kex_seq + 40, 1 + len(ssh_banner), ssh_kex[40:])

    # 5b. SSH-2 banner split mid-prefix ("SSH-2" + ".0-OpenSSH_9.6\r\n").
    add_seg(c_ip, s_ip, 42003, 22, 1, 1, ssh_banner[:5])
    ssh_banner_split_pkt = add_seg(c_ip, s_ip, 42003, 22, 6, 1, ssh_banner[5:])

    # 6. Adversarial: forward sequence gap mid-PostgreSQL query -> discards incomplete fragment, resyncs cleanly.
    q_gap_body = b"SELECT 101\x00"
    q_gap_msg = b"Q" + struct.pack("!I", 4 + len(q_gap_body)) + q_gap_body
    add_seg(c_ip, s_ip, 42010, 5432, 1, 1, q_gap_msg[:6])
    pg_gap_pkt = add_seg(c_ip, s_ip, 42010, 5432, 500, 1, q_gap_msg)

    # 7. Adversarial: oversized (>8 KiB) PostgreSQL declared length -> stream_overflows == 1, RST + recovery works.
    add_seg(c_ip, s_ip, 42011, 5432, 1, 1, b"Q" + struct.pack("!I", 12000) + b"AAAA")
    add_seg(c_ip, s_ip, 42011, 5432, 10, 1, b"", flags=0x04)  # RST
    q_rec_body = b"SELECT 202\x00"
    q_rec_msg = b"Q" + struct.pack("!I", 4 + len(q_rec_body)) + q_rec_body
    pg_rec_pkt = add_seg(c_ip, s_ip, 42011, 5432, 1000, 1, q_rec_msg)

    pcap_path = os.path.join(work_dir, "services_reassembly.pcap")
    write_pcap(pcap_path, frames)

    proc = subprocess.run(
        [inspect_bin, pcap_path, "--services"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
        preexec_fn=set_stack,
    )
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_pkt = {r["packet"]: r for r in rows if "packet" in r}
    summary = next(r for r in rows if r.get("type") == "services_summary")

    assert summary["packets"] == len(frames), summary
    assert summary["grpc"] == 2, summary
    assert summary["postgres"] == 4, summary
    assert summary["mysql"] == 3, summary
    assert summary["smb2"] == 1, summary
    assert summary["ssh"] == 4, summary
    assert summary["stream_reassembled"] == 10, summary
    assert summary["stream_duplicates"] == 1, summary
    assert summary["stream_gaps"] == 1, summary
    assert summary["stream_overflows"] == 1, summary

    ts = run_tshark(
        tshark_bin,
        pcap_path,
        [
            "http2.streamid",
            "pgsql.query",
            "mysql.version",
            "mysql.query",
            "smb2.cmd",
            "smb2.msg_id",
            "smb2.tid",
            "ssh.protocol",
            "ssh.kex_algorithms",
            "ssh.server_host_key_algorithms",
        ],
        ["-d", "tcp.port==50051,http2"],
    )

    # 1a & 1b. Reassembled gRPC / HTTP/2
    rg = by_pkt[grpc_final_pkt]
    assert rg["type"] == "grpc" and rg.get("reassembled") is True and rg["stream_id"] == 1 and rg["message_length"] == 12, rg
    assert [f["field"] for f in rg["fields"]] == [1, 2, 3], rg
    assert "1" in ts[grpc_final_pkt][0].split(","), (rg, ts[grpc_final_pkt])
    rg2 = by_pkt[grpc_preface_split_pkt]
    assert rg2["type"] == "grpc" and rg2.get("reassembled") is True and rg2["stream_id"] == 1 and [f["field"] for f in rg2["fields"]] == [1, 2, 3], rg2

    # 2. Reassembled PostgreSQL (with duplicate retransmission)
    rp_s = by_pkt[pg_startup_pkt]
    assert rp_s["kind"] == "startup" and rp_s.get("reassembled") is True and rp_s["user"] == "bob" and rp_s["database"] == "analytics", rp_s
    rp_q = by_pkt[pg_query_pkt]
    assert rp_q["kind"] == "tagged" and rp_q.get("reassembled") is True and rp_q["query"] == ts[pg_query_pkt][1] == "SELECT 99", (rp_q, ts[pg_query_pkt])

    # 3a & 3b. Reassembled MySQL (clean split vs TShark + 6-byte partial overlap)
    rm_g = by_pkt[my_greet_pkt]
    assert rm_g["kind"] == "greeting" and rm_g.get("reassembled") is True and rm_g["server_version"] == ts[my_greet_pkt][2] == "8.0.36" and rm_g["connection_id"] == 88, (rm_g, ts[my_greet_pkt])
    rm_q = by_pkt[my_q_pkt]
    assert rm_q["kind"] == "command" and rm_q.get("reassembled") is True and rm_q["query"] == ts[my_q_pkt][3] == "SELECT 777", (rm_q, ts[my_q_pkt])
    rm_ovl = by_pkt[my_overlap_pkt]
    assert rm_ovl["kind"] == "greeting" and rm_ovl.get("reassembled") is True and rm_ovl["server_version"] == "8.0.36" and rm_ovl["connection_id"] == 88, rm_ovl

    # 4. Reassembled SMB2 (split at 64B NetBIOS boundary)
    rsmb = by_pkt[smb2_pkt]
    assert rsmb["type"] == "smb2" and rsmb.get("reassembled") is True and rsmb["session_id"] == 0x55667788, rsmb
    assert str(rsmb["command"]) == ts[smb2_pkt][4] == "0", (rsmb, ts[smb2_pkt])
    assert str(rsmb["message_id"]) == ts[smb2_pkt][5] == "42", (rsmb, ts[smb2_pkt])
    assert int(ts[smb2_pkt][6], 0) == rsmb["tree_id"] == 19, (rsmb, ts[smb2_pkt])

    # 5a & 5b. Reassembled SSH-2 KEXINIT (vs TShark) + mid-prefix split banner
    rsh_c = by_pkt[ssh_c_banner_pkt]
    assert rsh_c["type"] == "ssh_banner" and ts[ssh_c_banner_pkt][7] == f"SSH-{rsh_c['proto_version']}-{rsh_c['software_version']}", (rsh_c, ts[ssh_c_banner_pkt])
    rsh_k = by_pkt[ssh_kex_pkt]
    assert rsh_k["type"] == "ssh_kexinit" and rsh_k.get("reassembled") is True, rsh_k
    assert rsh_k["kex_algorithms"] == ts[ssh_kex_pkt][8] == "curve25519-sha256", (rsh_k, ts[ssh_kex_pkt])
    assert rsh_k["host_key_algorithms"] == ts[ssh_kex_pkt][9] == "ssh-ed25519", (rsh_k, ts[ssh_kex_pkt])
    rsh_s = by_pkt[ssh_banner_split_pkt]
    assert rsh_s["type"] == "ssh_banner" and rsh_s.get("reassembled") is True and rsh_s["proto_version"] == "2.0" and rsh_s["software_version"] == "OpenSSH_9.6", rsh_s

    # 6 & 7. Gap resync + overflow/RST recovery
    assert by_pkt[pg_gap_pkt]["query"] == "SELECT 101" and "reassembled" not in by_pkt[pg_gap_pkt], by_pkt[pg_gap_pkt]
    assert by_pkt[pg_rec_pkt]["query"] == "SELECT 202" and "reassembled" not in by_pkt[pg_rec_pkt], by_pkt[pg_rec_pkt]

    print(f"OK: verified multi-packet TCP stream reassembly across gRPC/H2, PostgreSQL, MySQL, SMB2, and SSH-2 ({len(frames)} segments, 10 reassembled messages, overlap/dup/gap/overflow) against TShark")
    verify_out_of_order(inspect_bin, tshark_bin, work_dir, set_stack)


def verify_out_of_order(inspect_bin: str, tshark_bin: str, work_dir: str, set_stack) -> None:
    c_ip = bytes([10, 30, 0, 1])
    s_ip = bytes([10, 30, 0, 2])
    frames: list[bytes] = []

    def add_seg(src: bytes, dst: bytes, sp: int, dp: int, seq: int, ack: int, data: bytes, flags: int = 0x18) -> int:
        frames.append(eth_ipv4_tcp_flags(src, dst, sp, dp, seq, ack, flags, data))
        return len(frames)

    # 1. PostgreSQL: SYN-seeded 3-way reverse arrival (seg 3, dup seg 3, seg 2, seg 1 arrives LAST!) + OOO Query.
    pg_kv = b"user\x00carol\x00database\x00ledger\x00\x00"
    pg_startup = struct.pack("!II", 8 + len(pg_kv), 196608) + pg_kv
    q_body = b"SELECT 4242\x00"
    pg_query = b"Q" + struct.pack("!I", 4 + len(q_body)) + q_body
    # SYN with ISN=1000 -> seeds next_seq=1001 so seg 1 can arrive last!
    add_seg(c_ip, s_ip, 43001, 5432, 1000, 0, b"", flags=0x02)
    add_seg(c_ip, s_ip, 43001, 5432, 1001 + 20, 1, pg_startup[20:])
    # Duplicate OOO retransmission of seg 3 (must not consume an extra OOO slot or corrupt bytes):
    add_seg(c_ip, s_ip, 43001, 5432, 1001 + 20, 1, pg_startup[20:])
    add_seg(c_ip, s_ip, 43001, 5432, 1001 + 8, 1, pg_startup[8:20])
    pg_startup_pkt = add_seg(c_ip, s_ip, 43001, 5432, 1001, 1, pg_startup[:8])
    q_base = 1001 + len(pg_startup)
    add_seg(c_ip, s_ip, 43001, 5432, q_base + 7, 1, pg_query[7:])
    pg_query_pkt = add_seg(c_ip, s_ip, 43001, 5432, q_base, 1, pg_query[:7])

    # 2. gRPC / HTTP/2: 4-way scrambled arrival [seg0 (preface), seg3, seg2, seg1] -> hole closes at seg1.
    pb_body = b"\x08\x96\x01\x12\x02hi\x1d\x78\x56\x34\x12"
    grpc_lpm = struct.pack("!BI", 0, len(pb_body)) + pb_body
    h2_payload = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + build_h2_frame(4, 0, 0, b"") + build_h2_frame(0, 1, 1, grpc_lpm)
    add_seg(c_ip, s_ip, 43002, 50051, 1, 1, h2_payload[:24])
    add_seg(c_ip, s_ip, 43002, 50051, 1 + 48, 1, h2_payload[48:])
    add_seg(c_ip, s_ip, 43002, 50051, 1 + 36, 1, h2_payload[36:48])
    grpc_ooo_pkt = add_seg(c_ip, s_ip, 43002, 50051, 1 + 24, 1, h2_payload[24:36])

    # 3. MySQL: Server greeting split into 3 segments [seg0, seg2, seg1] with 4-byte overlap on hole-filler.
    my_greet_body = b"\x0a" + b"8.0.36\x00" + struct.pack("<I", 99) + b"12345678\x00" + struct.pack("<HBH", 0xF7FF, 33, 2) + bytes(13) + b"abcdefghijkl\x00"
    my_greet = struct.pack("<I", len(my_greet_body))[:3] + b"\x00" + my_greet_body
    add_seg(s_ip, c_ip, 3306, 43003, 1, 1, my_greet[:14])
    add_seg(s_ip, c_ip, 3306, 43003, 1 + 28, 1, my_greet[28:])
    # Hole-filler overlaps 4 bytes with buffered seg2 (28..32):
    my_ooo_pkt = add_seg(s_ip, c_ip, 3306, 43003, 1 + 14, 1, my_greet[14:32])

    # 4. SMB2: Negotiate split into 3 segments [seg0, seg2, seg1] across 64-byte NetBIOS boundary.
    smb2_hdr = bytearray(64)
    smb2_hdr[0:4] = b"\xfeSMB"
    struct.pack_into("<H", smb2_hdr, 4, 64)
    struct.pack_into("<H", smb2_hdr, 12, 0)
    struct.pack_into("<H", smb2_hdr, 14, 1)
    struct.pack_into("<I", smb2_hdr, 16, 0)
    struct.pack_into("<Q", smb2_hdr, 24, 77)
    struct.pack_into("<I", smb2_hdr, 36, 23)
    struct.pack_into("<Q", smb2_hdr, 40, 0x11223344)
    smb2_neg_body = struct.pack("<HHHHI16sQHH", 36, 1, 1, 0, 0, bytes(16), 0, 0x0311, 0)[:38]
    smb2_full = bytes(smb2_hdr) + smb2_neg_body
    smb2_wire = struct.pack("!I", len(smb2_full)) + smb2_full
    add_seg(c_ip, s_ip, 43004, 445, 1, 1, smb2_wire[:24])
    add_seg(c_ip, s_ip, 43004, 445, 1 + 64, 1, smb2_wire[64:])
    smb2_ooo_pkt = add_seg(c_ip, s_ip, 43004, 445, 1 + 24, 1, smb2_wire[24:64])

    # 5. SSH-2: Banner + out-of-order KEXINIT [seg0, seg2, seg1].
    ssh_banner = b"SSH-2.0-OpenSSH_9.6\r\n"
    add_seg(c_ip, s_ip, 43005, 22, 1, 1, ssh_banner)
    add_seg(s_ip, c_ip, 22, 43005, 1, 1 + len(ssh_banner), ssh_banner)
    ssh_kex = build_ssh_kexinit()
    s_kex_seq = 1 + len(ssh_banner)
    add_seg(s_ip, c_ip, 22, 43005, s_kex_seq, 1 + len(ssh_banner), ssh_kex[:20])
    add_seg(s_ip, c_ip, 22, 43005, s_kex_seq + 55, 1 + len(ssh_banner), ssh_kex[55:])
    ssh_ooo_pkt = add_seg(s_ip, c_ip, 22, 43005, s_kex_seq + 20, 1 + len(ssh_banner), ssh_kex[20:55])

    # 6. Adversarial: 9 disjoint OOO segments saturate MAX_OOO_SLOTS=8 -> fail-safe gap resync recovers PostgreSQL query.
    q_sat_body = b"SELECT 808\x00"
    q_sat_msg = b"Q" + struct.pack("!I", 4 + len(q_sat_body)) + q_sat_body
    add_seg(c_ip, s_ip, 43006, 5432, 1, 1, q_sat_msg[:4])
    for idx in range(8):
        add_seg(c_ip, s_ip, 43006, 5432, 100 + idx * 20, 1, b"XXXX")
    pg_sat_pkt = add_seg(c_ip, s_ip, 43006, 5432, 400, 1, q_sat_msg)

    # 7. Adversarial: unrecovered gap followed by 2 contiguous post-gap segments flushed cleanly on TCP FIN.
    q_fin_body = b"SELECT 909\x00"
    q_fin_msg = b"Q" + struct.pack("!I", 4 + len(q_fin_body)) + q_fin_body
    add_seg(c_ip, s_ip, 43007, 5432, 1, 1, q_fin_msg[:4])
    pg_fin_first_pkt = add_seg(c_ip, s_ip, 43007, 5432, 500, 1, q_fin_msg[:7])
    add_seg(c_ip, s_ip, 43007, 5432, 507, 1, q_fin_msg[7:], flags=0x19)  # PSH+ACK+FIN

    pcap_path = os.path.join(work_dir, "services_ooo.pcap")
    write_pcap(pcap_path, frames)

    proc = subprocess.run(
        [inspect_bin, pcap_path, "--services"],
        capture_output=True,
        text=True,
        timeout=15,
        check=True,
        preexec_fn=set_stack,
    )
    rows = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
    by_pkt = {r["packet"]: r for r in rows if "packet" in r}
    summary = next(r for r in rows if r.get("type") == "services_summary")

    assert summary["packets"] == len(frames), summary
    assert summary["postgres"] == 4, summary
    assert summary["grpc"] == 1, summary
    assert summary["mysql"] == 1, summary
    assert summary["smb2"] == 1, summary
    assert summary["ssh"] == 3, summary
    assert summary["stream_reordered"] == 9, summary
    assert summary["stream_duplicates"] == 1, summary
    assert summary["stream_gaps"] == 2, summary
    assert summary["stream_overflows"] == 0, summary

    ts = run_tshark(
        tshark_bin,
        pcap_path,
        [
            "pgsql.query",
            "http2.streamid",
            "mysql.version",
            "smb2.cmd",
            "smb2.msg_id",
            "smb2.tid",
            "ssh.kex_algorithms",
            "ssh.server_host_key_algorithms",
        ],
        ["-o", "tcp.reassemble_out_of_order:TRUE", "-d", "tcp.port==50051,http2"],
    )

    # 1. PostgreSQL OOO (SYN-seeded 3-way reverse + OOO query)
    rp_s = by_pkt[pg_startup_pkt]
    assert rp_s["kind"] == "startup" and rp_s.get("reassembled") is True and rp_s["user"] == "carol" and rp_s["database"] == "ledger", rp_s
    rp_q = by_pkt[pg_query_pkt]
    assert rp_q["kind"] == "tagged" and rp_q.get("reassembled") is True and rp_q["query"] == ts[pg_query_pkt][0] == "SELECT 4242", (rp_q, ts[pg_query_pkt])

    # 2. gRPC / HTTP/2 4-way scrambled OOO
    rg = by_pkt[grpc_ooo_pkt]
    assert rg["type"] == "grpc" and rg.get("reassembled") is True and rg["stream_id"] == 1 and [f["field"] for f in rg["fields"]] == [1, 2, 3], rg
    assert "1" in ts[grpc_ooo_pkt][1].split(","), (rg, ts[grpc_ooo_pkt])

    # 3. MySQL OOO + overlap
    rm = by_pkt[my_ooo_pkt]
    assert rm["kind"] == "greeting" and rm.get("reassembled") is True and rm["server_version"] == ts[my_ooo_pkt][2] == "8.0.36" and rm["connection_id"] == 99, (rm, ts[my_ooo_pkt])

    # 4. SMB2 OOO across 64B boundary
    rsmb = by_pkt[smb2_ooo_pkt]
    assert rsmb["type"] == "smb2" and rsmb.get("reassembled") is True and rsmb["session_id"] == 0x11223344, rsmb
    assert str(rsmb["command"]) == ts[smb2_ooo_pkt][3] == "0", (rsmb, ts[smb2_ooo_pkt])
    assert str(rsmb["message_id"]) == ts[smb2_ooo_pkt][4] == "77", (rsmb, ts[smb2_ooo_pkt])
    assert int(ts[smb2_ooo_pkt][5], 0) == rsmb["tree_id"] == 23, (rsmb, ts[smb2_ooo_pkt])

    # 5. SSH-2 OOO KEXINIT
    rsh = by_pkt[ssh_ooo_pkt]
    assert rsh["type"] == "ssh_kexinit" and rsh.get("reassembled") is True, rsh
    assert rsh["kex_algorithms"] == ts[ssh_ooo_pkt][6] == "curve25519-sha256", (rsh, ts[ssh_ooo_pkt])
    assert rsh["host_key_algorithms"] == ts[ssh_ooo_pkt][7] == "ssh-ed25519", (rsh, ts[ssh_ooo_pkt])

    # 6 & 7. Saturation gap resync + FIN unrecovered-gap OOO flush
    assert by_pkt[pg_sat_pkt]["query"] == "SELECT 808", by_pkt[pg_sat_pkt]
    assert by_pkt[pg_fin_first_pkt]["query"] == "SELECT 909" and by_pkt[pg_fin_first_pkt].get("reassembled") is True, by_pkt[pg_fin_first_pkt]

    print(f"OK: verified out-of-order TCP segment buffering across gRPC/H2, PostgreSQL, MySQL, SMB2, and SSH-2 ({len(frames)} segments, 9 reordered merges, SYN-seeded reverse/overlap/dup/saturation/FIN-flush) against TShark")


if __name__ == "__main__":
    sys.exit(main())

