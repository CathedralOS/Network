#!/usr/bin/env python3
"""Generate an RFC 9001 + RFC 9114 + RFC 9204 HTTP/3 over QUIC v1 capture
with Dynamic QPACK encoder streams, blocked->unblocked request HEADERS,
response HEADERS using relative dynamic references, DATA, SETTINGS, and GOAWAY
for differential verification against TShark."""

import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quic_decrypt_gen as qg


def h3_frame(ftype: int, payload: bytes) -> bytes:
    return qg.encode_varint(ftype) + qg.encode_varint(len(payload)) + payload


def encode_prefixed_int(value: int, prefix_bits: int, prefix_high: int) -> bytes:
    mask = (1 << prefix_bits) - 1
    if value < mask:
        return bytes([prefix_high | value])
    out = bytearray([prefix_high | mask])
    rem = value - mask
    while rem >= 128:
        out.append((rem & 0x7F) | 0x80)
        rem >>= 7
    out.append(rem)
    return bytes(out)


def encode_literal_str(data: bytes, prefix_bits: int, prefix_high: int) -> bytes:
    return encode_prefixed_int(len(data), prefix_bits, prefix_high) + data


def generate(out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    version, suite, aead_name, hash_name, key_len, hash_len = qg.SUITES["v1_aes128"]
    seed = hashlib.sha256(b"http3-dynamic-qpack-v1").digest()
    orig_dcid = seed[0:8]
    client_cid = seed[8:16]
    server_cid = seed[16:24]
    client_random = hashlib.sha256(b"cr:http3-dynamic-qpack-v1").digest()
    server_random = hashlib.sha256(b"sr:http3-dynamic-qpack-v1").digest()

    init_secret = qg.hkdf_extract("sha256", qg.V1_SALT, orig_dcid)
    c_init_sec = qg.hkdf_expand_label("sha256", init_secret, b"client in", 32)
    s_init_sec = qg.hkdf_expand_label("sha256", init_secret, b"server in", 32)
    ci_key, ci_iv, ci_hp = qg.derive_quic_keys(version, "aes128", "sha256", 16, c_init_sec)
    si_key, si_iv, si_hp = qg.derive_quic_keys(version, "aes128", "sha256", 16, s_init_sec)

    c_hs_sec = hashlib.sha256(b"chs:http3").digest()[:hash_len]
    s_hs_sec = hashlib.sha256(b"shs:http3").digest()[:hash_len]
    c_app_sec = hashlib.sha256(b"capp:http3").digest()[:hash_len]
    s_app_sec = hashlib.sha256(b"sapp:http3").digest()[:hash_len]

    ch_key, ch_iv, ch_hp = qg.derive_quic_keys(version, aead_name, hash_name, key_len, c_hs_sec)
    sh_key, sh_iv, sh_hp = qg.derive_quic_keys(version, aead_name, hash_name, key_len, s_hs_sec)
    ca_key, ca_iv, ca_hp = qg.derive_quic_keys(version, aead_name, hash_name, key_len, c_app_sec)
    sa_key, sa_iv, sa_hp = qg.derive_quic_keys(version, aead_name, hash_name, key_len, s_app_sec)

    c_ip = bytes([192, 0, 2, 10])
    s_ip = bytes([192, 0, 2, 20])
    c_port, s_port = 55443, 4433

    frames: list[bytes] = []

    # 1. Client Initial (ALPN = h3)
    ch = qg.build_client_hello(client_random, suite, b"h3.example.test", b"h3")
    c_init_pay = qg.crypto_frame(0, ch)
    if len(c_init_pay) < 1150:
        c_init_pay += b"\x00" * (1150 - len(c_init_pay))
    p1 = qg.protect_long_packet(version, "initial", orig_dcid, client_cid, 0, 2, c_init_pay, "aes128", ci_key, ci_iv, ci_hp)
    frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p1))

    # 2. Server Initial + Handshake (ALPN = h3)
    sh = qg.build_server_hello(server_random, suite)
    p2_init = qg.protect_long_packet(version, "initial", client_cid, server_cid, 0, 2, qg.ack_frame(0) + qg.crypto_frame(0, sh), "aes128", si_key, si_iv, si_hp)
    ee = qg.build_encrypted_extensions(b"h3")
    fin_msg = qg.build_finished(hash_len)
    p2_hs = qg.protect_long_packet(version, "handshake", client_cid, server_cid, 0, 2, qg.crypto_frame(0, ee + fin_msg), aead_name, sh_key, sh_iv, sh_hp)
    frames.append(qg.wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, p2_init + p2_hs))

    # 3. Client Initial ACK + Handshake Finished
    p3_init = qg.protect_long_packet(version, "initial", server_cid, client_cid, 1, 2, qg.ack_frame(0) + b"\x00" * 16, "aes128", ci_key, ci_iv, ci_hp)
    p3_hs = qg.protect_long_packet(version, "handshake", server_cid, client_cid, 0, 2, qg.ack_frame(0) + qg.crypto_frame(0, qg.build_finished(hash_len)), aead_name, ch_key, ch_iv, ch_hp)
    frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p3_init + p3_hs))

    # 4. Server 1-RTT PN 0: HANDSHAKE_DONE + Control SETTINGS + QPACK Encoder stream inserts
    # SETTINGS: QPACK_MAX_TABLE_CAPACITY (1) = 4096, QPACK_BLOCKED_STREAMS (7) = 16
    settings_payload = qg.encode_varint(1) + qg.encode_varint(4096) + qg.encode_varint(7) + qg.encode_varint(16)
    srv_ctrl_bytes = b"\x00" + h3_frame(4, settings_payload)
    # Server QPACK encoder stream (type 0x02):
    # - Set Capacity 1024
    # - Insert Static Name Ref 92 ("server") = "omega-h3" (abs 0)
    # - Insert Literal Name "x-trace-id" = "trace-42" (abs 1)
    srv_enc_inst = (
        encode_prefixed_int(1024, 5, 0x20)
        + encode_prefixed_int(92, 6, 0xC0)
        + encode_literal_str(b"omega-h3", 7, 0x00)
        + encode_literal_str(b"x-trace-id", 5, 0x40)
        + encode_literal_str(b"trace-42", 7, 0x00)
    )
    srv_enc_bytes = b"\x02" + srv_enc_inst
    p4_pay = b"\x1e" + qg.stream_frame(3, 0, srv_ctrl_bytes, False) + qg.stream_frame(7, 0, srv_enc_bytes, False)
    p4 = qg.protect_short_packet(client_cid, 0, 2, 0, p4_pay, aead_name, sa_key, sa_iv, sa_hp)
    frames.append(qg.wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, p4))

    # 5. Client 1-RTT PN 0: Control SETTINGS + Request stream 0 (HEADERS blocked on RIC=2 + DATA + FIN)
    cli_ctrl_bytes = b"\x00" + h3_frame(4, settings_payload)
    # Request HEADERS section: RIC=2 (EncodedRIC=3 since MaxEntries=4096/32=128), Sign=1 DeltaBase=1 -> Base=0:
    # - Static :method GET (17 -> 0xd1)
    # - Static :scheme https (23 -> 0xd7)
    # - Post-base indexed 0 (0x10 -> abs 0: :authority h3.example.test)
    # - Post-base indexed 1 (0x11 -> abs 1: :path /api/v3/items)
    # - Literal name "x-req" = "alpha"
    req_hdr_section = (
        bytes([0x03, 0x81, 0xD1, 0xD7, 0x10, 0x11])
        + encode_literal_str(b"x-req", 3, 0x20)
        + encode_literal_str(b"alpha", 7, 0x00)
    )
    req_stream_bytes = h3_frame(1, req_hdr_section) + h3_frame(0, b"hello-h3")
    p5_pay = qg.stream_frame(2, 0, cli_ctrl_bytes, False) + qg.stream_frame(0, 0, req_stream_bytes, True)
    p5 = qg.protect_short_packet(server_cid, 0, 2, 0, p5_pay, aead_name, ca_key, ca_iv, ca_hp)
    frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p5))

    # 6. Client 1-RTT PN 1: Client QPACK Encoder stream (unblocks stream 0!)
    # - Set Capacity 512
    # - Insert Static 0 (:authority) = "h3.example.test" (abs 0)
    # - Insert Static 1 (:path) = "/api/v3/items" (abs 1)
    cli_enc_inst = (
        encode_prefixed_int(512, 5, 0x20)
        + encode_prefixed_int(0, 6, 0xC0)
        + encode_literal_str(b"h3.example.test", 7, 0x00)
        + encode_prefixed_int(1, 6, 0xC0)
        + encode_literal_str(b"/api/v3/items", 7, 0x00)
    )
    cli_enc_bytes = b"\x02" + cli_enc_inst
    p6_pay = qg.stream_frame(6, 0, cli_enc_bytes, False)
    p6 = qg.protect_short_packet(server_cid, 1, 2, 0, p6_pay, aead_name, ca_key, ca_iv, ca_hp)
    frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p6))

    # 7. Client 1-RTT PN 2: Unblocked request stream 4 using the dynamic table already populated in packet 6
    # RIC=2 (EncodedRIC=3), Base=2 (Sign=0, DeltaBase=0 -> 0x00):
    # - Static :method POST (20 -> 0xd4)
    # - Static :scheme https (23 -> 0xd7)
    # - Relative dynamic indexed 1 -> Base-1-1 = abs 0 (:authority: h3.example.test) (0x81)
    # - Relative dynamic named 0 -> Base-1-0 = abs 1 (:path) with value "/v3/submit" (0x40 + "/v3/submit")
    req4_hdr_section = (
        bytes([0x03, 0x00, 0xD4, 0xD7, 0x81, 0x40])
        + encode_literal_str(b"/v3/submit", 7, 0x00)
    )
    req4_stream_bytes = h3_frame(1, req4_hdr_section) + h3_frame(0, b"post")
    p7_cli_pay = qg.stream_frame(4, 0, req4_stream_bytes, True)
    p7_cli = qg.protect_short_packet(server_cid, 2, 2, 0, p7_cli_pay, aead_name, ca_key, ca_iv, ca_hp)
    frames.append(qg.wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p7_cli))

    # 8. Server 1-RTT PN 1: Response stream 0 (HEADERS with relative dynamic refs + DATA + FIN) + Control GOAWAY(4)
    # Response HEADERS section: RIC=2 (EncodedRIC=3), Sign=0 DeltaBase=0 -> Base=2:
    # - Static :status 200 (25 -> 0xd9)
    # - Relative dynamic indexed 1 -> Base-1-1 = abs 0 ("server": "omega-h3") (0x81)
    # - Relative dynamic indexed 0 -> Base-1-0 = abs 1 ("x-trace-id": "trace-42") (0x80)
    # - Relative dynamic name ref 0 -> abs 1 ("x-trace-id") with value "trace-99" (0x40 + "trace-99")
    resp_hdr_section = (
        bytes([0x03, 0x00, 0xD9, 0x81, 0x80, 0x40])
        + encode_literal_str(b"trace-99", 7, 0x00)
    )
    resp_stream_bytes = h3_frame(1, resp_hdr_section) + h3_frame(0, b"ok-h3-body")
    goaway_bytes = h3_frame(7, qg.encode_varint(4))
    p8_pay = qg.stream_frame(0, 0, resp_stream_bytes, True) + qg.stream_frame(3, len(srv_ctrl_bytes), goaway_bytes, False)
    p8 = qg.protect_short_packet(client_cid, 1, 2, 0, p8_pay, aead_name, sa_key, sa_iv, sa_hp)
    frames.append(qg.wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, p8))

    pcap_path = os.path.join(out_dir, "http3_dynamic.pcap")
    keylog_path = os.path.join(out_dir, "http3_dynamic.keylog")
    qg.write_pcap(pcap_path, frames)
    cr_hex = client_random.hex()
    with open(keylog_path, "w") as handle:
        handle.write(f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n")
        handle.write(f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n")
        handle.write(f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app_sec.hex()}\n")
        handle.write(f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app_sec.hex()}\n")


if __name__ == "__main__":
    generate(sys.argv[1])
