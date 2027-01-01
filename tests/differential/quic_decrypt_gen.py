#!/usr/bin/env python3
"""Generate RFC 9000/9001/9369 QUIC v1 & v2 captures (Initial + Handshake + 1-RTT
with Key Phase 0 & 1) plus SSLKEYLOGFILE and tampered-ciphertext fixtures for
differential verification between inspect_decoded and TShark.
"""
import ctypes
import hashlib
import hmac
import os
import struct
import sys

V1 = 0x00000001
V2 = 0x6B3343CF
V1_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")
V2_SALT = bytes.fromhex("0dede3def700a6db819381be6e269dcbf9bd2ed9")

SUITES = {
    "v1_aes128": (V1, 0x1301, "aes128", "sha256", 16, 32),
    "v1_aes256": (V1, 0x1302, "aes256", "sha384", 32, 48),
    "v1_chacha": (V1, 0x1303, "chacha", "sha256", 32, 32),
    "v2_aes128": (V2, 0x1301, "aes128", "sha256", 16, 32),
}

# Load OpenSSL 3 libcrypto for AEAD encryption & header protection.
libcrypto = ctypes.CDLL("libcrypto.so.3")
libcrypto.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
libcrypto.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
for fn in (
    "EVP_aes_128_gcm",
    "EVP_aes_256_gcm",
    "EVP_chacha20_poly1305",
    "EVP_aes_128_ecb",
    "EVP_aes_256_ecb",
    "EVP_chacha20",
):
    getattr(libcrypto, fn).restype = ctypes.c_void_p

libcrypto.EVP_EncryptInit_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.c_char_p,
]
libcrypto.EVP_EncryptUpdate.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_int),
    ctypes.c_char_p,
    ctypes.c_int,
]
libcrypto.EVP_EncryptFinal_ex.argtypes = [
    ctypes.c_void_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_int),
]
libcrypto.EVP_CIPHER_CTX_ctrl.argtypes = [
    ctypes.c_void_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_char_p,
]
libcrypto.EVP_CIPHER_CTX_set_padding.argtypes = [ctypes.c_void_p, ctypes.c_int]

EVP_CTRL_AEAD_GET_TAG = 0x10


def aead_seal(aead_name: str, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    cipher = {
        "aes128": libcrypto.EVP_aes_128_gcm(),
        "aes256": libcrypto.EVP_aes_256_gcm(),
        "chacha": libcrypto.EVP_chacha20_poly1305(),
    }[aead_name]
    ctx = libcrypto.EVP_CIPHER_CTX_new()
    try:
        assert libcrypto.EVP_EncryptInit_ex(ctx, cipher, None, key, nonce) == 1
        out_len = ctypes.c_int(0)
        if aad:
            assert libcrypto.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        if plaintext:
            assert (
                libcrypto.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(out_len), plaintext, len(plaintext)) == 1
            )
            written = out_len.value
        else:
            written = 0
        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        assert libcrypto.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) == 1
        tag_buf = ctypes.create_string_buffer(16)
        assert libcrypto.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag_buf) == 1
        return ct_buf.raw[:written] + fin_buf.raw[: fin_len.value] + tag_buf.raw[:16]
    finally:
        libcrypto.EVP_CIPHER_CTX_free(ctx)


def hp_mask(aead_name: str, hp_key: bytes, sample: bytes) -> bytes:
    assert len(sample) == 16
    ctx = libcrypto.EVP_CIPHER_CTX_new()
    try:
        out_buf = ctypes.create_string_buffer(16)
        out_len = ctypes.c_int(0)
        if aead_name == "chacha":
            cipher = libcrypto.EVP_chacha20()
            assert libcrypto.EVP_EncryptInit_ex(ctx, cipher, None, hp_key, sample) == 1
            assert libcrypto.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), b"\x00" * 5, 5) == 1
        else:
            cipher = libcrypto.EVP_aes_128_ecb() if aead_name == "aes128" else libcrypto.EVP_aes_256_ecb()
            assert libcrypto.EVP_EncryptInit_ex(ctx, cipher, None, hp_key, b"\x00" * 16) == 1
            assert libcrypto.EVP_CIPHER_CTX_set_padding(ctx, 0) == 1
            assert libcrypto.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), sample, 16) == 1
        return out_buf.raw[:5]
    finally:
        libcrypto.EVP_CIPHER_CTX_free(ctx)


def hkdf_extract(hash_name: str, salt: bytes, ikm: bytes) -> bytes:
    digest = hashlib.sha256 if hash_name == "sha256" else hashlib.sha384
    return hmac.new(salt, ikm, digest).digest()


def hkdf_expand_label(hash_name: str, secret: bytes, label: bytes, length: int) -> bytes:
    digest = hashlib.sha256 if hash_name == "sha256" else hashlib.sha384
    full_label = b"tls13 " + label
    info = struct.pack("!HB", length, len(full_label)) + full_label + b"\x00"
    return hmac.new(secret, info + b"\x01", digest).digest()[:length]


def derive_quic_keys(version: int, aead_name: str, hash_name: str, key_len: int, secret: bytes):
    prefix = b"quicv2 " if version == V2 else b"quic "
    key = hkdf_expand_label(hash_name, secret, prefix + b"key", key_len)
    iv = hkdf_expand_label(hash_name, secret, prefix + b"iv", 12)
    hp = hkdf_expand_label(hash_name, secret, prefix + b"hp", key_len)
    return key, iv, hp


def rotate_quic_keys(version: int, aead_name: str, hash_name: str, key_len: int, secret: bytes, orig_hp: bytes):
    prefix = b"quicv2 " if version == V2 else b"quic "
    next_secret = hkdf_expand_label(hash_name, secret, prefix + b"ku", len(secret))
    key = hkdf_expand_label(hash_name, next_secret, prefix + b"key", key_len)
    iv = hkdf_expand_label(hash_name, next_secret, prefix + b"iv", 12)
    return key, iv, orig_hp, next_secret


def encode_varint(val: int) -> bytes:
    if val < 64:
        return bytes([val])
    if val < 16384:
        return struct.pack("!H", 0x4000 | val)
    if val < (1 << 30):
        return struct.pack("!I", 0x80000000 | val)
    return struct.pack("!Q", 0xC000000000000000 | val)


def xor_nonce(iv: bytes, pn: int) -> bytes:
    pn_bytes = b"\x00\x00\x00\x00" + struct.pack("!Q", pn)
    return bytes(a ^ b for a, b in zip(iv, pn_bytes))


V1_RETRY_KEY = bytes.fromhex("be0c690b9f66575a1d766b54e368c84e")
V1_RETRY_NONCE = bytes.fromhex("461599d35d632bf2239825bb")
V2_RETRY_KEY = bytes.fromhex("8fb4b01b56ac48e260fbcbcead7ccc92")
V2_RETRY_NONCE = bytes.fromhex("d86969bc2d7c6d9990efb04a")


def build_retry_packet(version: int, orig_dcid: bytes, dcid: bytes, scid: bytes, token: bytes) -> bytes:
    type_bits = 3 if version == V1 else 0
    first_byte = 0xC0 | (type_bits << 4)
    body = bytearray()
    body.append(first_byte)
    body.extend(struct.pack("!I", version))
    body.append(len(dcid))
    body.extend(dcid)
    body.append(len(scid))
    body.extend(scid)
    body.extend(token)
    pseudo = bytes([len(orig_dcid)]) + orig_dcid + bytes(body)
    key = V1_RETRY_KEY if version == V1 else V2_RETRY_KEY
    nonce = V1_RETRY_NONCE if version == V1 else V2_RETRY_NONCE
    tag = aead_seal("aes128", key, nonce, pseudo, b"")
    assert len(tag) == 16
    return bytes(body) + tag


def protect_long_packet(
    version: int,
    kind: str,  # "initial", "0rtt", or "handshake"
    dcid: bytes,
    scid: bytes,
    pn: int,
    pn_len: int,
    payload: bytes,
    aead_name: str,
    key: bytes,
    iv: bytes,
    hp_key: bytes,
    token: bytes = b"",
) -> bytes:
    # RFC 9000 §17.2 vs RFC 9369 §3.2 long packet type bits
    if version == V1:
        type_bits = {"initial": 0, "0rtt": 1, "handshake": 2}[kind]
    else:
        type_bits = {"initial": 1, "0rtt": 2, "handshake": 3}[kind]
    first_byte = 0xC0 | (type_bits << 4) | (pn_len - 1)
    header = bytearray()
    header.append(first_byte)
    header.extend(struct.pack("!I", version))
    header.append(len(dcid))
    header.extend(dcid)
    header.append(len(scid))
    header.extend(scid)
    if kind == "initial":
        header.extend(encode_varint(len(token)))
        header.extend(token)
    length_field = pn_len + len(payload) + 16
    header.extend(encode_varint(length_field))
    pn_offset = len(header)
    pn_bytes = pn.to_bytes(pn_len, "big")
    aad = bytes(header) + pn_bytes
    ct = aead_seal(aead_name, key, xor_nonce(iv, pn), aad, payload)
    pkt = bytearray(aad + ct)
    sample = bytes(pkt[pn_offset + 4 : pn_offset + 20])
    mask = hp_mask(aead_name, hp_key, sample)
    pkt[0] ^= mask[0] & 0x0F
    for idx in range(pn_len):
        pkt[pn_offset + idx] ^= mask[1 + idx]
    return bytes(pkt)


def protect_short_packet(
    dcid: bytes,
    pn: int,
    pn_len: int,
    key_phase: int,
    payload: bytes,
    aead_name: str,
    key: bytes,
    iv: bytes,
    hp_key: bytes,
) -> bytes:
    first_byte = 0x40 | ((key_phase & 1) << 2) | (pn_len - 1)
    pn_bytes = pn.to_bytes(pn_len, "big")
    aad = bytes([first_byte]) + dcid + pn_bytes
    pn_offset = 1 + len(dcid)
    ct = aead_seal(aead_name, key, xor_nonce(iv, pn), aad, payload)
    pkt = bytearray(aad + ct)
    sample = bytes(pkt[pn_offset + 4 : pn_offset + 20])
    mask = hp_mask(aead_name, hp_key, sample)
    pkt[0] ^= mask[0] & 0x1F
    for idx in range(pn_len):
        pkt[pn_offset + idx] ^= mask[1 + idx]
    return bytes(pkt)


def build_client_hello(client_random: bytes, cipher_suite: int, sni: bytes, alpn: bytes) -> bytes:
    # Extensions: SNI (0), supported_versions (43 -> 0x0304), ALPN (16), quic_transport_parameters (57)
    sni_entry = struct.pack("!BH", 0, len(sni)) + sni
    sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
    ext_sni = struct.pack("!HH", 0x0000, len(sni_list)) + sni_list

    sv_body = bytes([2, 0x03, 0x04])
    ext_sv = struct.pack("!HH", 0x002B, len(sv_body)) + sv_body

    alpn_proto = bytes([len(alpn)]) + alpn
    alpn_list = struct.pack("!H", len(alpn_proto)) + alpn_proto
    ext_alpn = struct.pack("!HH", 0x0010, len(alpn_list)) + alpn_list

    ext_qtp = struct.pack("!HH", 0x0039, 0)
    exts = ext_sni + ext_sv + ext_alpn + ext_qtp

    body = bytearray()
    body.extend(b"\x03\x03")  # legacy_version
    body.extend(client_random)
    body.append(0)  # legacy_session_id len = 0 (RFC 9001 §8.4)
    body.extend(struct.pack("!HH", 2, cipher_suite))
    body.extend(b"\x01\x00")  # compression_methods: null
    body.extend(struct.pack("!H", len(exts)))
    body.extend(exts)
    return bytes([1]) + len(body).to_bytes(3, "big") + bytes(body)


def build_server_hello(server_random: bytes, cipher_suite: int) -> bytes:
    ext_sv = struct.pack("!HHH", 0x002B, 2, 0x0304)
    body = bytearray()
    body.extend(b"\x03\x03")
    body.extend(server_random)
    body.append(0)  # session_id len
    body.extend(struct.pack("!H", cipher_suite))
    body.append(0)  # compression_method
    body.extend(struct.pack("!H", len(ext_sv)))
    body.extend(ext_sv)
    return bytes([2]) + len(body).to_bytes(3, "big") + bytes(body)


def build_encrypted_extensions(alpn: bytes) -> bytes:
    alpn_proto = bytes([len(alpn)]) + alpn
    alpn_list = struct.pack("!H", len(alpn_proto)) + alpn_proto
    ext_alpn = struct.pack("!HH", 0x0010, len(alpn_list)) + alpn_list
    body = struct.pack("!H", len(ext_alpn)) + ext_alpn
    return bytes([8]) + len(body).to_bytes(3, "big") + body


def build_finished(verify_len: int) -> bytes:
    return bytes([20]) + verify_len.to_bytes(3, "big") + (b"\xaa" * verify_len)


def crypto_frame(offset: int, data: bytes) -> bytes:
    return b"\x06" + encode_varint(offset) + encode_varint(len(data)) + data


def ack_frame(largest: int, delay: int = 0, first_range: int = 0) -> bytes:
    return b"\x02" + encode_varint(largest) + encode_varint(delay) + b"\x00" + encode_varint(first_range)


def stream_frame(stream_id: int, offset: int, data: bytes, fin: bool = False) -> bytes:
    ftype = 0x08 | 0x04 | 0x02 | (0x01 if fin else 0)
    return bytes([ftype]) + encode_varint(stream_id) + encode_varint(offset) + encode_varint(len(data)) + data


def conn_close_app_frame(error_code: int, reason: bytes) -> bytes:
    return b"\x1d" + encode_varint(error_code) + encode_varint(len(reason)) + reason


def ipv4_checksum(header: bytes) -> int:
    total = 0
    for idx in range(0, len(header), 2):
        total += (header[idx] << 8) | header[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_checksum(src_ip: bytes, dst_ip: bytes, udp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 17, len(udp_seg))
    buf = pseudo + udp_seg
    if len(buf) & 1:
        buf += b"\x00"
    total = 0
    for idx in range(0, len(buf), 2):
        total += (buf[idx] << 8) | buf[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    csum = (~total) & 0xFFFF
    return 0xFFFF if csum == 0 else csum


def wrap_eth_ip_udp(src_ip: bytes, dst_ip: bytes, src_port: int, dst_port: int, payload: bytes) -> bytes:
    eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00"
    udp_len = 8 + len(payload)
    udp_hdr = struct.pack("!HHHH", src_port, dst_port, udp_len, 0)
    csum = udp_checksum(src_ip, dst_ip, udp_hdr + payload)
    udp_seg = struct.pack("!HHHH", src_port, dst_port, udp_len, csum) + payload
    ip_total = 20 + len(udp_seg)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0x4000, 64, 17, 0, src_ip, dst_ip)
    ip_csum = ipv4_checksum(ip_hdr)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0x4000, 64, 17, ip_csum, src_ip, dst_ip)
    return eth + ip_hdr + udp_seg


def write_pcap(path: str, frames: list[bytes]) -> None:
    with open(path, "wb") as handle:
        handle.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for idx, frame in enumerate(frames):
            handle.write(struct.pack("<IIII", 1700000000, idx * 1000, len(frame), len(frame)))
            handle.write(frame)


def generate_case(out_dir: str, name: str) -> None:
    version, suite, aead_name, hash_name, key_len, hash_len = SUITES[name]
    seed = hashlib.sha256(name.encode()).digest()
    orig_dcid = seed[0:8]
    client_cid = seed[8:16]
    server_cid = seed[16:24]
    client_random = hashlib.sha256(b"cr:" + name.encode()).digest()
    server_random = hashlib.sha256(b"sr:" + name.encode()).digest()

    # Initial keys from orig_dcid
    salt = V1_SALT if version == V1 else V2_SALT
    init_secret = hkdf_extract("sha256", salt, orig_dcid)
    c_init_sec = hkdf_expand_label("sha256", init_secret, b"client in", 32)
    s_init_sec = hkdf_expand_label("sha256", init_secret, b"server in", 32)
    ci_key, ci_iv, ci_hp = derive_quic_keys(version, "aes128", "sha256", 16, c_init_sec)
    si_key, si_iv, si_hp = derive_quic_keys(version, "aes128", "sha256", 16, s_init_sec)

    # Traffic secrets (exported to SSLKEYLOGFILE)
    c_hs_sec = hashlib.sha512(b"chs:" + name.encode()).digest()[:hash_len]
    s_hs_sec = hashlib.sha512(b"shs:" + name.encode()).digest()[:hash_len]
    c_app_sec = hashlib.sha512(b"capp:" + name.encode()).digest()[:hash_len]
    s_app_sec = hashlib.sha512(b"sapp:" + name.encode()).digest()[:hash_len]

    ch_key, ch_iv, ch_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_hs_sec)
    sh_key, sh_iv, sh_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_hs_sec)
    ca0_key, ca0_iv, ca_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_app_sec)
    sa0_key, sa0_iv, sa_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_app_sec)
    sa1_key, sa1_iv, _, _ = rotate_quic_keys(version, aead_name, hash_name, key_len, s_app_sec, sa_hp)

    # Packet 1: Client Initial (ClientHello + PADDING to 1200)
    ch_msg = build_client_hello(client_random, suite, b"quic.example.test", b"h3")
    p1_payload = crypto_frame(0, ch_msg)
    p1_payload += b"\x00" * max(0, 1140 - len(p1_payload))
    pkt1 = protect_long_packet(version, "initial", orig_dcid, client_cid, 0, 2, p1_payload, "aes128", ci_key, ci_iv, ci_hp)

    # Packet 2: Coalesced Server Initial (ACK + ServerHello) + Server Handshake (EncryptedExtensions + Finished)
    sh_msg = build_server_hello(server_random, suite)
    p2_init = protect_long_packet(
        version,
        "initial",
        client_cid,
        server_cid,
        0,
        2,
        ack_frame(0) + crypto_frame(0, sh_msg),
        "aes128",
        si_key,
        si_iv,
        si_hp,
    )
    ee_msg = build_encrypted_extensions(b"h2")
    s_fin_msg = build_finished(hash_len)
    p2_hs = protect_long_packet(
        version,
        "handshake",
        client_cid,
        server_cid,
        1,
        2,
        crypto_frame(0, ee_msg + s_fin_msg),
        aead_name,
        sh_key,
        sh_iv,
        sh_hp,
    )
    pkt2 = p2_init + p2_hs

    # Packet 3: Coalesced Client Initial (ACK, using server_cid as DCID per RFC 9001 §5.2!) + Client Handshake (ACK + Finished)
    p3_init = protect_long_packet(
        version,
        "initial",
        server_cid,
        client_cid,
        1,
        2,
        ack_frame(0) + b"\x00" * 8,
        "aes128",
        ci_key,
        ci_iv,
        ci_hp,
    )
    c_fin_msg = build_finished(hash_len)
    p3_hs = protect_long_packet(
        version,
        "handshake",
        server_cid,
        client_cid,
        0,
        2,
        ack_frame(1) + crypto_frame(0, c_fin_msg),
        aead_name,
        ch_key,
        ch_iv,
        ch_hp,
    )
    pkt3 = p3_init + p3_hs

    # Packet 4: Server 1-RTT Short Header (Key Phase 0): HANDSHAKE_DONE + STREAM(sid=3, "server-p0")
    p4_payload = b"\x1e" + stream_frame(3, 0, b"server-p0", fin=False)
    pkt4 = protect_short_packet(client_cid, 2, 2, 0, p4_payload, aead_name, sa0_key, sa0_iv, sa_hp)

    # Packet 5: Client 1-RTT Short Header (Key Phase 0): STREAM(sid=0, fin=True, "GET /quic-ok")
    p5_payload = ack_frame(2) + stream_frame(0, 0, b"GET /quic-ok", fin=True)
    pkt5 = protect_short_packet(server_cid, 1, 2, 0, p5_payload, aead_name, ca0_key, ca0_iv, ca_hp)

    # Packet 6: Server 1-RTT Short Header (Key Phase 1!): STREAM(sid=0, fin=True, "200 OK phase-1") + CONNECTION_CLOSE_APP
    p6_payload = stream_frame(0, 0, b"200 OK phase-1", fin=True) + conn_close_app_frame(0, b"done")
    pkt6 = protect_short_packet(client_cid, 3, 2, 1, p6_payload, aead_name, sa1_key, sa1_iv, sa_hp)

    c_ip = bytes([127, 0, 0, 1])
    s_ip = bytes([127, 0, 0, 2])
    c_port, s_port = 51000, 4433
    frames = [
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt1),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt2),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt3),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt4),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt5),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt6),
    ]
    write_pcap(os.path.join(out_dir, f"{name}.pcap"), frames)

    cr_hex = client_random.hex()
    keylog_text = (
        f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n"
        f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app_sec.hex()}\n"
        f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app_sec.hex()}\n"
    )
    with open(os.path.join(out_dir, f"{name}.keylog"), "w", encoding="ascii") as handle:
        handle.write(keylog_text)

    if name == "v1_aes128":
        # Tampered Initial ciphertext (1 bit flipped in pkt1, valid recomputed IP/UDP checksum)
        bad_init = bytearray(pkt1)
        bad_init[-20] ^= 0x01
        write_pcap(
            os.path.join(out_dir, "tampered_initial.pcap"),
            [wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, bytes(bad_init))],
        )
        # Tampered 1-RTT ciphertext (1 bit flipped in pkt5, valid recomputed IP/UDP checksum)
        bad_app = bytearray(pkt5)
        bad_app[-5] ^= 0x01
        bad_frames = list(frames)
        bad_frames[4] = wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, bytes(bad_app))
        write_pcap(os.path.join(out_dir, "tampered_1rtt.pcap"), bad_frames)
        # Wrong keylog
        wrong_kl = (
            f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {'00' * hash_len}\n"
            f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {'00' * hash_len}\n"
            f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {'00' * hash_len}\n"
            f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {'00' * hash_len}\n"
        )
        with open(os.path.join(out_dir, "wrong.keylog"), "w", encoding="ascii") as handle:
            handle.write(wrong_kl)


def generate_zero_rtt_retry_case(out_dir: str, name: str) -> None:
    version, suite, aead_name, hash_name, key_len, hash_len = SUITES[name]
    tag = f"{name}_0rtt_retry"
    seed = hashlib.sha256(tag.encode()).digest()
    orig_dcid = seed[0:8]
    retry_scid = seed[8:16]
    client_cid = seed[16:24]
    server_cid = seed[24:32]
    retry_token = b"cathedral-retry-token-v1"
    client_random = hashlib.sha256(b"cr:" + tag.encode()).digest()
    server_random = hashlib.sha256(b"sr:" + tag.encode()).digest()

    salt = V1_SALT if version == V1 else V2_SALT
    # Pre-Retry Initial keys (from orig_dcid)
    init0_sec = hkdf_extract("sha256", salt, orig_dcid)
    ci0_key, ci0_iv, ci0_hp = derive_quic_keys(
        version, "aes128", "sha256", 16, hkdf_expand_label("sha256", init0_sec, b"client in", 32)
    )
    # Post-Retry Initial keys (from retry_scid per RFC 9001 §5.2)
    init1_sec = hkdf_extract("sha256", salt, retry_scid)
    ci1_key, ci1_iv, ci1_hp = derive_quic_keys(
        version, "aes128", "sha256", 16, hkdf_expand_label("sha256", init1_sec, b"client in", 32)
    )
    si1_key, si1_iv, si1_hp = derive_quic_keys(
        version, "aes128", "sha256", 16, hkdf_expand_label("sha256", init1_sec, b"server in", 32)
    )

    # Early (0-RTT), Handshake, and 1-RTT secrets
    c_early_sec = hashlib.sha512(b"cearly:" + tag.encode()).digest()[:hash_len]
    c_hs_sec = hashlib.sha512(b"chs:" + tag.encode()).digest()[:hash_len]
    s_hs_sec = hashlib.sha512(b"shs:" + tag.encode()).digest()[:hash_len]
    c_app_sec = hashlib.sha512(b"capp:" + tag.encode()).digest()[:hash_len]
    s_app_sec = hashlib.sha512(b"sapp:" + tag.encode()).digest()[:hash_len]

    ce_key, ce_iv, ce_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_early_sec)
    ch_key, ch_iv, ch_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_hs_sec)
    sh_key, sh_iv, sh_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_hs_sec)
    ca0_key, ca0_iv, ca_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_app_sec)
    sa0_key, sa0_iv, sa_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_app_sec)

    ch_msg = build_client_hello(client_random, suite, b"early.example.test", b"h3")

    # Packet 1: Client Initial #0 (orig_dcid, no token) COALESCED with 0-RTT #0 (before ServerHello!)
    p1_init = protect_long_packet(
        version, "initial", orig_dcid, client_cid, 0, 2, crypto_frame(0, ch_msg), "aes128", ci0_key, ci0_iv, ci0_hp
    )
    p1_0rtt = protect_long_packet(
        version,
        "0rtt",
        orig_dcid,
        client_cid,
        0,
        2,
        stream_frame(0, 0, b"EARLY-0RTT-GET", fin=True),
        aead_name,
        ce_key,
        ce_iv,
        ce_hp,
    )
    pkt1 = p1_init + p1_0rtt + (b"\x00" * max(0, 1200 - len(p1_init) - len(p1_0rtt)))
    # Pad inside Initial instead of trailing garbage after 0-RTT so TShark parses both coalesced packets cleanly:
    pad_len = max(0, 1100 - len(ch_msg))
    p1_init = protect_long_packet(
        version,
        "initial",
        orig_dcid,
        client_cid,
        0,
        2,
        crypto_frame(0, ch_msg) + (b"\x00" * pad_len),
        "aes128",
        ci0_key,
        ci0_iv,
        ci0_hp,
    )
    pkt1 = p1_init + p1_0rtt

    # Packet 2: Server Retry (with RFC 9001 §5.8 / RFC 9369 §3.3.3 Retry Integrity Tag)
    pkt2 = build_retry_packet(version, orig_dcid, client_cid, retry_scid, retry_token)

    # Packet 3: Post-Retry Client Initial #1 (DCID=retry_scid, carrying retry_token) COALESCED with 0-RTT #1
    p3_init = protect_long_packet(
        version,
        "initial",
        retry_scid,
        client_cid,
        1,
        2,
        crypto_frame(0, ch_msg) + (b"\x00" * pad_len),
        "aes128",
        ci1_key,
        ci1_iv,
        ci1_hp,
        token=retry_token,
    )
    p3_0rtt = protect_long_packet(
        version,
        "0rtt",
        retry_scid,
        client_cid,
        1,
        2,
        stream_frame(4, 0, b"EARLY-AFTER-RETRY", fin=True),
        aead_name,
        ce_key,
        ce_iv,
        ce_hp,
    )
    pkt3 = p3_init + p3_0rtt

    # Packet 4: Coalesced Server Initial (post-Retry keys!) + Server Handshake
    sh_msg = build_server_hello(server_random, suite)
    p4_init = protect_long_packet(
        version, "initial", client_cid, server_cid, 0, 2, ack_frame(1) + crypto_frame(0, sh_msg), "aes128", si1_key, si1_iv, si1_hp
    )
    p4_hs = protect_long_packet(
        version,
        "handshake",
        client_cid,
        server_cid,
        0,
        2,
        crypto_frame(0, build_encrypted_extensions(b"h3") + build_finished(hash_len)),
        aead_name,
        sh_key,
        sh_iv,
        sh_hp,
    )
    pkt4 = p4_init + p4_hs

    # Packet 5: Client Handshake + Client 1-RTT #2 (shares SPACE_APP PN space with 0-RTT #0, #1!)
    p5_hs = protect_long_packet(
        version, "handshake", server_cid, client_cid, 0, 2, ack_frame(0) + crypto_frame(0, build_finished(hash_len)), aead_name, ch_key, ch_iv, ch_hp
    )
    p5_1rtt = protect_short_packet(
        server_cid, 2, 2, 0, stream_frame(8, 0, b"1RTT-AFTER-0RTT", fin=True), aead_name, ca0_key, ca0_iv, ca_hp
    )
    pkt5 = p5_hs + p5_1rtt

    # Packet 6: Server 1-RTT #0 (HANDSHAKE_DONE + STREAM)
    pkt6 = protect_short_packet(
        client_cid, 0, 2, 0, b"\x1e" + stream_frame(0, 0, b"200 EARLY-OK", fin=True), aead_name, sa0_key, sa0_iv, sa_hp
    )

    c_ip = bytes([127, 0, 0, 1])
    s_ip = bytes([127, 0, 0, 2])
    c_port, s_port = 52000, 4433
    frames = [
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt1),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt2),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt3),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt4),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt5),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt6),
    ]
    write_pcap(os.path.join(out_dir, f"{tag}.pcap"), frames)

    cr_hex = client_random.hex()
    keylog_text = (
        f"CLIENT_EARLY_TRAFFIC_SECRET {cr_hex} {c_early_sec.hex()}\n"
        f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n"
        f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app_sec.hex()}\n"
        f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app_sec.hex()}\n"
    )
    with open(os.path.join(out_dir, f"{tag}.keylog"), "w", encoding="ascii") as handle:
        handle.write(keylog_text)

    if name == "v1_aes128":
        # Tampered 0-RTT ciphertext (1 bit flipped in p1_0rtt)
        bad_0rtt = bytearray(p1_0rtt)
        bad_0rtt[-5] ^= 0x01
        bad_0rtt_frames = list(frames)
        bad_0rtt_frames[0] = wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, p1_init + bytes(bad_0rtt))
        write_pcap(os.path.join(out_dir, "tampered_0rtt.pcap"), bad_0rtt_frames)

        # Tampered Retry Integrity Tag (1 bit flipped in last byte of Retry)
        bad_retry = bytearray(pkt2)
        bad_retry[-1] ^= 0x01
        bad_retry_frames = list(frames)
        bad_retry_frames[1] = wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, bytes(bad_retry))
        write_pcap(os.path.join(out_dir, "tampered_retry.pcap"), bad_retry_frames)

        # Keylog missing CLIENT_EARLY_TRAFFIC_SECRET
        no_early_kl = (
            f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n"
            f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n"
            f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app_sec.hex()}\n"
            f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app_sec.hex()}\n"
        )
        with open(os.path.join(out_dir, "no_early_secret.keylog"), "w", encoding="ascii") as handle:
            handle.write(no_early_kl)


def generate_multigen_ku_case(out_dir: str, name: str) -> None:
    """Generate a QUIC v1/v2 capture with 4 1-RTT key generations (0 -> 1 -> 2 -> 3,
    toggling key_phase 0 -> 1 -> 0 -> 1 on both client and server), plus a delayed
    out-of-order gen-1 packet arriving after gen-2 has already ratcheted."""
    version, suite, aead_name, hash_name, key_len, hash_len = SUITES[name]
    tag = f"{name}_multigen_ku"
    seed = hashlib.sha256(tag.encode()).digest()
    orig_dcid = seed[0:8]
    client_cid = seed[8:16]
    server_cid = seed[16:24]
    client_random = hashlib.sha256(b"cr:" + tag.encode()).digest()
    server_random = hashlib.sha256(b"sr:" + tag.encode()).digest()

    salt = V1_SALT if version == V1 else V2_SALT
    init_secret = hkdf_extract("sha256", salt, orig_dcid)
    ci_key, ci_iv, ci_hp = derive_quic_keys(
        version, "aes128", "sha256", 16, hkdf_expand_label("sha256", init_secret, b"client in", 32)
    )
    si_key, si_iv, si_hp = derive_quic_keys(
        version, "aes128", "sha256", 16, hkdf_expand_label("sha256", init_secret, b"server in", 32)
    )

    c_hs_sec = hashlib.sha512(b"chs:" + tag.encode()).digest()[:hash_len]
    s_hs_sec = hashlib.sha512(b"shs:" + tag.encode()).digest()[:hash_len]
    c_app_sec0 = hashlib.sha512(b"capp:" + tag.encode()).digest()[:hash_len]
    s_app_sec0 = hashlib.sha512(b"sapp:" + tag.encode()).digest()[:hash_len]

    ch_key, ch_iv, ch_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_hs_sec)
    sh_key, sh_iv, sh_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_hs_sec)

    # Derive 4 generations (0, 1, 2, 3) for both client and server (HP stays invariant per RFC 9001 §6.1)
    c_gens: list[tuple[bytes, bytes]] = []
    s_gens: list[tuple[bytes, bytes]] = []
    ca0_k, ca0_iv, ca_hp = derive_quic_keys(version, aead_name, hash_name, key_len, c_app_sec0)
    sa0_k, sa0_iv, sa_hp = derive_quic_keys(version, aead_name, hash_name, key_len, s_app_sec0)
    c_gens.append((ca0_k, ca0_iv))
    s_gens.append((sa0_k, sa0_iv))
    c_sec, s_sec = c_app_sec0, s_app_sec0
    for _ in range(3):
        ck, civ, _, c_sec = rotate_quic_keys(version, aead_name, hash_name, key_len, c_sec, ca_hp)
        sk, siv, _, s_sec = rotate_quic_keys(version, aead_name, hash_name, key_len, s_sec, sa_hp)
        c_gens.append((ck, civ))
        s_gens.append((sk, siv))

    # Handshake packets 1..3
    ch_msg = build_client_hello(client_random, suite, b"ku.example.test", b"h3")
    p1_payload = crypto_frame(0, ch_msg)
    p1_payload += b"\x00" * max(0, 1140 - len(p1_payload))
    pkt1 = protect_long_packet(version, "initial", orig_dcid, client_cid, 0, 2, p1_payload, "aes128", ci_key, ci_iv, ci_hp)

    sh_msg = build_server_hello(server_random, suite)
    p2_init = protect_long_packet(
        version, "initial", client_cid, server_cid, 0, 2, ack_frame(0) + crypto_frame(0, sh_msg), "aes128", si_key, si_iv, si_hp
    )
    p2_hs = protect_long_packet(
        version,
        "handshake",
        client_cid,
        server_cid,
        1,
        2,
        crypto_frame(0, build_encrypted_extensions(b"h3") + build_finished(hash_len)),
        aead_name,
        sh_key,
        sh_iv,
        sh_hp,
    )
    pkt2 = p2_init + p2_hs

    p3_init = protect_long_packet(
        version, "initial", server_cid, client_cid, 1, 2, ack_frame(0) + b"\x00" * 8, "aes128", ci_key, ci_iv, ci_hp
    )
    p3_hs = protect_long_packet(
        version,
        "handshake",
        server_cid,
        client_cid,
        0,
        2,
        ack_frame(1) + crypto_frame(0, build_finished(hash_len)),
        aead_name,
        ch_key,
        ch_iv,
        ch_hp,
    )
    pkt3 = p3_init + p3_hs

    # 1-RTT packets across 4 generations (gen 0 -> 1 -> 2 -> delayed gen 1 -> gen 3):
    # Frame 4: client gen 0 (phase 0, pn 1)
    pkt4 = protect_short_packet(server_cid, 1, 2, 0, stream_frame(0, 0, b"c-gen0", fin=True), aead_name, c_gens[0][0], c_gens[0][1], ca_hp)
    # Frame 5: server gen 0 (phase 0, pn 2)
    pkt5 = protect_short_packet(client_cid, 2, 2, 0, b"\x1e" + stream_frame(0, 0, b"s-gen0", fin=True), aead_name, s_gens[0][0], s_gens[0][1], sa_hp)
    # Frame 6: client gen 1 (phase 1, pn 2) -> key update #1
    pkt6 = protect_short_packet(server_cid, 2, 2, 1, stream_frame(4, 0, b"c-gen1", fin=True), aead_name, c_gens[1][0], c_gens[1][1], ca_hp)
    # Frame 7: server gen 1 (phase 1, pn 3) -> key update #2
    pkt7 = protect_short_packet(client_cid, 3, 2, 1, stream_frame(4, 0, b"s-gen1", fin=True), aead_name, s_gens[1][0], s_gens[1][1], sa_hp)
    # Frame 8: client gen 2 (phase 0, pn 4) -> key update #3 (leaving pn 3 for delayed gen 1!)
    pkt8 = protect_short_packet(server_cid, 4, 2, 0, stream_frame(8, 0, b"c-gen2", fin=True), aead_name, c_gens[2][0], c_gens[2][1], ca_hp)
    # Frame 9: REORDERED delayed client gen 1 packet (phase 1, pn 3 < min_pn=4) arriving AFTER gen 2!
    pkt9 = protect_short_packet(server_cid, 3, 2, 1, stream_frame(12, 0, b"c-ooo1", fin=True), aead_name, c_gens[1][0], c_gens[1][1], ca_hp)
    # Frame 10: server gen 2 (phase 0, pn 4) -> key update #4
    pkt10 = protect_short_packet(client_cid, 4, 2, 0, stream_frame(8, 0, b"s-gen2", fin=True), aead_name, s_gens[2][0], s_gens[2][1], sa_hp)
    # Frame 11: client gen 3 (phase 1, pn 5) -> key update #5
    pkt11 = protect_short_packet(server_cid, 5, 2, 1, stream_frame(16, 0, b"c-gen3", fin=True), aead_name, c_gens[3][0], c_gens[3][1], ca_hp)
    # Frame 12: server gen 3 (phase 1, pn 5) -> key update #6
    pkt12 = protect_short_packet(
        client_cid,
        5,
        2,
        1,
        stream_frame(16, 0, b"s-gen3", fin=True) + conn_close_app_frame(0, b"ku3!"),
        aead_name,
        s_gens[3][0],
        s_gens[3][1],
        sa_hp,
    )

    c_ip = bytes([127, 0, 0, 1])
    s_ip = bytes([127, 0, 0, 2])
    c_port, s_port = 51002, 4433
    frames = [
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt1),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt2),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt3),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt4),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt5),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt6),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt7),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt8),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt9),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt10),
        wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, pkt11),
        wrap_eth_ip_udp(s_ip, c_ip, s_port, c_port, pkt12),
    ]
    write_pcap(os.path.join(out_dir, f"{tag}.pcap"), frames)

    cr_hex = client_random.hex()
    keylog_text = (
        f"CLIENT_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {c_hs_sec.hex()}\n"
        f"SERVER_HANDSHAKE_TRAFFIC_SECRET {cr_hex} {s_hs_sec.hex()}\n"
        f"CLIENT_TRAFFIC_SECRET_0 {cr_hex} {c_app_sec0.hex()}\n"
        f"SERVER_TRAFFIC_SECRET_0 {cr_hex} {s_app_sec0.hex()}\n"
    )
    with open(os.path.join(out_dir, f"{tag}.keylog"), "w", encoding="ascii") as handle:
        handle.write(keylog_text)

    if name == "v1_aes128":
        # Forged key_phase flip on pkt8 (1-bit tag tamper -> must fail closed exit 19 without ratcheting)
        bad_ku = bytearray(pkt8)
        bad_ku[-1] ^= 0x01
        bad_frames = list(frames)
        bad_frames[7] = wrap_eth_ip_udp(c_ip, s_ip, c_port, s_port, bytes(bad_ku))
        write_pcap(os.path.join(out_dir, "tampered_ku_flip.pcap"), bad_frames)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: quic_decrypt_gen.py OUT_DIR", file=sys.stderr)
        return 2
    out_dir = sys.argv[1]
    os.makedirs(out_dir, exist_ok=True)
    for name in SUITES:
        generate_case(out_dir, name)
        generate_zero_rtt_retry_case(out_dir, name)
        generate_multigen_ku_case(out_dir, name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
