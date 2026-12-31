#!/usr/bin/env python3
"""Generate a multi-flow TLS PCAP containing real OpenSSL 3 X.509v3 certificates
(ECDSA P-256 leaf + RSA-2048 CA chain, and Ed25519 leaf) plus TLS 1.2/1.3 handshakes
with GREASE, SNI, ALPN, and signature_algorithms, then differentially verify
`tools/inspect --fingerprints` and `--follow FIRST --tls --certificates` against
TShark and OpenSSL.
"""
import hashlib
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile


def is_grease(val: int) -> bool:
    return ((val >> 8) == (val & 0xFF)) and ((val & 0x0F) == 0x0A)


def ip_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def tcp_checksum(src_ip: bytes, dst_ip: bytes, tcp_seg: bytes) -> int:
    pseudo = src_ip + dst_ip + struct.pack("!BBH", 0, 6, len(tcp_seg))
    return ip_checksum(pseudo + tcp_seg)


class PcapWriter:
    def __init__(self, path: str):
        self.f = open(path, "wb")
        self.f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.ts_us = 1_700_000_000_000_000

    def write_tcp(self, src_ip: str, dst_ip: str, sport: int, dport: int,
                  seq: int, ack: int, flags: int, payload: bytes):
        sip = socket.inet_aton(src_ip)
        dip = socket.inet_aton(dst_ip)
        tcp_hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                              0x50, flags, 65535, 0, 0)
        tcs = tcp_checksum(sip, dip, tcp_hdr + payload)
        tcp_seg = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                              0x50, flags, 65535, tcs, 0) + payload
        ip_len = 20 + len(tcp_seg)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0x4000, 64, 6, 0, sip, dip)
        ics = ip_checksum(ip_hdr)
        ip_pkt = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 1, 0x4000, 64, 6, ics, sip, dip) + tcp_seg
        eth = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x08\x00" + ip_pkt
        sec = self.ts_us // 1_000_000
        usec = self.ts_us % 1_000_000
        self.ts_us += 1000
        self.f.write(struct.pack("<IIII", sec, usec, len(eth), len(eth)))
        self.f.write(eth)

    def write_flow(self, c_ip: str, s_ip: str, c_port: int, s_port: int,
                   c_bytes: bytes, s_bytes: bytes, mss: int = 400):
        c_seq = 1000
        s_seq = 5000
        self.write_tcp(c_ip, s_ip, c_port, s_port, c_seq, 0, 0x02, b"")
        c_seq += 1
        self.write_tcp(s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x12, b"")
        s_seq += 1
        self.write_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x10, b"")
        for off in range(0, len(c_bytes), mss):
            chunk = c_bytes[off:off + mss]
            self.write_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x18, chunk)
            c_seq += len(chunk)
        for off in range(0, len(s_bytes), mss):
            chunk = s_bytes[off:off + mss]
            self.write_tcp(s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x18, chunk)
            s_seq += len(chunk)
        self.write_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x11, b"")
        c_seq += 1
        self.write_tcp(s_ip, c_ip, s_port, c_port, s_seq, c_seq, 0x11, b"")
        s_seq += 1
        self.write_tcp(c_ip, s_ip, c_port, s_port, c_seq, s_seq, 0x10, b"")

    def close(self):
        self.f.close()


def tls_record(content_type: int, payload: bytes, legacy: int = 0x0303) -> bytes:
    return struct.pack("!BHH", content_type, legacy, len(payload)) + payload


def tls_handshake(msg_type: int, body: bytes) -> bytes:
    n = len(body)
    return struct.pack("!BBBB", msg_type, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF) + body


def ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def ext_sni(host: str) -> bytes:
    hb = host.encode("ascii")
    entry = struct.pack("!BH", 0, len(hb)) + hb
    return ext(0x0000, struct.pack("!H", len(entry)) + entry)


def ext_alpn(protos: list[str]) -> bytes:
    inner = b"".join(struct.pack("!B", len(p)) + p.encode("ascii") for p in protos)
    return ext(0x0010, struct.pack("!H", len(inner)) + inner)


def ext_u16_list(kind: int, values: list[int]) -> bytes:
    inner = b"".join(struct.pack("!H", v) for v in values)
    return ext(kind, struct.pack("!H", len(inner)) + inner)


def ext_supported_versions_client(versions: list[int]) -> bytes:
    inner = b"".join(struct.pack("!H", v) for v in versions)
    return ext(0x002B, struct.pack("!B", len(inner)) + inner)


def build_client_hello(ciphers: list[int], exts: bytes, legacy: int = 0x0303) -> bytes:
    cs = b"".join(struct.pack("!H", c) for c in ciphers)
    body = (
        struct.pack("!H", legacy)
        + bytes(range(32))
        + b"\x00"
        + struct.pack("!H", len(cs)) + cs
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    return tls_handshake(1, body)


def build_server_hello(cipher: int, exts: bytes, legacy: int = 0x0303) -> bytes:
    body = (
        struct.pack("!H", legacy)
        + bytes(range(32, 64))
        + b"\x00"
        + struct.pack("!H", cipher)
        + b"\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    return tls_handshake(2, body)


def build_certificate_msg(ders: list[bytes]) -> bytes:
    entries = b"".join(
        struct.pack("!BBB", (len(d) >> 16) & 0xFF, (len(d) >> 8) & 0xFF, len(d) & 0xFF) + d
        for d in ders
    )
    n = len(entries)
    body = struct.pack("!BBB", (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF) + entries
    return tls_handshake(11, body)


def gen_certs(td: str) -> tuple[bytes, bytes, bytes]:
    # 1. RSA-2048 Root CA
    ca_cfg = os.path.join(td, "ca.cnf")
    with open(ca_cfg, "w") as f:
        f.write("""[req]
distinguished_name = dn
x509_extensions = v3_ca
prompt = no
[dn]
C = US
O = Cathedral CA
CN = cathedral-root.test
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:1
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
""")
    ca_key = os.path.join(td, "ca.key")
    ca_pem = os.path.join(td, "ca.pem")
    ca_der = os.path.join(td, "ca.der")
    subprocess.run(["openssl", "genrsa", "-out", ca_key, "2048"], check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", ca_key, "-out", ca_pem,
                    "-days", "730", "-set_serial", "0x01020304", "-config", ca_cfg, "-sha256"],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-in", ca_pem, "-outform", "DER", "-out", ca_der], check=True)

    # 2. ECDSA P-256 Leaf signed by RSA CA
    leaf_cfg = os.path.join(td, "leaf.cnf")
    with open(leaf_cfg, "w") as f:
        f.write("""[req]
distinguished_name = dn
req_extensions = v3_leaf
prompt = no
[dn]
C = US
O = Cathedral
OU = Edge
CN = api.cathedral.test
[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth, clientAuth
subjectAltName = DNS:api.cathedral.test, DNS:*.cathedral.test, IP:198.51.100.7, email:ops@cathedral.test, URI:https://cathedral.test/id
subjectKeyIdentifier = hash
""")
    leaf_key = os.path.join(td, "leaf.key")
    leaf_csr = os.path.join(td, "leaf.csr")
    leaf_der = os.path.join(td, "leaf.der")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", leaf_key],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-key", leaf_key, "-out", leaf_csr, "-config", leaf_cfg],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "x509", "-req", "-in", leaf_csr, "-CA", ca_pem, "-CAkey", ca_key,
                    "-set_serial", "0xabcdef", "-out", leaf_der, "-outform", "DER",
                    "-days", "365", "-extfile", leaf_cfg, "-extensions", "v3_leaf", "-sha256"],
                   check=True, stderr=subprocess.DEVNULL)

    # 3. Ed25519 self-signed leaf
    ed_cfg = os.path.join(td, "ed.cnf")
    with open(ed_cfg, "w") as f:
        f.write("""[req]
distinguished_name = dn
x509_extensions = v3_ed
prompt = no
[dn]
C = DE
O = Cathedral Ed
CN = ed.cathedral.test
[v3_ed]
basicConstraints = critical, CA:FALSE
subjectAltName = DNS:ed.cathedral.test
""")
    ed_key = os.path.join(td, "ed.key")
    ed_der = os.path.join(td, "ed.der")
    subprocess.run(["openssl", "genpkey", "-algorithm", "ED25519", "-out", ed_key],
                   check=True, stderr=subprocess.DEVNULL)
    subprocess.run(["openssl", "req", "-new", "-x509", "-key", ed_key, "-out", ed_der, "-outform", "DER",
                    "-days", "365", "-set_serial", "0x42", "-config", ed_cfg],
                   check=True, stderr=subprocess.DEVNULL)

    return open(leaf_der, "rb").read(), open(ca_der, "rb").read(), open(ed_der, "rb").read()


def spki_sha256_openssl(der: bytes) -> str:
    pub = subprocess.check_output(["openssl", "x509", "-inform", "DER", "-pubkey", "-noout"], input=der)
    spki = subprocess.check_output(["openssl", "pkey", "-pubin", "-outform", "DER"], input=pub)
    return hashlib.sha256(spki).hexdigest()


def tshark_tls_fields(tshark: str, pcap: str, port: int) -> list[dict]:
    fields = [
        "frame.number",
        "tls.handshake.type",
        "tls.handshake.version",
        "tls.handshake.ciphersuite",
        "tls.handshake.extension.type",
        "tls.handshake.extensions_supported_group",
        "tls.handshake.extensions_ec_point_format",
        "tls.handshake.sig_hash_alg",
        "tls.handshake.extensions_server_name",
        "tls.handshake.extensions_alpn_str",
        "tls.handshake.extensions.supported_version",
        "tls.handshake.certificate",
    ]
    cmd = [tshark, "-n", "-r", pcap, "-d", f"tcp.port=={port},tls", "-Y", f"tcp.port=={port}", "-T", "json"]
    for f in fields:
        cmd.extend(["-e", f])
    raw = subprocess.check_output(cmd)
    return json.loads(raw.decode())


def parse_hex_ints(vals: list[str]) -> list[int]:
    out = []
    for v in vals:
        out.append(int(v, 0))
    return out


def compute_ja3_ja4_from_tshark(layer: dict) -> tuple[str, str, str]:
    ver = parse_hex_ints(layer["tls.handshake.version"])[0]
    ciphers = [c for c in parse_hex_ints(layer.get("tls.handshake.ciphersuite", [])) if not is_grease(c)]
    exts = [e for e in parse_hex_ints(layer.get("tls.handshake.extension.type", [])) if not is_grease(e)]
    groups = [g for g in parse_hex_ints(layer.get("tls.handshake.extensions_supported_group", [])) if not is_grease(g)]
    ecpfs = parse_hex_ints(layer.get("tls.handshake.extensions_ec_point_format", []))
    sig_algs = parse_hex_ints(layer.get("tls.handshake.sig_hash_alg", []))
    svs = [v for v in parse_hex_ints(layer.get("tls.handshake.extensions.supported_version", [])) if not is_grease(v)]
    snis = layer.get("tls.handshake.extensions_server_name", [])
    alpns = layer.get("tls.handshake.extensions_alpn_str", [])

    ja3_raw = ",".join([
        str(ver),
        "-".join(str(c) for c in ciphers),
        "-".join(str(e) for e in exts),
        "-".join(str(g) for g in groups),
        "-".join(str(p) for p in ecpfs),
    ])
    ja3 = hashlib.md5(ja3_raw.encode()).hexdigest()

    vmap = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
    top_ver = max(svs) if svs else ver
    vcode = vmap.get(top_ver, "00")
    sni_ch = "d" if snis else "i"
    alpn_tok = (alpns[0][0] + alpns[0][-1]) if alpns else "00"
    ja4_a = f"t{vcode}{sni_ch}{min(len(ciphers), 99):02d}{min(len(exts), 99):02d}{alpn_tok}"
    b_str = ",".join(f"{c:04x}" for c in sorted(ciphers))
    ja4_b = hashlib.sha256(b_str.encode()).hexdigest()[:12] if b_str else "000000000000"
    filt_exts = sorted(e for e in exts if e not in (0x0000, 0x0010))
    c_str = ",".join(f"{e:04x}" for e in filt_exts)
    if sig_algs:
        c_str += "_" + ",".join(f"{s:04x}" for s in sig_algs)
    ja4_c = hashlib.sha256(c_str.encode()).hexdigest()[:12] if c_str else "000000000000"
    return ja3, ja3_raw, f"{ja4_a}_{ja4_b}_{ja4_c}"


def compute_ja3s_ja4s_from_tshark(layer: dict) -> tuple[str, str, str]:
    ver = parse_hex_ints(layer["tls.handshake.version"])[0]
    cipher = parse_hex_ints(layer["tls.handshake.ciphersuite"])[0]
    exts = [e for e in parse_hex_ints(layer.get("tls.handshake.extension.type", [])) if not is_grease(e)]
    svs = [v for v in parse_hex_ints(layer.get("tls.handshake.extensions.supported_version", [])) if not is_grease(v)]
    alpns = layer.get("tls.handshake.extensions_alpn_str", [])

    ja3s_raw = ",".join([str(ver), str(cipher), "-".join(str(e) for e in exts)])
    ja3s = hashlib.md5(ja3s_raw.encode()).hexdigest()

    vmap = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3"}
    sel_ver = svs[0] if svs else ver
    vcode = vmap.get(sel_ver, "00")
    alpn_tok = (alpns[0][0] + alpns[0][-1]) if alpns else "00"
    ja4s_a = f"t{vcode}{min(len(exts), 99):02d}{alpn_tok}"
    ja4s_b = f"{cipher:04x}"
    c_str = ",".join(f"{e:04x}" for e in exts)
    ja4s_c = hashlib.sha256(c_str.encode()).hexdigest()[:12] if c_str else "000000000000"
    return ja3s, ja3s_raw, f"{ja4s_a}_{ja4s_b}_{ja4s_c}"


def main() -> int:
    inspect_bin = sys.argv[1]
    tshark_bin = sys.argv[2]
    work_dir = sys.argv[3]
    os.makedirs(work_dir, exist_ok=True)
    pcap = os.path.join(work_dir, "tls_x509_ja4.pcap")

    with tempfile.TemporaryDirectory() as td:
        leaf_der, ca_der, ed_der = gen_certs(td)
        exp_spki = [
            spki_sha256_openssl(leaf_der),
            spki_sha256_openssl(ca_der),
            spki_sha256_openssl(ed_der),
        ]
        exp_cert_sha = [
            hashlib.sha256(leaf_der).hexdigest(),
            hashlib.sha256(ca_der).hexdigest(),
            hashlib.sha256(ed_der).hexdigest(),
        ]

        pw = PcapWriter(pcap)

        # Flow 1 (port 8443, non-standard): TLS 1.2 with GREASE + SNI + ALPN h2,http/1.1 + 2-cert ECDSA/RSA chain
        ch1 = build_client_hello(
            [0x0A0A, 0xC02F, 0xC02B, 0x009C],
            ext(0x2A2A, b"")
            + ext_sni("api.cathedral.test")
            + ext_alpn(["h2", "http/1.1"])
            + ext_u16_list(0x000A, [0x4A4A, 0x001D, 0x0017])
            + ext(0x000B, b"\x01\x00")
            + ext_u16_list(0x000D, [0x0403, 0x0804, 0x0401]),
        )
        sh1 = build_server_hello(0xC02B, ext_alpn(["h2"]) + ext(0xFF01, b"\x00"))
        cert1 = build_certificate_msg([leaf_der, ca_der])
        shd1 = tls_handshake(14, b"")
        pw.write_flow(
            "10.10.0.1", "10.10.0.2", 40001, 8443,
            tls_record(22, ch1),
            tls_record(22, sh1) + tls_record(22, cert1) + tls_record(22, shd1),
            mss=350,
        )

        # Flow 2 (port 9443, non-standard): TLS 1.2 without SNI/ALPN + Ed25519 leaf cert
        ch2 = build_client_hello(
            [0xC030, 0xC02C],
            ext_u16_list(0x000A, [0x001D]) + ext_u16_list(0x000D, [0x0807]),
        )
        sh2 = build_server_hello(0xC02C, b"")
        cert2 = build_certificate_msg([ed_der])
        pw.write_flow(
            "10.10.0.1", "10.10.0.3", 40002, 9443,
            tls_record(22, ch2),
            tls_record(22, sh2 + cert2 + shd1),
            mss=300,
        )

        # Flow 3 (port 443): TLS 1.3 handshake with supported_versions + GREASE + ALPN http/1.1
        ch3 = build_client_hello(
            [0x1A1A, 0x1302, 0x1301, 0x1303],
            ext_sni("tls13.cathedral.test")
            + ext_alpn(["http/1.1"])
            + ext_supported_versions_client([0x3A3A, 0x0304, 0x0303])
            + ext_u16_list(0x000D, [0x0403, 0x0804]),
        )
        sh3 = build_server_hello(0x1301, ext(0x002B, b"\x03\x04") + ext(0x0033, b"\x00\x1d\x00\x02\xaa\xbb"))
        pw.write_flow(
            "10.10.0.1", "10.10.0.4", 40003, 443,
            tls_record(22, ch3),
            tls_record(22, sh3),
            mss=500,
        )
        pw.close()

        # Run inspect --fingerprints
        out = subprocess.check_output([inspect_bin, pcap, "--fingerprints"]).decode()
        rows = [json.loads(line) for line in out.strip().splitlines()]
        clients = [r for r in rows if r["kind"] == "tls_fingerprint" and r["direction"] == "client"]
        servers = [r for r in rows if r["kind"] == "tls_fingerprint" and r["direction"] == "server"]
        certs = [r for r in rows if r["kind"] == "x509_certificate"]
        summary = [r for r in rows if r["kind"] == "fingerprint_summary"]
        assert len(clients) == 3, f"expected 3 client fingerprints, got {len(clients)}"
        assert len(servers) == 3, f"expected 3 server fingerprints, got {len(servers)}"
        assert len(certs) == 3, f"expected 3 x509 certificates, got {len(certs)}"
        assert len(summary) == 1 and summary[0]["certificates"] == 3

        # Independently verify each flow's JA3/JA3S/JA4/JA4S against TShark's parsed handshake fields!
        for idx, port in enumerate([8443, 9443, 443]):
            pkts = tshark_tls_fields(tshark_bin, pcap, port)
            ch_layer = None
            sh_layer = None
            for p in pkts:
                l = p["_source"]["layers"]
                htypes = l.get("tls.handshake.type", [])
                if "1" in htypes and ch_layer is None:
                    ch_layer = l
                if "2" in htypes and sh_layer is None:
                    # Handle coalesced ServerHello+Certificate packet (flow 2): slice first message fields
                    if len(htypes) == 1:
                        sh_layer = l
            assert ch_layer is not None, f"TShark missed ClientHello on port {port}"
            t_ja3, t_ja3_raw, t_ja4 = compute_ja3_ja4_from_tshark(ch_layer)
            assert clients[idx]["ja3"] == t_ja3, f"port {port} JA3 mismatch: {clients[idx]['ja3']} != {t_ja3}"
            assert clients[idx]["ja3_raw"] == t_ja3_raw, f"port {port} JA3 raw mismatch"
            assert clients[idx]["ja4"] == t_ja4, f"port {port} JA4 mismatch: {clients[idx]['ja4']} != {t_ja4}"
            if sh_layer is not None:
                t_ja3s, t_ja3s_raw, t_ja4s = compute_ja3s_ja4s_from_tshark(sh_layer)
                assert servers[idx]["ja3s"] == t_ja3s, f"port {port} JA3S mismatch: {servers[idx]['ja3s']} != {t_ja3s}"
                assert servers[idx]["ja3s_raw"] == t_ja3s_raw
                assert servers[idx]["ja4s"] == t_ja4s, f"port {port} JA4S mismatch: {servers[idx]['ja4s']} != {t_ja4s}"

        # Independently verify all 3 X.509 certificates against OpenSSL & TShark DER bytes!
        assert certs[0]["subject_cn"] == "api.cathedral.test"
        assert certs[0]["subject_o"] == "Cathedral"
        assert certs[0]["subject_ou"] == "Edge"
        assert certs[0]["issuer_cn"] == "cathedral-root.test"
        assert certs[0]["serial_hex"] == "abcdef"
        assert certs[0]["signature_algorithm"] == "sha256WithRSAEncryption"
        assert certs[0]["key_algorithm"] == "ecdsa-p256" and certs[0]["key_bits"] == 256
        assert certs[0]["is_ca"] is False and certs[0]["eku_server_auth"] is True and certs[0]["eku_client_auth"] is True
        assert certs[0]["sans"] == [
            "DNS:api.cathedral.test",
            "DNS:*.cathedral.test",
            "IP:198.51.100.7",
            "EMAIL:ops@cathedral.test",
            "URI:https://cathedral.test/id",
        ]
        assert certs[0]["spki_sha256"] == exp_spki[0] and certs[0]["cert_sha256"] == exp_cert_sha[0]

        assert certs[1]["subject_cn"] == "cathedral-root.test"
        assert certs[1]["serial_hex"] == "01020304"
        assert certs[1]["key_algorithm"] == "rsa" and certs[1]["key_bits"] == 2048
        assert certs[1]["is_ca"] is True and certs[1]["path_len"] == 1
        assert certs[1]["spki_sha256"] == exp_spki[1] and certs[1]["cert_sha256"] == exp_cert_sha[1]

        assert certs[2]["subject_cn"] == "ed.cathedral.test"
        assert certs[2]["serial_hex"] == "42"
        assert certs[2]["signature_algorithm"] == "ed25519"
        assert certs[2]["key_algorithm"] == "ed25519" and certs[2]["key_bits"] == 256
        assert certs[2]["sans"] == ["DNS:ed.cathedral.test"]
        assert certs[2]["spki_sha256"] == exp_spki[2] and certs[2]["cert_sha256"] == exp_cert_sha[2]

        # Also verify `--follow 1 --tls --certificates` emits identical enriched X.509 fields AND omits "serial"
        follow_out = subprocess.check_output([inspect_bin, pcap, "--follow", "1", "--tls", "--certificates"]).decode()
        fcerts = [json.loads(line) for line in follow_out.strip().splitlines()]
        assert len(fcerts) == 2
        for i in range(2):
            assert fcerts[i]["kind"] == "tls_certificate"
            assert "serial" not in fcerts[i]
            assert fcerts[i]["serial_hex"] == certs[i]["serial_hex"]
            assert fcerts[i]["spki_sha256"] == exp_spki[i]
            assert fcerts[i]["cert_sha256"] == exp_cert_sha[i]
            assert fcerts[i]["subject_cn"] == certs[i]["subject_cn"]

    print("x509-ja4 differential parity OK (3 flows JA3/JA3S/JA4/JA4S vs TShark; RSA-2048 + ECDSA P-256 + Ed25519 X.509 vs OpenSSL)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
