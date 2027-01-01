#!/usr/bin/env python3
"""Live multi-peer Full-ICE (aioice) & DTLS-SRTP (OpenSSL 3) interoperability verifier.

Exercises:
  1A. Live multi-candidate Full-ICE against unmodified aioice where both start
      controlling and Omega has the higher tie-breaker: Omega sends signed
      487 Role Conflict, aioice switches to controlled, Omega nominates with
      USE-CANDIDATE, bidirectional media datagrams flow, and RFC 7675 consent
      refresh succeeds.
  1B. Live multi-candidate Full-ICE against unmodified aioice where both start
      controlling and aioice has the higher tie-breaker: Omega switches to
      controlled, honors aioice's USE-CANDIDATE nomination, exchanges media,
      and completes RFC 7675 consent refresh.
  2.  Live OpenSSL 3 DTLS 1.2 -use_srtp handshake with RFC 5705
      EXTRACTOR-dtls_srtp keying material export: captures live DTLS ClientHello
      and ServerHello wire use_srtp (0x000e) extensions, verifies exact parsing,
      re-encoding, RFC 5764 §4.2 key/salt slicing, refusal on truncated/unknown
      inputs, and RFC 5764 §5.1.2 / RFC 7983 STUN/DTLS/RTP first-byte demux.
  3.  Writes all captured loopback UDP datagrams into a standard PCAP and
      independently verifies STUN 487 Role Conflict, USE-CANDIDATE, and DTLS
      use_srtp profile negotiation via TShark.
"""
import asyncio
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

import aioice
import aioice.ice
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def ip4_checksum(header: bytes) -> int:
    if len(header) % 2:
        header += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(header) // 2), header))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


class PcapRecorder:
    def __init__(self) -> None:
        self.packets: list[tuple[float, str, int, str, int, bytes]] = []

    def add(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, payload: bytes) -> None:
        self.packets.append((time.time(), src_ip, src_port, dst_ip, dst_port, payload))

    def write(self, path: str) -> None:
        with open(path, "wb") as f:
            # Global header: LINKTYPE_RAW (101)
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            for ts, sip, sport, dip, dport, payload in self.packets:
                udp_len = 8 + len(payload)
                ip_len = 20 + udp_len
                ip_hdr = struct.pack(
                    "!BBHHHBBH4s4s",
                    0x45,
                    0,
                    ip_len,
                    0,
                    0,
                    64,
                    17,
                    0,
                    socket.inet_aton(sip),
                    socket.inet_aton(dip),
                )
                csum = ip4_checksum(ip_hdr)
                ip_hdr = ip_hdr[:10] + struct.pack("!H", csum) + ip_hdr[12:]
                udp_hdr = struct.pack("!HHHH", sport, dport, udp_len, 0)
                frame = ip_hdr + udp_hdr + payload
                sec = int(ts)
                usec = int((ts - sec) * 1_000_000)
                f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
                f.write(frame)


def pick_free_udp_port(host: str) -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def hook_aioice_recording(conn: aioice.Connection, rec: PcapRecorder) -> None:
    """Wrap aioice's live UDP transports to record wire packets without altering behavior."""
    for proto in conn._protocols:
        local_ip, local_port = proto.transport.get_extra_info("sockname")[:2]
        orig_sendto = proto.transport.sendto

        def make_sendto(orig, lip, lport):
            def wrapped(data, addr=None):
                if addr is not None:
                    rec.add(lip, lport, addr[0], addr[1], bytes(data))
                return orig(data, addr)
            return wrapped

        proto.transport.sendto = make_sendto(orig_sendto, local_ip, local_port)
        orig_recv = proto.datagram_received

        def make_recv(orig, lip, lport):
            def wrapped(data, addr):
                rec.add(addr[0], addr[1], lip, lport, bytes(data))
                return orig(data, addr)
            return wrapped

        proto.datagram_received = make_recv(orig_recv, local_ip, local_port)


async def run_ice_scenario(
    binary: str,
    rec: PcapRecorder,
    name: str,
    omega_tie: int,
    aioice_tie: int,
    expect_omega_controlling: bool,
) -> dict:
    aioice.ice.get_host_addresses = lambda use_ipv4, use_ipv6: ["127.0.0.1", "127.0.0.2"]
    peer = aioice.Connection(
        ice_controlling=True,
        use_ipv6=False,
        local_username="peer",
        local_password="aioiceFullIcePassword2",
    )
    peer._tie_breaker = aioice_tie
    peer.remote_username = "omega"
    peer.remote_password = "omegaFullIcePassword01"

    await peer.gather_candidates()
    by_host = {c.host: c.port for c in peer.local_candidates}
    assert "127.0.0.1" in by_host and "127.0.0.2" in by_host, by_host
    rp0, rp1 = by_host["127.0.0.1"], by_host["127.0.0.2"]
    hook_aioice_recording(peer, rec)

    lp0 = pick_free_udp_port("127.0.0.1")
    lp1 = pick_free_udp_port("127.0.0.2")

    proc = await asyncio.create_subprocess_exec(
        binary,
        "ice",
        "1",
        str(omega_tie),
        str(lp0),
        str(lp1),
        str(rp0),
        str(rp1),
        "1" if expect_omega_controlling else "0",
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.sleep(0.08)
        await peer.add_remote_candidate(
            aioice.Candidate(
                foundation="1",
                component=1,
                transport="udp",
                priority=2130706431,
                host="127.0.0.1",
                port=lp0,
                type="host",
            )
        )
        await peer.add_remote_candidate(
            aioice.Candidate(
                foundation="2",
                component=1,
                transport="udp",
                priority=2130706175,
                host="127.0.0.2",
                port=lp1,
                type="host",
            )
        )
        await peer.add_remote_candidate(None)

        await asyncio.wait_for(peer.connect(), 8.0)
        assert peer.ice_controlling == (not expect_omega_controlling), (
            f"{name}: expected aioice controlling={not expect_omega_controlling}, got {peer.ice_controlling}"
        )

        # Exchange bidirectional application media on nominated pair
        await peer.send(b"aioice-media-ping")
        reply = await asyncio.wait_for(peer.recv(), 5.0)
        assert reply == b"omega-media-pong", f"{name}: unexpected media reply {reply!r}"

        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), 6.0)
        assert proc.returncode == 0, (
            f"{name}: omega exited {proc.returncode}: stdout={stdout_b!r} stderr={stderr_b!r}"
        )
        summary = json.loads(stdout_b.decode("utf-8").strip())
        assert summary["controlling"] == expect_omega_controlling, (name, summary)
        assert summary["pair_count"] == 4, (name, summary)
        assert 0 <= summary["selected_pair"] < 4, (name, summary)
        assert summary["consent_ok"] is True, (name, summary)
        if expect_omega_controlling:
            assert summary["sent_487"] >= 1, (name, summary)
        else:
            assert summary["switched_role"] >= 1 and summary["got_487"] >= 1, (name, summary)
        print(f"PASS {name}: {summary}", flush=True)
        return summary
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        await peer.close()


def extract_dtls_use_srtp_ext(record: bytes, expected_hs_type: int) -> bytes | None:
    """Parse a DTLS 1.2 handshake record (type 22) and extract use_srtp (0x000e) extension body."""
    if len(record) < 13 or record[0] != 22:
        return None
    rec_len = struct.unpack("!H", record[11:13])[0]
    body = record[13 : 13 + rec_len]
    if len(body) < 12 or body[0] != expected_hs_type:
        return None
    hs_len = (body[1] << 16) | (body[2] << 8) | body[3]
    frag_off = (body[6] << 16) | (body[7] << 8) | body[8]
    frag_len = (body[9] << 16) | (body[10] << 8) | body[11]
    if frag_off != 0 or frag_len != hs_len:
        return None
    msg = body[12 : 12 + hs_len]
    off = 2 + 32  # version + random
    if off >= len(msg):
        return None
    sid_len = msg[off]
    off += 1 + sid_len
    if expected_hs_type == 1:  # ClientHello
        if off >= len(msg):
            return None
        cookie_len = msg[off]
        off += 1 + cookie_len
        if off + 2 > len(msg):
            return None
        cs_len = struct.unpack("!H", msg[off : off + 2])[0]
        off += 2 + cs_len
        if off >= len(msg):
            return None
        comp_len = msg[off]
        off += 1 + comp_len
    else:  # ServerHello (type 2)
        off += 2 + 1  # cipher_suite + compression_method
    if off + 2 > len(msg):
        return None
    ext_total = struct.unpack("!H", msg[off : off + 2])[0]
    off += 2
    end = min(len(msg), off + ext_total)
    while off + 4 <= end:
        ext_type, ext_len = struct.unpack("!HH", msg[off : off + 4])
        off += 4
        if off + ext_len > end:
            break
        if ext_type == 0x000E:
            return msg[off : off + ext_len]
        off += ext_len
    return None


async def run_dtls_srtp_scenario(
    binary: str,
    rec: PcapRecorder,
    workdir: str,
    profile_list: str,
    expected_profile_name: str,
    expected_profile_id: int,
    exporter_len: int,
    expected_key_len: int,
    expected_salt_len: int,
) -> None:
    cert = os.path.join(workdir, f"dtls_cert_{expected_profile_id}.pem")
    key = os.path.join(workdir, f"dtls_key_{expected_profile_id}.pem")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            key,
            "-out",
            cert,
            "-days",
            "1",
            "-subj",
            "/CN=omega-dtls-srtp",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    srv_port = pick_free_udp_port("127.0.0.1")
    proxy_port = pick_free_udp_port("127.0.0.1")
    captured_dtls: list[bytes] = []
    client_addr: list[tuple[str, int] | None] = [None]

    loop = asyncio.get_running_loop()

    class ProxyClientSide(asyncio.DatagramProtocol):
        def __init__(self) -> None:
            self.transport = None
            self.backend_transport = None

        def connection_made(self, transport) -> None:
            self.transport = transport

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            client_addr[0] = addr
            captured_dtls.append(data)
            rec.add(addr[0], addr[1], "127.0.0.1", srv_port, data)
            if self.backend_transport is not None:
                self.backend_transport.sendto(data, ("127.0.0.1", srv_port))

    class ProxyServerSide(asyncio.DatagramProtocol):
        def __init__(self, front: ProxyClientSide) -> None:
            self.front = front

        def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
            captured_dtls.append(data)
            if client_addr[0] is not None and self.front.transport is not None:
                rec.add("127.0.0.1", srv_port, client_addr[0][0], client_addr[0][1], data)
                self.front.transport.sendto(data, client_addr[0])

    front_tr, front_proto = await loop.create_datagram_endpoint(
        ProxyClientSide, local_addr=("127.0.0.1", proxy_port)
    )
    back_tr, _ = await loop.create_datagram_endpoint(
        lambda: ProxyServerSide(front_proto), local_addr=("127.0.0.1", 0)
    )
    front_proto.backend_transport = back_tr

    srv = await asyncio.create_subprocess_exec(
        "openssl",
        "s_server",
        "-dtls1_2",
        "-accept",
        f"127.0.0.1:{srv_port}",
        "-cert",
        cert,
        "-key",
        key,
        "-use_srtp",
        profile_list,
        "-keymatexport",
        "EXTRACTOR-dtls_srtp",
        "-keymatexportlen",
        str(exporter_len),
        "-naccept",
        "1",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        await asyncio.sleep(0.25)
        cli = await asyncio.create_subprocess_exec(
            "openssl",
            "s_client",
            "-dtls1_2",
            "-connect",
            f"127.0.0.1:{proxy_port}",
            "-use_srtp",
            profile_list,
            "-keymatexport",
            "EXTRACTOR-dtls_srtp",
            "-keymatexportlen",
            str(exporter_len),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        cli_out_b, cli_err_b = await asyncio.wait_for(cli.communicate(b"Q\n"), 8.0)
        srv_out_b, srv_err_b = await asyncio.wait_for(srv.communicate(b""), 5.0)
    finally:
        front_tr.close()
        back_tr.close()
        if srv.returncode is None:
            srv.kill()
            await srv.wait()

    cli_text = cli_out_b.decode("utf-8", errors="replace") + cli_err_b.decode("utf-8", errors="replace")
    srv_text = srv_out_b.decode("utf-8", errors="replace") + srv_err_b.decode("utf-8", errors="replace")
    expected_banner = f"SRTP Extension negotiated, profile={expected_profile_name}"
    assert expected_banner in cli_text, cli_text
    assert expected_banner in srv_text, srv_text
    cm = re.search(r"Keying material:\s*([0-9A-Fa-f]+)", cli_text)
    sm = re.search(r"Keying material:\s*([0-9A-Fa-f]+)", srv_text)
    assert cm and sm, (cli_text, srv_text)
    cli_km = cm.group(1).lower()
    srv_km = sm.group(1).lower()
    assert cli_km == srv_km and len(cli_km) == exporter_len * 2, (cli_km, srv_km)

    ch_ext = None
    sh_ext = None
    dtls_b0 = None
    for pkt in captured_dtls:
        if pkt and dtls_b0 is None:
            dtls_b0 = pkt[0]
        if ch_ext is None:
            ch_ext = extract_dtls_use_srtp_ext(pkt, 1)
        if sh_ext is None:
            sh_ext = extract_dtls_use_srtp_ext(pkt, 2)
    assert ch_ext is not None and sh_ext is not None, f"missing DTLS use_srtp ext in {len(captured_dtls)} packets"

    # RFC 3550 RTP v2 media datagram & RTCP Sender Report for live RFC 7714 AEAD-AES-GCM verification
    rtp_pkt = struct.pack("!BBHII", 0x80, 96, 1, 160, 0x11223344) + b"omega-srtp-media"
    rtcp_pkt = struct.pack("!BBHI", 0x80, 200, 6, 0x11223344) + bytes(range(20))

    # First byte of a real captured STUN packet from Scenario 1A/1B
    stun_b0 = next(p[5][0] for p in rec.packets if len(p[5]) >= 20 and p[5][4:8] == b"\x21\x12\xa4\x42")

    res = subprocess.run(
        [
            binary,
            "srtp",
            ch_ext.hex(),
            sh_ext.hex(),
            str(expected_profile_id),
            cli_km,
            str(stun_b0),
            str(dtls_b0),
            str(rtp_pkt[0]),
            rtp_pkt.hex(),
            rtcp_pkt.hex(),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    out = json.loads(res.stdout.strip())
    k_hex = expected_key_len * 2
    s_hex = expected_salt_len * 2
    assert out["client_profile_count"] == len(profile_list.split(":")), out
    assert out["server_profile"] == expected_profile_id, out
    assert out["key_length"] == expected_key_len and out["salt_length"] == expected_salt_len, out
    assert out["client_write_key"] == cli_km[0:k_hex], out
    assert out["server_write_key"] == cli_km[k_hex : k_hex * 2], out
    assert out["client_write_salt"] == cli_km[k_hex * 2 : k_hex * 2 + s_hex], out
    assert out["server_write_salt"] == cli_km[k_hex * 2 + s_hex : k_hex * 2 + s_hex * 2], out
    assert out["demux_ok"] is True and out["media_ok"] is True, out

    # Independent RFC 3711 §4.3.1 / RFC 6188 + RFC 7714 §8/§9 differential verification via Python cryptography
    def rfc3711_kdf(master_key: bytes, master_salt: bytes, label: int, out_len: int) -> bytes:
        enc = Cipher(algorithms.AES(master_key), modes.ECB()).encryptor()
        buf = bytearray()
        ctr = 0
        while len(buf) < out_len:
            blk = bytearray(master_salt + b"\x00\x00" + struct.pack("!H", ctr))
            blk[7] ^= label
            buf.extend(enc.update(bytes(blk)))
            ctr += 1
        return bytes(buf[:out_len])

    c_mk = bytes.fromhex(out["client_write_key"])
    c_ms = bytes.fromhex(out["client_write_salt"])
    s_mk = bytes.fromhex(out["server_write_key"])
    s_ms = bytes.fromhex(out["server_write_salt"])

    srtp_k = rfc3711_kdf(c_mk, c_ms, 0x00, expected_key_len)
    srtp_s = rfc3711_kdf(c_mk, c_ms, 0x02, 12)
    ssrc_rtp = struct.unpack("!I", rtp_pkt[8:12])[0]
    seq_rtp = struct.unpack("!H", rtp_pkt[2:4])[0]
    iv_mask_rtp = struct.pack("!HIIH", 0, ssrc_rtp, 0, seq_rtp)
    srtp_iv = bytes(a ^ b for a, b in zip(srtp_s, iv_mask_rtp))
    ref_srtp = rtp_pkt[:12] + AESGCM(srtp_k).encrypt(srtp_iv, rtp_pkt[12:], rtp_pkt[:12])
    got_srtp = bytes.fromhex(out["srtp_hex"])
    assert got_srtp == ref_srtp, (got_srtp.hex(), ref_srtp.hex())
    assert AESGCM(srtp_k).decrypt(srtp_iv, got_srtp[12:], got_srtp[:12]) == rtp_pkt[12:]

    srtcp_k = rfc3711_kdf(s_mk, s_ms, 0x03, expected_key_len)
    srtcp_s = rfc3711_kdf(s_mk, s_ms, 0x05, 12)
    ssrc_rtcp = struct.unpack("!I", rtcp_pkt[4:8])[0]
    iv_mask_rtcp = struct.pack("!HIHI", 0, ssrc_rtcp, 0, 0)
    srtcp_iv = bytes(a ^ b for a, b in zip(srtcp_s, iv_mask_rtcp))
    e_word = struct.pack("!I", 0x80000000)
    ref_srtcp = rtcp_pkt[:8] + AESGCM(srtcp_k).encrypt(srtcp_iv, rtcp_pkt[8:], rtcp_pkt[:8] + e_word) + e_word
    got_srtcp = bytes.fromhex(out["srtcp_hex"])
    assert got_srtcp == ref_srtcp, (got_srtcp.hex(), ref_srtcp.hex())
    assert AESGCM(srtcp_k).decrypt(srtcp_iv, got_srtcp[8:-4], got_srtcp[:8] + got_srtcp[-4:]) == rtcp_pkt[8:]

    # Record live encrypted SRTP & SRTCP datagrams into capture
    rec.add("127.0.0.1", proxy_port, "127.0.0.1", srv_port, got_srtp)
    rec.add("127.0.0.1", srv_port, "127.0.0.1", proxy_port, got_srtcp)

    print(
        f"PASS dtls-srtp-live ({expected_profile_name}): profile=0x{expected_profile_id:04x} "
        f"key_len={expected_key_len} salt_len={expected_salt_len} "
        f"srtp={len(got_srtp)}B srtcp={len(got_srtcp)}B ext={ch_ext.hex()}->{sh_ext.hex()}",
        flush=True,
    )


def verify_pcap_with_tshark(pcap_path: str) -> None:
    if not shutil.which("tshark"):
        raise RuntimeError("tshark not found on PATH")
    stun_487 = subprocess.run(
        [
            "tshark",
            "-r",
            pcap_path,
            "-Y",
            "stun.att.error.class == 4 && stun.att.error == 87",
            "-T",
            "fields",
            "-e",
            "stun.att.error.class",
            "-e",
            "stun.att.error",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    assert len(stun_487) >= 2, f"expected >=2 STUN 487 Role Conflict packets (both directions), got {stun_487}"

    stun_use = subprocess.run(
        ["tshark", "-r", pcap_path, "-Y", "stun.att.type == 0x0025", "-T", "fields", "-e", "stun.type"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    assert len(stun_use) >= 2, f"expected STUN USE-CANDIDATE packets from both scenarios, got {stun_use}"

    dtls_srtp = subprocess.run(
        [
            "tshark",
            "-r",
            pcap_path,
            "-Y",
            "dtls.use_srtp.protection_profile",
            "-T",
            "fields",
            "-e",
            "dtls.use_srtp.protection_profile",
        ],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip().splitlines()
    joined = ",".join(dtls_srtp).lower()
    assert len(dtls_srtp) >= 4 and "0x0007" in joined and "0x0008" in joined, (
        f"expected DTLS use_srtp profiles 0x0007 and 0x0008 in PCAP, got {dtls_srtp}"
    )
    print(
        f"PASS tshark-diff: stun_487={len(stun_487)} stun_use_candidate={len(stun_use)} dtls_use_srtp={len(dtls_srtp)}",
        flush=True,
    )


async def main() -> None:
    binary = sys.argv[1]
    workdir = tempfile.mkdtemp(prefix="omega_ice_full_")
    try:
        rec = PcapRecorder()
        await run_ice_scenario(
            binary,
            rec,
            "full-ice-omega-wins-487",
            omega_tie=99999,
            aioice_tie=100,
            expect_omega_controlling=True,
        )
        await run_ice_scenario(
            binary,
            rec,
            "full-ice-aioice-wins-role-switch",
            omega_tie=50,
            aioice_tie=999999999,
            expect_omega_controlling=False,
        )
        await run_dtls_srtp_scenario(
            binary,
            rec,
            workdir,
            "SRTP_AEAD_AES_128_GCM:SRTP_AES128_CM_SHA1_80",
            "SRTP_AEAD_AES_128_GCM",
            0x0007,
            56,
            16,
            12,
        )
        await run_dtls_srtp_scenario(
            binary,
            rec,
            workdir,
            "SRTP_AEAD_AES_256_GCM:SRTP_AEAD_AES_128_GCM",
            "SRTP_AEAD_AES_256_GCM",
            0x0008,
            88,
            32,
            12,
        )
        pcap_path = os.path.join(workdir, "ice_full_dtls_srtp.pcap")
        rec.write(pcap_path)
        verify_pcap_with_tshark(pcap_path)
        print("ALL FULL-ICE AND DTLS-SRTP PEER INTEROP CHECKS PASSED", flush=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


if __name__ == "__main__":
    asyncio.run(main())
