# Formal proofs and where they stop

Network proves protocol security, conservation, exclusivity, and framing
invariants directly in pure Omega (`reaches none`) with
`omega --check --verify`. Every theorem listed below runs on the pinned
compiler baseline
[Omega 2965ac6a](https://github.com/CathedralOS/Omega/commit/2965ac6a1a0197449391b33f8889a96f5e6326a8).
Recheck the boundary examples when advancing the compiler pin.

## Machine-proved protocol invariants

Run `omega --check --verify <package>/build.omg` (or `make source-check`)
to re-verify every contract below.

| Protocol area | Files | Proved properties |
| --- | --- | --- |
| Network byte order | [core/internet/bytes.omg](../core/internet/bytes.omg), [tests.omg](../core/internet/tests.omg) | Exact `embed(...)` big-endian byte equations for 16/32/48/64-bit readers (`word`, `dword`, `word48`, `qword`), fixed-extent pure encoders (`encode_u16`, `encode_u32`, `encode_u48`, `encode_u64`), and universal round-trip proofs (`prove_roundtrip_u16/32/48/64`). |
| TLS 1.3, Ed25519 authentication, X25519MLKEM768 & AES-GCM / ChaCha20 | [clients/tls13/handshake.omg](../clients/tls13/handshake.omg), [clients/tls13_hybrid/hybrid.omg](../clients/tls13_hybrid/hybrid.omg), [record.omg](../clients/tls13/record.omg), [aes128_gcm.omg](../clients/tls13/aes128_gcm.omg), [aes256_gcm.omg](../clients/tls13/aes256_gcm.omg), [chacha20_poly1305.omg](../clients/tls13/chacha20_poly1305.omg), [sha256.omg](../clients/tls13/sha256.omg), [sha384.omg](../clients/tls13/sha384.omg) | Six-clause `Connection` data invariant proving non-bypassable authenticated AEAD cipher-suite selection (`0x1301` `TLS_AES_128_GCM_SHA256`, `0x1302` `TLS_AES_256_GCM_SHA384`, or `0x1303` `TLS_CHACHA20_POLY1305_SHA256` across `STATE_WAIT_EE..STATE_ESTABLISHED`), pinned Ed25519 trust anchor (`has_trusted_ca == 1`), X.509 Ed25519 CA chain + SAN verification (`cert_verified == 1`), explicit-UTC RFC 5280 §6.1.3(a)(2) validity-window verification (`has_utc_time == 0 \|\| time_verified == 1`, zero ambient clock, refused after ServerHello via `client_set_utc_time`), RFC 8446 §4.4.3 Ed25519 `CertificateVerify` signature verification (`cv_verified == 1`, over 32B SHA-256 or 48B SHA-384 transcript hash) backed by `{crypto_native}/curve25519/ed25519.omg` before `STATE_WAIT_FINISHED` / `STATE_ESTABLISHED`, and RFC 10024 `X25519MLKEM768` (`0x11EC`) strict post-quantum non-downgrade (`require_pq == 0 \|\| negotiated_group == GROUP_X25519_MLKEM768` across `STATE_WAIT_EE..STATE_ESTABLISHED`, refusing classical fallback with `ERR_PQ_DOWNGRADE`); `HybridClient` (`clients/tls13_hybrid`) linear `DecapsulationKey` + observable 2,432-byte secret wipe proof (`conn.state != STATE_WAIT_SH ==> has_pq_secret == 0`) with FIPS 203 §7.2/§7.3 validation; zero plaintext release before AEAD tag verification across all three AEADs (`open_preserving_tls` and `decrypt_record_preserving` leave caller buffer untouched on failure; `client_step`/`server_step` forbid `EV_APP_DATA` outside `STATE_ESTABLISHED`); RFC 8446 §4.1.3 TLS 1.2/1.1 downgrade-sentinel refusal; constant-time tag/MAC comparison (`ct_eq16`/`ct_eq32`/`ct_eq48`); non-wrapping 64-bit record sequence numbers; and 32B/48B `KeyUpdate` secret ratcheting with sequence reset. |
| QUIC v1/v2 RFC 9001 crypto, TLS 1.3 session, transport & varints | [clients/tls13/aes128_gcm.omg](../clients/tls13/aes128_gcm.omg), [clients/quic_native/crypto_engine.omg](../clients/quic_native/crypto_engine.omg), [session.omg](../clients/quic_native/session.omg), [stack/quic/transport.omg](../stack/quic/transport.omg), [protocols/quic/wire.omg](../protocols/quic/wire.omg), [tests.omg](../protocols/quic/tests.omg) | Table-free constant-time FIPS 197 AES-128 & NIST SP 800-38D AES-128-GCM (`{crypto_native}/aead/ghash.omg`) with erased zero-plaintext-release witness (`open_preserving`, `unprotect_long_packet` across Initial/0-RTT `EARLY`/Handshake, `unprotect_short_packet`, `unprotect_short_packet_with_update` leave caller buffer untouched on AEAD authentication failure), RFC 9001 §5.8 / RFC 9369 §3.3.3 constant-time Retry Integrity Tag verification (`compute_retry_integrity_tag`, `verify_retry_integrity_tag`), RFC 9001/9369 header-protection bounds (`pn_length in 1..4`, coalesced `packet_extent <= datagram.length`, HP-preserving `derive_updated_packet_keys`), `ResumptionTicket` data invariants (`ticket_len in 1..512` and valid AEAD suite whenever `valid`), ten-clause `QuicSession` data invariant enforcing non-bypassable authenticated AEAD suite selection (`CIPHER_AES128_GCM` or `CIPHER_CHACHA20_POLY1305` across `STATE_WAIT_EE..STATE_ESTABLISHED`), Ed25519 CA pin, X.509 SAN DNS, explicit-UTC RFC 5280 validity window, and RFC 8446 §4.4.3 `CertificateVerify` (bypassed ONLY when `psk_accepted == 1`, which itself proves `has_psk == 1`, enforcing full Ed25519 authentication on any PSK-rejection fallback), `early_data_accepted == 1 ==> psk_accepted == 1`, `early_keys_ready == 1 ==> has_psk == 1` + valid AEAD cipher, valid 1-RTT TX/RX keys (`app_keys_ready == 1`) before `STATE_ESTABLISHED`, and bounded Retry/VN/Key-Update/ticket state flags, RFC 8446 §4.6.1 / RFC 9001 §4.6 `client_begin_0rtt` (explicit `ticket_age_ms`, zero ambient clock), `send_0rtt_stream_packet` (`STATE_WAIT_SH && early_keys_ready == 1` gate), `server_accept_initial_with_psk` (constant-time PSK binder `ERR_BAD_PSK_BINDER` refusal), `server_issue_session_ticket` (`STATE_ESTABLISHED && has_resumption_master == 1`), `server_receive_0rtt_packet` (`early_keys_ready == 1` gate), and 1-RTT `NewSessionTicket` RFC 9001 §4.6.1 `max_early_data_size == 0xffffffff` validation, single-Retry anti-loop & non-poisoning contracts (`client_handle_retry`: `old(retry_received) == 0 \|\| !result.ok`, forged Retry leaves state/flag untouched), single-VN & anti-echo contracts (`client_handle_version_negotiation`), RFC 9001 §6 1-RTT Key Update forgery-resistance contracts (`initiate_key_update` refuses before `STATE_ESTABLISHED` or while pending; `receive_1rtt_packet` proves `ERR_BAD_AEAD` leaves `key_phase`, `rx_key_phase`, `key_update_pending`, and `key_update_count` strictly unchanged), bounded 4 KiB bitmapped Handshake `CRYPTO` reassembly (`client_feed_datagram`), pre-`STATE_ESTABLISHED` refusal on `send_stream_packet`, `send_ack_packet`, and `receive_1rtt_packet`, RFC 9000 §14.1 1,200-byte Client Initial minimum, RFC 9000 §8.1 3x anti-amplification ceiling before path validation (`!address_validated ==> bytes_sent <= 3 * bytes_received`), RFC 9000 §4.5 immutable stream `FINAL_SIZE_ERROR`, RFC 9000 §4.1 `MAX_DATA` / `MAX_STREAM_DATA` flow-control bounds, RFC 9002 PTO backoff and NewReno `cwnd >= min_cwnd`, and RFC 9000 §16 62-bit varint minimal-width encoding and decode-encode round-trip proofs (`prove_varint_roundtrip`). |
| HTTP/1.1 framing & injection | [clients/http/server.omg](../clients/http/server.omg), [streaming.omg](../clients/http/streaming.omg) | RFC 9112 §6.3 `Content-Length` + `Transfer-Encoding` mutual exclusion and duplicate-`Content-Length` smuggling refusal, mandatory HTTP/1.1 `Host` header, `HEAD`/204/304 zero-body enforcement, and CWE-113 CRLF/control-character injection refusal on encoded headers. |
| HTTP/2 HPACK, client DATA flow-control & server state machine | [protocols/http2/hpack.omg](../protocols/http2/hpack.omg), [clients/http/http2/session.omg](../clients/http/http2/session.omg), [request.omg](../clients/http/http2/request.omg), [server.omg](../clients/http/http2/server.omg) | RFC 7541 dynamic table memory ceiling (`used <= capacity <= 4096`, `count <= 128`, `head < 128`, `cursor < 4096`), permanent error poisoning (`result == OK || context.failed`), exact block consumption (`consumed == encoded.length`), RFC 9113 §8.2.2 client forbidden-header and uppercase/CRLF refusal (`prepare_request`: `9 <= size <= 8704`), exact client outbound `DATA` flow-control credit conservation (`write_data`: `embed(peer.connection) + embed(result) == embed(old(peer.connection)) + 9` and `embed(peer.stream_sent) + 9 == embed(old(peer.stream_sent)) + embed(result)` with `MAX_FRAME_SIZE = 16384` clamping and pre-`HEADERS`/post-`END_STREAM`/zero-window refusals), RFC 9113 §3.4 server connection preface gate (no frame events before verified 24-byte preface), monotonic `last_stream_id`, odd client stream ID parity (`stream_id % 2 == 1`), RFC 9113 §6.9.1 `2^31 - 1` send-window overflow refusal, monotonic receive-window deduction, and bounded `DATA` payload spans. |
| RFC 9204 Dynamic QPACK | [protocols/http3/qpack_dynamic.omg](../protocols/http3/qpack_dynamic.omg) | Eight-clause `table_valid` invariant (`used_size <= capacity <= max_capacity <= 16384`, `live_count <= 256`, FIFO conservation `embed(dropped_count) + embed(live_count) == embed(insert_count)`, empty-table `used_size == 0`), atomic capacity refusal, monotonic `insert_count`, bounded untrusted encoder-stream execution (`consumed <= input.length`, `instructions <= MAX_ENCODER_STEPS`), RFC 9204 §4.5.1.1 Required Insert Count blocking/completeness (`Blocked ==> ric > insert_count`, `Complete ==> ric <= insert_count`), and fail-closed zeroed output on every non-`Complete` header block. |
| DNS name compression | [protocols/dns/wire.omg](../protocols/dns/wire.omg), [service.omg](../protocols/dns/service.omg) | RFC 1035 compression pointer cycle exclusion (strictly decreasing run ceiling, max 32 jumps, max 127 non-root labels), strict forward progress (`result.status == OK ==> result.end > start && result.end <= bytes.length`), and expanded label bounds (`1 <= size <= 255`). |
| X.509 ASN.1 DER parsing, RFC 5280 validity & TLS/DTLS protection framing | [protocols/tls/x509.omg](../protocols/tls/x509.omg), [protocols/tls/protection.omg](../protocols/tls/protection.omg) | Strict minimal-DER TLV bounds and forward progress (`result.ok ==> header_start == position && embed(value_start) >= embed(position) + 2 && value_start <= end <= limit && end > position`, rejecting indefinite BER `0x80` and non-minimal lengths), RFC 5280 §4.1.1.2 outer/inner `signatureAlgorithm` OID equality enforcement, overflow-free RFC 5280 §4.1.2.5 `UTCTime` (1950–2049 pivot) and `GeneralizedTime` Gregorian civil-to-Unix-epoch conversion (`days_from_civil` exact bounds `[-719468, 2932961]`), proved window ordering (`!has_valid_window \|\| not_before_unix <= not_after_unix`), fail-closed `is_valid_at` gate (`valid && has_valid_window && not_before_unix <= now_unix <= not_after_unix`), proved slice containment for `tbs_der`, `pubkey_bytes`, and `signature_bytes`, fail-closed full `reset_cert` zeroing on invalid certificates (preventing partial `is_ca`/SAN/extension leakage), and bounded `version` (1..3), `san_count <= 32`, and `extension_count <= 64`; plus pure RFC 8446 / RFC 6347 / RFC 9147 protection framing (`encrypted_extensions_has_early_data` ext 42 scanning, exact `dtls12_epoch_seq` mathematical equation `embed(result) == embed(epoch) * 2^48 + embed(sequence % 2^48)`, `dtls13_hkdf_expand_block1` RFC 9147 §5.9 `"dtls13"` label prefix bounds, `dtls13_unified_header_info` CID rejection and header/ciphertext/total extent containment, `dtls13_reconstruct_seq` 48-bit wraparound ceiling `<= 0xffffffffffff`, and `dtls_handshake_hello_info` 12-byte DTLS handshake header + `supported_versions`/`pre_shared_key` parsing). |
| High-BDP TCP, RFC 6675 SACK & scalable socket pools | [stack/endpoints/tcp_window/scoreboard.omg](../stack/endpoints/tcp_window/scoreboard.omg), [scalable.omg](../stack/endpoints/tcp_window/scalable.omg), [stack/sockets/syn_cookie.omg](../stack/sockets/syn_cookie.omg), [stack/sockets/scalable.omg](../stack/sockets/scalable.omg) | RFC 6675 §5 window discipline (`pipe >= min(cwnd, peer_window) ==> SEG_NONE`), single-shot rescue-retransmit exclusivity (`SEG_RESCUE_RETRANSMIT ==> sb.rescue_sent`), `SEG_NEW_DATA ==> start == snd_nxt`, `sb.count <= MAX_RANGES` across coalescing/merging, `open` power-of-two ring geometry and atomic refusal, `embed(rx_space_bytes) <= embed(rx.capacity)`, `write`/`read` ring bounds and frame preservation, RFC 2018 RX SACK recency (`sack_count <= 4`), 20..1480-byte segment bounds on `poll_one` / `poll_batch`, RFC 4987 stateless SYN cookie MSS quantization and validity/age bounds (`valid ==> 536 <= mss <= 1460 && age_buckets <= 1`), and caller-sized socket pool monotonic clock, atomic refusal, zero-slot SYN cookie flood defense (`ADMIT_SYN_COOKIE ==> slot_index == slots.length && active_slots == old(active_slots) && serial == old(serial)`), high-water monotonicity (`high_water >= active_slots`), handle generation binding, and bounded owner revocation reclamation (`result <= slots.length`). |
| IPv4/IPv6 fragment reassembly | [stack/reassembly/reassembly.omg](../stack/reassembly/reassembly.omg) | Monotonic clock and backward-timestamp refusal (`advance`), sound overlap-index witness (`overlap`), RFC 5722 strict IPv6 overlap quarantine (`version == 6 ==> OVERLAP && flow.rejected == OVERLAP`), zero-corruption IPv4 exact-duplicate handling, permanent datagram quarantine (including fail-closed refusal of corrupted `flow.rejected == COMPLETE`), RFC 7112 IPv6 first-fragment TCP header check, unconditional slot reclamation on publication, and `20 <= length <= Capacity + 256` reassembled output bounds. |
| Strict URL target, host & path parsing | [protocols/url/target.omg](../protocols/url/target.omg), [host.omg](../protocols/url/host.omg), [path.omg](../protocols/url/path.omg), [syntax.omg](../protocols/url/syntax.omg) | Explicit 8,192-byte budget refusal (`input.length > 8192 ==> status == LIMIT`), host-kind exclusivity (`bracketed ==> kind in {0, IPV6}`, `!bracketed ==> kind != IPV6`), canonical IPv6 render bounds (`1 <= host.length <= 40`), RFC 3986 path normalization output containment (`result <= output.length`), `service_authority` 259-byte ceiling and domain-only gate, non-zero port and exact `host`/`authority`/`origin`/`path` length invariants across `prepare` and `redirect`, and `secure_websocket` (`wss://`) non-downgrade (`OK ==> tls && host_kind == DOMAIN`). |
| Display-filter query VM, regex, session Protobuf framing, persistent index & bitmask pre-filtering | [analysis/query/display.omg](../analysis/query/display.omg), [term.omg](../analysis/query/term.omg), [regex.omg](../analysis/query/regex.omg), [analysis/packet/inspect.omg](../analysis/packet/inspect.omg), [analysis/conversations/packet_index_wire.omg](../analysis/conversations/packet_index_wire.omg), [tools/inspect/views/session/session.omg](../tools/inspect/views/session/session.omg), [session_commands.omg](../tools/inspect/views/session/session_commands.omg) | Bounded Thompson-NFA regex budgets (`validate`/`matches ==> 0 < pattern.length <= 128`, `matches ==> text.length <= 1024`, `compile_branch`: `count <= 62` and fail-closed zeroing on invalid branches), exact `u128` arithmetic with fail-closed subtraction underflow and division/modulo-by-zero refusal (`apply_arith`), strict 2,048-byte expression and 64-instruction bytecode ceilings (`parse`: `count <= 64`, `source.length > 2048 ==> !valid`), fail-closed evaluation of invalid or over-budget programs across all `matches*` entrypoints, postfix VM stack underflow/overflow refusal (`apply` and `apply_mask_step` return `MAX_INSTRUCTIONS + 1` sentinel), sound De Morgan dual protocol-bitmask abstract interpretation (`required_protocol_mask` with proved `combine_and`/`combine_or`/`combine_not` lattice laws, single-bit `single_protocol_bit`, and fail-closed `0` on `COUNT`/ambiguous/invalid programs), proved `inspected <= idx` (`inspected + skipped == scanned`) accounting in indexed `--session` queries, pure `reaches none` binary Protobuf `Request` wire decoding (`parse_protobuf`: canonical <=10-byte varint forward progress, exact single-`oneof` submessage fit, proved `expr_start <= expr_end <= frame.length`, positive packet/flow IDs, `start_time <= end_time`, and bounded page/slice limits), and pure `reaches none` `OMGIDX01` persistent index wire coding (`expected_file_size` exact closed-form equation `192 + indexed * 64 + flows_count * 192 + 16 <= MAX_FILE_BYTES`, `decode_header` magic/version/flag/capacity/order/count bounds, `header_satisfies_request` fingerprint & truncation-aware capacity compatibility, exact order-preserving `i64 <-> u64` offset bijection, reserved-byte/flag refusal on `decode_entry`/`decode_flow`, and terminating 128-bit streaming checksum verification). |
| PCAP & PCAPNG capture readers | [analysis/capture/pcap/pcap.omg](../analysis/capture/pcap/pcap.omg), [record.omg](../analysis/capture/pcap/record.omg), [analysis/capture/pcapng/pcapng.omg](../analysis/capture/pcapng/pcapng.omg), [blocks.omg](../analysis/capture/pcapng/blocks.omg), [options.omg](../analysis/capture/pcapng/options.omg), [secrets.omg](../analysis/capture/pcapng/secrets.omg) | Strict monotonic cursor progress on every `Packet` and `Metadata` record (`reader.position > old(reader.position)` in both PCAP and PCAPNG, preventing infinite-loop capture stalls on crafted inputs), non-zero PCAP `snaplen` (`reader.position == 24 && reader.format.snaplen > 0`), `captured <= snaplen` and exact frame consumption (`result.offset <= reader.position && result.captured == reader.position - result.offset`), PCAPNG 32-bit block alignment (`(block.end - block.start) % 4 == 0`), minimum 12-byte block length and exact 4-byte matching trailer offset (`block.end - block.trailer == 4`), strict `>= 4`-byte forward progress per TLV option (`result.next - pos >= 4`), exact 16-byte DSB secrets-payload offset (`result.offset - block.start == 16`), and valid registered IDB interface index witness on every packet (`result.interface_id < reader.count && result.interface_id < 32`). |
| L2–L3 tunnel, VPN, infra, L7 wire dissectors & TCP stream reassembly | [protocols/tunnel/encap.omg](../protocols/tunnel/encap.omg), [vpn.omg](../protocols/tunnel/vpn.omg), [infra.omg](../protocols/tunnel/infra.omg), [protocols/app_wire/rpc_db.omg](../protocols/app_wire/rpc_db.omg), [remote_mail.omg](../protocols/app_wire/remote_mail.omg), [media_dtls.omg](../protocols/app_wire/media_dtls.omg), [analysis/dissector/service_stream.omg](../analysis/dissector/service_stream.omg) | Proved header/payload containment and exact wire identities across all 22 L2–L3 and L7 dissectors: MPLS (`1..8` labels, `4 <= header_length <= bytes.length`), GRE (`4 <= header_length <= bytes.length`), VXLAN (`8 <= bytes.length`), Geneve (`<= 16` options), TUN/tun_pi, WireGuard exact message-type lengths (`INITIATION == 148`, `RESPONSE == 92`, `COOKIE == 64`, `TRANSPORT >= 32 && encrypted_length == bytes.length - 16`), IPsec ESP/AH (`icv_length == header_length - 12`), IKEv2 (`header_offset in {0, 4}`, `major_version == 2`, `28 <= declared_length <= bytes.length - header_offset`), DHCPv6 (`<= 32` options), LLDP mandatory Chassis/Port/TTL presence and `Span` containment for all 4 string fields, BGP-4 (`19 <= length <= bytes.length`), Radiotap (`8 <= rt_length <= bytes.length`), gRPC (`total_length - 5 == message_length`), Protobuf (`<= 32` fields, forward-progress varints), PostgreSQL (`query`/`user`/`database` `Span` containment), MySQL (`server_version`/`query` `Span` containment), SMB2/3 (`>= 64` bytes with NetBIOS split-boundary `SHORT` detection), SSH-2 banner & KEXINIT (all 10 version/algorithm-list `Span`s contained), SMTP/IMAP/SOCKS5 (`verb`/`tag`/`arg`/`address` `Span`s contained), SIP (`method`/`uri`/`call_id`/`cseq` `Span`s contained), RTP/RTCP, and DTLS (`total_length - 13 == length`, `content_type in 20..23`, valid DTLS version); plus pure `reaches none` directional TCP stream reassembly with bounded out-of-order segment buffering (`service_stream.omg`: `used <= 8192`, `ooo_count <= 8`, `ooo_used <= 8192`, exact byte conservation `used == old(used) - count` on `consume_prefix`, non-mutation on both in-order and queued OOO retransmissions `APPEND_DUPLICATE ==> used == old(used) && next_seq == old(next_seq)`, non-mutation on OOO queuing `APPEND_BUFFERED ==> appended == 0 && used == old(used) && next_seq == old(next_seq)`, bounded `drain_ooo_contiguous` hole-closing merges with full `ooo_used == 0` arena reclamation, full zeroing on overflow `APPEND_OVERFLOW ==> used == 0 && segments == 0 && ooo_count == 0 && ooo_used == 0`, terminating `flush_next_ooo` unrecovered-gap recovery, and monotonic `gaps`/`overflows`/`duplicates`/`reordered` accounting). |
| Stateful DHCPv6 client (RFC 8415) | [clients/dhcpv6/wire.omg](../clients/dhcpv6/wire.omg), [client.omg](../clients/dhcpv6/client.omg) | Type-level `Duid` (`length <= 64`) and `DecodedMessage` (`dns_count <= 4`) invariants, proved 24-bit XID (`xid <= 0xffffff`) and strict TLV containment across top-level, `IA_NA`, and nested `IAADDR` sub-options with fail-closed non-zero `STATUS_CODE`, monotonic client clock (`c.now >= old(c.now)`) and backward-clock non-mutation (`EV_CLOCK`), zero phase/clock mutation on rejected or ignored messages, proved `PHASE_BOUND` lease ordering (`active && t1_deadline <= t2_deadline <= valid_deadline && preferred_deadline <= valid_deadline && dns_count <= 4`), and proved lease deactivation after `RELEASE` (`PHASE_IDLE ==> !lease.active`). |
| Full ICE (RFC 8445), DTLS-SRTP (RFC 5764/7714) & STUN ICE/error builders | [clients/ice/agent.omg](../clients/ice/agent.omg), [clients/ice/dtls_srtp.omg](../clients/ice/dtls_srtp.omg), [clients/ice/srtp.omg](../clients/ice/srtp.omg), [protocols/stun/wire.omg](../protocols/stun/wire.omg) | Pure `reaches none` 31-bit candidate priority ceiling (`candidate_priority <= 0x7fffffff`), complete 5-way RFC 8445 §7.3.1.1 role-conflict partition (`CONFLICT_NONE` / `CONFLICT_SWITCH_ROLE` / `CONFLICT_REPLY_487`), exact candidate count conservation and non-mutation on refusal (`add_local_candidate`, `add_remote_candidate`), bounded sorted checklist (`pair_count <= 32`, `selected_pair == MAX_PAIRS` reset on `form_checklist`/`set_role`/`switch_role`), guarded `next_check`/`on_check_response`/`nominate_pair` transitions (cannot nominate non-`PAIR_SUCCEEDED` pairs or mutate `selected_pair` on refusal), monotonic RFC 7675 `refresh_consent` and fail-closed `consent_expired`; proved RFC 5764 `use_srtp` encode/decode bounds (`profile_count in 1..8` on `OK`, `0` on refusal), `slice_srtp_keys` key/salt length and exporter containment (`key_length == 0 && salt_length == 0` on refusal), exact biconditional RFC 5764 §5.1.2 / RFC 7983 `demux_datagram` ranges (`STUN 0..3`, `DTLS 20..63`, `RTP/RTCP 128..191`); proved RFC 7714 SRTP/SRTCP AEAD-AES-128-GCM & AEAD-AES-256-GCM contracts (`derive_session_keys` / `init_raw_session` exact profile+key+salt length gate, `rtp_header_length` CSRC+extension slice containment `0 \|\| 12..=pkt.length`, RFC 3711 §3.3.2 `replay_commit` monotonic `highest` and strict non-mutation on refusal, `unprotect_rtp`/`unprotect_rtcp` commit-after-AEAD-auth proof leaving `highest` and `bitmap` strictly unchanged on `AUTH_FAILED`/`REPLAY`/`INVALID`, `protect_rtp`/`protect_rtcp` wire output containment and §13.1 lifetime ceilings, and `clear_context` `!ctx.active` deactivation); and STUN `ice_request`/`error_response` output containment and 4-byte alignment; verified live against `aioice`, OpenSSL 3 DTLS 1.2 `-use_srtp`, independent Python `cryptography` AES-GCM, and TShark. |

## Where the functional proofs stop

These boundaries were observed on Omega `3e610ba3`–`2965ac6a`. Each
section records the exact construct that stopped verification and the design
used to keep the contract sound without weakening any obligation.

### Post-state indexing on `@mutable [u8]` slices

On an immutable slice `@[u8]`, postconditions can index `bytes[at]` once
guarded by `at < bytes.length`. On a mutable slice `@mutable [u8]`, the
checker rejects `old(bytes.length)` (`expected u64, got ()`) and fails to
prove `bytes[at]` extent bounds in `ensures`, even when guarded by
`at < bytes.length`:

```omega
machine put_u16(bytes: @mutable [u8], at: u64, value: u16)
    requires at + 2 <= bytes.length
    ensures bytes[at] == ((value / 256) as u8)
{
    bytes[at] = (value >> 8) as u8;
    bytes[at + 1] = (value & 255) as u8;
}
```

Verification fails with `contract index is not proved within its collection extent`.
To prove byte-exact encoding contracts, [bytes.omg](../core/internet/bytes.omg)
and [wire.omg](../protocols/quic/wire.omg) expose pure encoders returning
fixed-extent arrays (`[u8; 2]`, `[u8; 4]`, `[u8; 6]`, `[u8; 8]`, and
`EncodedInteger { width, bytes: [u8; 8] }`) whose postconditions check every
output byte, while `@mutable [u8]` writers (`put`, `put32`, `put48`, `put64`)
remain thin wrappers over them.

### Multi-byte `embed(...)` carrier width (`Incomplete code 36`)

Readers (`word`, `dword`, `word48`, `qword`, and QUIC `number`) discharge
flat full-width `embed(...)` byte-reconstruction equations directly because
their executable body writes the exact sum. Encoders hit
`Incomplete code 36 (literal operand outside the carrier)` if a single
postcondition asks the prover to invert a flat 32-, 48-, or 64-bit `embed`
sum across chained shifts:

```omega
// Fails with Incomplete code 36 on 32/48/64-bit flat sums:
ensures embed(result[0]) * 16777216 + embed(result[1]) * 65536
      + embed(result[2]) * 256 + embed(result[3]) == embed(value)
```

Euclidean division (`(v / 256) * 256 + (v % 256) == v`) discharges cleanly
at 16-bit granularity. `encode_u32`, `encode_u48`, `encode_u64`, and QUIC
`encode_four` / `encode_eight` therefore state hierarchical 16-bit limb
equations (`embed(r[0]) * 256 + embed(r[1]) == embed(limb)`), which
compose cleanly into universal round-trip proofs in
[core/internet/tests.omg](../core/internet/tests.omg) and
[protocols/quic/tests.omg](../protocols/quic/tests.omg). Similarly,
subtraction inside multiplication (`(embed(b0) - 64) * 256 == embed(v)`)
is avoided in favor of additive form (`embed(b0) * 256 + embed(b1) == embed(v) + 16384`),
and prefix-tag bounds stay in `u8` (`b0 >= 128 && b0 < 192`) rather than
strict inequalities over `embed(b0)`.

### `old(...)` across mutually recursive tail calls (and resolved `#30816`)

1. **Resolved on Omega `2965ac6a` (`#30816`):** Earlier Omega pins (`d3136856`)
   rejected `old(bool8)` and `old(place) in Enum::Case` (`StructuralCaseSubject`).
   Both are now fixed upstream ([Omega #30816](https://github.com/CathedralOS/Omega/issues/30816)),
   unblocking `Cryptography 7409b88` alongside Omega `2965ac6a`.
2. **`old(...)` across mutually recursive tail calls:** Loops expressed as
   mutually recursive tail-calling machines (such as `evict_loop`/`step_evict`,
   `compact_step`/`compact_one`, and `feed_loop`/`step_instruction` in
   [qpack_dynamic.omg](../protocols/http3/qpack_dynamic.omg)) cannot carry
   `old(table.field)` across tail calls. A non-recursive entry wrapper binds
   `[erased]` scalar anchors (`e_max`, `e_cap`, `e_ins`) once and threads them
   into the recursive contracts to prove monotonicity and frame preservation.

### `match` joins over mutated structs and enum tags

When a machine mutates a `@mutable` struct inside one arm of an inline
`match` and joins before returning, the checker drops field-value and enum-tag
correlations across the join (for example, `ep.phase = match listen { ... }`
or mutating `flow` inside `match item.span.offset == 0 { ... }`). Moving
branch-local mutations into terminal `transition` dispatch to dedicated
successor machines (`apply_open`, `finish_listen`/`finish_active`,
`commit_write`/`commit_read`, `save_first`/`save_after_header`) preserves
exact field and variant facts without weakening contracts.

### Saturating arithmetic opacity and dynamic-slice quantification

Saturating operators (`+|`, `-|`) are opaque to exact equality goals in
`ensures` (for example, `raw_len +| 32 == used_size`). Where exact
conservation is required, code proves the upper bound first and uses exact
`+` / `-` or `embed(...)` sums.

Finally, Omega contracts on `2965ac6a` do not provide a general `forall`
quantifier over arbitrary-length dynamic slices `@[u8]`. Byte-for-byte
content properties (such as ring-buffer payload fidelity across wrap-around,
full reassembled payload byte identity, and decrypted HTTP/2 / HTTP/3 record
streams) are therefore verified through a layered combination of:

- fixed-extent / erased-index formal proofs for arithmetic, bounds, state
  machines, and cryptographic tag checks (`omega --check --verify`);
- Native and Psi agreement across all standalone pure packages
  (`omega build --compare-tests`);
- adversarial fuzz corpora ([tests/fuzz](../tests/fuzz/)); and
- independent differential comparisons against OpenSSL 3, TShark, nginx,
  ngtcp2, Unbound, dnsmasq, Mosquitto, coturn, and the Linux kernel TCP/IP
  stack ([docs/verification.md](verification.md)).

### Psi interpretation of `FieldAccess::External` secret wiping (resolved `#30881`)

On Omega `d3136856`, `omega build --compare-tests` aborted on the Psi engine
when interpreting `Cryptography/native/wipe.omg` (`FieldAccess::External`
observable writes; [Omega #30881](https://github.com/CathedralOS/Omega/issues/30881)).
On Omega `2965ac6a`, `#30881` is resolved: [clients/tls13_hybrid](../clients/tls13_hybrid/README.md)
now runs inside `make verify` with full Native and Psi `--compare-tests`
agreement (1/1 Native+Psi) alongside its six-target `omega --check --verify`
and native [tests/native_tls13](../tests/native_tls13/Makefile) checks.
