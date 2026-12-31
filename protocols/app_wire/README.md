# RPC, Database, Mail, Proxy, Media, and DTLS Wire Codecs

Pure (`reaches none`), formally verified L7 wire decoders for production
RPC, database, remote-access, mail, proxy, media, and datagram-TLS protocols.
All spans and lengths are proved within caller-supplied input slices.

## Modules

- [rpc_db.omg](rpc_db.omg): gRPC Length-Prefixed-Message framing + Protobuf
  wire-format field scanner, PostgreSQL v3 (SSLRequest, StartupMessage, and
  tagged messages), MySQL (v10 server greeting, commands, OK/ERR/EOF), and
  SMB2/SMB3 64-byte headers (with optional NetBIOS session framing).
- [remote_mail.omg](remote_mail.omg): SSH-2 identification banner, binary
  packet framing, and `SSH_MSG_KEXINIT` algorithm name-lists; SMTP commands
  and numeric replies; IMAP tagged/untagged lines; SOCKS5 method greeting,
  selection, and request/reply framing.
- [media_dtls.omg](media_dtls.omg): RTP (RFC 3550 with CSRC and extension
  headers), RTCP (SR/RR/SDES/BYE/APP), SIP (RFC 3261 start-line, Call-ID,
  CSeq), and DTLS 1.0/1.2/1.3 records + cleartext handshake headers.
- [tests.omg](tests.omg): Native + Psi unit and refusal tests.

## Verification

```sh
omega --check --verify protocols/app_wire/build.omg
make check-protocols/app_wire
```
