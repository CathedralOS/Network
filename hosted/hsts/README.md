# Hosted public suffix check for HSTS

`network_hosted_hsts` computes the registrable boundary through the
[Linux libpsl provider](../psl) before calling
[the pure policy](../../clients/hsts). This requires foreign code
execution. No filesystem or network service is attached to the adapter.

Call `browser.learn(@mutable entries[..], @target, verified, now, value)`
with the unchanged authenticated HTTPS response target, trusted TLS
verification outcome, UTC Unix seconds and the first
Strict-Transport-Security field value. The caller owns the TLS proof.
Public suffixes including private hosting boundaries, literal addresses
and missing list data cannot create or remove entries.

For opt-in network navigation, use [strict_get](../navigation/#opt-in-strict-transport).
It obtains the same public suffix boundary with the cookie checks, applies
policy before every hop, and learns directly from verified response fields.

Run `make -f tests/hsts/Makefile` with OpenSSL 3, libpsl and an HSTS-enabled
curl supporting header write-out. The fixture uses a temporary certificate
and an OpenSSL listener on 127.0.0.1 port 30578. It disables proxies and
maps both test hostnames directly to loopback. Curl receives an HSTS
policy, saves it, then independently upgrades an HTTP request for a
subdomain. The Omega fixture processes the same header and checks the
same expected HTTPS origin, nondefault port and path. It separately
checks private and public suffix refusal. This comparison exercises the
policy decision. The Omega fixture has no network authority.
