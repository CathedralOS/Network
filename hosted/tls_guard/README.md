# TLS isolation for the native HTTPS and WSS providers

This Linux x86-64 package is an internal dependency of [HTTP](../http/)
and [WSS](../wss/). Applications should use their typed entry points.
Only trusted provider code owns the GObject reference returned by
`message` and must release it. The factory takes bounded NUL-terminated
arrays and the provider's live GCancellable. This reference must be
the same one passed to the send or upgrade operation and must outlive
its completion. Applications must never supply native handles.

A fresh SoupSession alone cannot isolate one trust policy from another.
The glib-networking 2.80 GnuTLS client has a process-wide session cache.
A private CA used for one call must never authorize sending a later
request that selects system trust. Checking the certificate only after
the response arrives is too late to protect the request.

The factory checks for the required TLS properties and attaches one
SoupMessage network-event handler before returning a message. Failure
to find the properties or attach the handler prevents sending. The
callback receives only GLib-owned arguments.

- At TLS_HANDSHAKING, turn off session resumption and check the setting.
- At TLS_HANDSHAKED, reject an enabled setting, reported ticket reuse,
  missing peer certificate or certificate errors. Close an unacceptable
  stream synchronously before the provider writes HTTP application data.

The second check matters because disabling ticket storage in the tested
backend does not suppress all lookups. Other users of GIO in the same
process can therefore cause a connection to fail. Keep unrelated native
clients in separate processes when they need independent TLS state.
The guard does not partition the host's shared cache or prevent ticket
offers made during a handshake.

The provider contract here is libsoup 3.6.5 and glib-networking 2.80.1
with GnuTLS. In this libsoup version the original message receives the
TLS events on both direct and CONNECT paths, synchronously around
the handshake, including when transport I/O is asynchronous. A batch can
multiplex requests on one authenticated connection under one trust
policy. Check this ordering and the property semantics when changing
providers. Never install a certificate exception callback.

The [HTTPS fixture](../../tests/streaming/) enables TLS 1.3 session
tickets on nginx. The exact log checks that accepted calls used fresh
handshakes and that no system-trust POST, GET or batch target reached
the server after a successful private-CA POST. The independent [WSS
fixture](../../tests/wss/) checks that websocketd sees no second upgrade
under system trust after a private-CA connection.

## Numeric transport and DNS identity

[pinning.omg](pinning.omg) constructs a private session for one numeric
destination. The caller validates the family, octets, scope, grant and
port first. The construct-only GObject property must read back the exact
socket address. Pair that session with `routed_message(token, method, uri, true)`.
The message owns the DNS identity derived from its original URI. In
addition to the resumption guard, a second callback installs that identity
on GIO before the handshake and verifies it again after handshaking.
Failure to install either callback prevents submission. The caller
owns one reference to each successful object.

The [HTTP pool](../../tests/pinned_pool/) and [WSS](../wss/) integration
tests cover both address families and rejection of an IP-only certificate.

## Preventing an automatic second request

In libsoup 3.6.5, `SOUP_MESSAGE_NO_REDIRECT` leaves 421 requeue enabled
even on POST. Its synchronous and asynchronous send paths also copy
responses expected to be requeued into a growing memory stream before
returning a body to the caller. See `expected_to_be_requeued` and
`misdirected_handler` in `soup-session.c`.

[replay.omg](replay.omg) disables SoupAuthManager on each application
message and checks that the feature is disabled. HTTP 401 and 407 then
use the ordinary bounded reader. A `got-headers` handler cancels on 421
before body spooling. A second handler cancels on any unexpected
`restarted` event. Both closures are bound to the operation's
GCancellable. No Omega state crosses into the native signal.

A 421 fails the operation instead of returning a readable body. The
batch and pool use one cancellation token per group so this can stop
other work sharing that group. Errors cannot prove a write was never
processed. Any subsequent request needs a separate authority decision.
This guard covers application messages including WSS upgrades.

For explicit proxy use, libsoup creates a separate CONNECT message on
the same session. The private one-request session installs a
`request-queued` handler before submission. In the supported provider
the guarded application message has SoupAuthManager disabled and the
internal message starts with default features. Only the latter can take
the single prebuilt `got-headers` closure. A proxy refusal, challenge
or misdirected request cancels the operation before requeue. The
operation owns a reference until completion, even when opening the
tunnel fails before the internal message is queued. Verify this feature
and signal ordering with the peer tests when changing providers.

[tests/http_retry](../../tests/http_retry/) runs against nginx. It
observes one wire request each for buffered GET, batched GET, streaming
POST and WebSocket upgrade despite a 421 on every path. Rate-limited
401 and 407 challenges exceed 32-byte caller budgets and must hit LIMIT
before the server finishes transmitting. A final authenticated GET
must still succeed. Two socat listeners leave an HTTP/1.1 connection
open after a 421 or 407. Each must receive one CONNECT without
credentials. Run `make -f tests/http_retry/Makefile trace` for connection
and close accounting.
