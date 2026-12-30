# Public suffix boundary

`network_hosted_psl` binds the built-in public suffix list from
`libpsl.so.5` on Linux x86-64. It requires foreign code execution, with
no file, update or network service. Keep the installed list current,
including private suffixes, and invalidate stored domain cookies when
a boundary changes.

Begin at [site.omg](site.omg). `registrable` validates the host and
tests each suffix from longest to shortest. [build.omg](build.omg)
binds these checks to the local provider.

Pass successful canonical ASCII [URL targets](../../protocols/url).
`site.registrable` returns the length of the rightmost registrable domain
in the host. For example, `shop.example.co.uk` returns 13 for
`example.co.uk`. Zero indicates a literal, public suffix, invalid input or
an unavailable built-in list. Supply that result unchanged as
`cookie.Context.registrable` for the target receiving the Set-Cookie field.
Zero disables Domain cookies. The runtime shared library must be installed
to launch a linked program.

`site.same_site` compares two HTTP(S) targets by scheme and registrable
domain, falling back to exact canonical hosts for a zero result. It
ignores port. This pairwise check alone does not establish cookie policy
for an ancestor chain, opaque initiator or redirect history.

Run `make psl` from the root. The [native fixture](../../tests/psl/main.omg)
checks private tenant boundaries, wildcard suffixes and exceptions,
scheme differences, literals, A-labels and cookie-domain enforcement
without contacting any site.
