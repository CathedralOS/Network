# Select a verification path

Start at the root with `make -j2 verify`. Pure package tests live beside
the machines they exercise. This directory contains cross-package fixtures
and checks against independent peers.

| Question | Entry |
| --- | --- |
| Can I replay the same exchange? | [Deterministic replay](replay/) |
| Does a report agree with TShark? | [Differential comparisons](differential/) |
| How does it scale? | [Benchmarks](benchmarks/) |
| Which hosted peers and libraries do I need? | [Verification guide](../docs/verification.md) and [suite](peers/Makefile) |
| Can I run the stack against another implementation? | [Linux sockets](tcp_linux/sockets.md) and [Cathedral guest](../examples/cathedral/) |

Use local fixtures and isolated peers. Check the [evidence matrix](../docs/frontier.md)
before generalizing from a passing test.
