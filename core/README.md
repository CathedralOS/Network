# Shared byte operations

[Internet](internet/) owns byte order, checksums and bounded spans used by
multiple [wire formats](../protocols/). Keep protocol-specific lengths
and acceptance rules with the protocol. Host I/O belongs at the caller.
