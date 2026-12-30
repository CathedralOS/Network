# Native Git v2 recording

Run `make inspect` then `make -f tests/differential/Makefile git-lines`
from the repository root. [The comparison](check.mk) uses TShark to
identify each data line's declared length, every flush and delimiter,
and the pack sideband codes. Group observations by TCP stream and
completion packet. [The recording](v2.pcap.gz) has 60 complete lines
over two connections. Some payloads start a full TCP segment after
their four-byte prefix. Other segments complete several lines.
The ordered replay check selects connections 1 and 41 by their first
packet numbers and compares each event to the capture-wide report,
including the two sideband lines ending in packet 80.

[Malformed packet lines](issues.awk) test the expert report. Their
length prefixes can cross packets and follow complete lines in the
same packet. A partial message stops at FIN, while end of capture
alone produces no packet-level finding.

## Generate another recording

Run `make -f tests/differential/git/Makefile live` with Git, Bash, Omega,
libpcap, iproute2, jq and Linux user and network namespaces available.
The [recipe](Makefile) creates a private loopback, fresh home, empty
repository, one synthetic commit and a tag. A Git daemon offers only
that repository at 127.0.0.1 port 19418. The two clients use protocol
v2 with `ls-remote` and a bare clone. The test compares the clone's
HEAD to the original and checks the capture counters. The output
directory also contains Git's packet trace.

The checked fixture was generated with Git 2.56.1, the same private
namespace and the [bounded capture tool](../../../tools/capture/).
It contains 84 packets with zero reported drops. No repository checkout,
user configuration, credentials or ambient traffic entered the lab.
Git versions, negotiated capabilities and TCP segmentation may change
the frame count of a live run. Use the [inspector guide](../../../tools/inspect/guides/git.md)
to inspect your own result.
