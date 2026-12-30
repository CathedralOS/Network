# Network

Reusable networking protocols and offline packet analysis in Omega.

Applications can use a protocol client with a permitted transport. A capture
reader supplies observed bytes to the same wire decoders. A deterministic
test supplies all inputs directly. The decoders need no network access.

See the [architecture and delivery plan](docs/architecture.md). This is a
development project. The roadmap describes intended coverage, not a claim of
production readiness.
