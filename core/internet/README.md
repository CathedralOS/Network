# Internet wire primitives

Import the network_internet package by path. The byte operations read and
write big-endian 16-, 32- and 48-bit words. Prove the full field fits before
calling them. The preconditions use subtraction so offsets near the end
of the integer range do not wrap.

The checksum module implements the RFC 1071 folded one's-complement sum.
Pass a zero seed for a plain message, or the matching pseudoheader sum for
UDP and TCP. Complement the sum once when encoding. A received message
including the checksum should sum to 0xffff. An odd final byte is the
high byte of a word padded with zero. When composing chunks, every chunk
before the last must have even length.

Run `omega build --compare-tests --build-dir build/internet core/internet/build.omg`
from the repository root. Coverage includes RFC 1071 section 3, odd tails,
end-around carry, and unaligned fields.
