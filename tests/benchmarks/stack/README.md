# High-BDP userspace stack benchmark

Measures two production userspace TCP/IP workloads inside an OS-paged workspace
under a 3 MiB process stack:

1. **16 MiB High-BDP TCP stream** across two `ScalableEndpoint` instances with
   caller-sized 256 KiB TX/RX rings, RFC 7323 Window Scaling (shift 3),
   RFC 9438 CUBIC congestion control, RFC 3168 ECN, GSO-style 16-segment
   `poll_batch` emission, and full RFC 1071 TCP checksum encoding + verification.
2. **20,000-SYN stateless flood** against a 128-slot `ScalablePool` wildcard
   listener (`0.0.0.0:443`) verifying RFC 4987 SipHash-2-4 SYN cookie issuance
   with zero half-open slot allocation.

```sh
omega build --build-dir build/benchmarks/stack tests/benchmarks/stack/build.omg
(ulimit -s 3072; timeout 15 build/benchmarks/stack/stack_bench)
```
