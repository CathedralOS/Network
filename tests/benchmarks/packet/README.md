# DNS answer and packet inspection benchmark

Run `make bench` on Linux x86-64. Repeat on an idle host with the same Omega
revision to compare changes. The native program prints a monotonic tick rate
and elapsed ticks for 20,000 iterations each. Divide elapsed ticks by the rate
for seconds, then divide by iterations for seconds per operation.

The first workload validates a single compressed A answer in a 46-byte DNS
payload. The second dissects its 88-byte Ethernet frame into 25 numeric
fields including IP and UDP checksums. Both verify all expected TTLs and the
address result before reporting success. The input is fixed and cache-hot.
The measurement excludes file I/O, socket I/O, capture indexing, JSON output
and startup. It is a regression workload, not a link throughput measurement.

Five runs on the shared Linux x86-64 development host using Omega f0013bcf
gave a median of 6,742,847 ns for the DNS pass and 14,497,395 ns for the
packet pass (roughly 337 and 725 ns per call). Individual packet passes
ranged from 12.05 to 24.85 ms. Treat the spread as host variability and
rerun before using these figures for a performance decision.
