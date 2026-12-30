# Streaming inspection benchmark

Run from the Network root on Linux x86-64 with Omega, GNU Make, Bash and GNU coreutils.

```sh
make -f benchmarks/capture/Makefile check large
```

The **check** target generates two local files over 2 MiB, verifies a final matching frame in each format and confirms that a truncated last block returns status 5. The **large** target pipes over 4 GiB per format directly from the synthetic generator to the inspector. No multi-gigabyte file is created. Both producer and consumer exit codes are checked.

The time printed by Bash measures each complete pipeline including generation, pipe I/O, filtering, dissection and JSON export. This is a throughput test of scanning over large records with one matching field. It does not estimate the cost of full protocol decoding or printing every packet. For a rough GiB/s measurement divide four by elapsed seconds for each pipeline.

Each input contains 32 or 65,536 records of 65,536 bytes followed by an Ethernet frame with experimental EtherType 0x88b5. The generator intentionally chooses large records with unsupported payloads. The inspector should export exactly the last packet for each input, which tests the absolute packet number and offset independently of the rolling window. In PCAP the final frame begins after the 24-byte header, prior records and a 16-byte record header. In PCAPNG the file prefix is 72 bytes and the Enhanced Packet Block header is 28 bytes. Both timings and the second format's signed offset survive the scan.

See [small.jsonl](small.jsonl) and [large.jsonl](large.jsonl) for the expected output.
