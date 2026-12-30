# Streaming inspection benchmark

Run from the Network root on Linux x86-64 with Omega, GNU Make, Bash and GNU coreutils.

```sh
make -f benchmarks/capture/Makefile check large
```

The **check** target generates two local files over 2 MiB, verifies a final matching frame in each format and confirms that a truncated last block returns status 5. The **large** target pipes over 4 GiB per format directly from the synthetic generator to the inspector. No multi-gigabyte file is created. Both producer and consumer exit codes are checked.

The time printed by Bash measures each complete pipeline including generation, pipe I/O, filtering, dissection and JSON export. This is a throughput test of scanning over large records with one matching field. It does not estimate the cost of full protocol decoding or printing every packet. For a rough GiB/s measurement divide four by elapsed seconds for each pipeline.

Each input contains 32 or 65,536 records of 65,536 bytes followed by an Ethernet frame with experimental EtherType 0x88b5. The generator intentionally chooses large records with unsupported payloads. The inspector should export exactly the last packet for each input, which tests the absolute packet number and offset independently of the rolling window. In PCAP the final frame begins after the 24-byte header, prior records and a 16-byte record header. In PCAPNG the file prefix is 72 bytes and the Enhanced Packet Block header is 28 bytes. Both timings and the second format's signed offset survive the scan.

See [small.jsonl](small.jsonl) and [large.jsonl](large.jsonl) for the expected output.

## Independent reader comparison

With GNU time and Wireshark 4.4.19 on Linux, run
`make -f benchmarks/capture/Makefile compare`. Each reader consumes a
separate pipe with the same generated records. TShark runs with name
resolution off, displays only the selected EtherType and projects
frame number, timestamp and EtherType. The check fails if either reader
loses the final record or reports an unexpected timestamp. Inspect also
checks absolute offset and capture metadata against the JSON fixture.

GNU time reports elapsed, user and system seconds and maximum resident
set size in KiB for each reader, including startup and pipe stalls.
Producer memory and CPU are excluded. The raw results are in
`build/{inspect,tshark}-{P,N}.time`. The first comparison ran on a
shared Linux x86-64 worker with other builds in progress.

| Container | Reader | Wall s | User s | System s | Peak KiB |
| --- | --- | ---: | ---: | ---: | ---: |
| PCAP | inspect | 4.64 | 0.04 | 0.67 | 2440 |
| PCAP | tshark | 3.06 | 0.50 | 0.35 | 152284 |
| PCAPNG | inspect | 2.78 | 0.03 | 0.57 | 2440 |
| PCAPNG | tshark | 7.34 | 0.62 | 1.19 | 152148 |

These single runs check bounded ingestion with one matched frame.
The output formats, built-in dissectors and startup costs differ.
Wall times on shared infrastructure varied even between the two formats.
Use repeated runs on an idle machine for performance comparisons.

The **check** target also streams a SYN followed by 32 synthetic TCP
segments in decreasing sequence order through `--follow 1 --raw-a`.
Each segment contains 32 KiB of one repeated byte. The sequence wraps
through zero and FIN arrives before the gaps close. An independent
comparison checks every byte of the resulting 1 MiB export. A second
case exceeds the limit by one segment and requires status 4 with empty
standard output.

The `f` generator covers the conversation limit with 4097 distinct
synthetic TCP opening tuples and 4096 reverse-order closures on the same
sender. The check expects one excluded tuple, complete directional
accounting for the shared service endpoint and successful follow of
conversation 4096. Selecting the excluded conversation must return
exit 4 and no data.

The same multi-window fixtures pass through `--capture` unchanged, then
through a filtered binary pipe to a second inspector. The filtered pipe
must contain exactly the final sentinel in each format.
