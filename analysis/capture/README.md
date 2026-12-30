# Recording formats

The [input cursor](../../tools/inspect/input.omg) selects a reader from the
file magic. Both [PCAP](pcap/pcap.omg) and [PCAPNG](pcapng/pcapng.omg)
return the same [record](pcap/record.omg). Check the status before using
an offset. A PCAPNG metadata block can change the next packet's interface
or timestamp interpretation.

For writing see [PCAP](pcap/) or the [PCAPNG writer](pcapng/writer.omg).
The [collection tool](../../tools/capture/) owns the live handle.
