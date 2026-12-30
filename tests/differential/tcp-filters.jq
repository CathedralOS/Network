[.[] | select(.scope == "tcp")]
| length == 63
  and (unique_by(.name) | length) == 63
  and all(.[]; .tsv == true)
  and any(.[]; .name == "tcp.analysis.ack_rtt" and .type == "duration_seconds" and .values == false)
  and (
    [.[] | select(.name | startswith("tcp.analysis.keep_alive")) | {key: .name, value: [.type, .values]}]
    | from_entries
  ) == {
    "tcp.analysis.keep_alive": ["flag", true],
    "tcp.analysis.keep_alive_ack": ["flag", true],
    "tcp.analysis.keep_alive_candidates": ["unsigned", true],
    "tcp.analysis.keep_alive_frame": ["unsigned", true],
    "tcp.analysis.keep_alive_delay": ["duration_seconds", false],
    "tcp.analysis.keep_alive_delay_ticks": ["unsigned", true]
  }
