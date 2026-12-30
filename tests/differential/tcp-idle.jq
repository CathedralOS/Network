if $trial == "wrapped" then
  [.[] | select(.keep_alive)] as $probes |
  [.[] | select(.keep_alive_ack)] as $acks |
  ($probes|length) == 3 and ($acks|length) == 3 and
  all($probes[]; .seq == 4294967295) and
  all($acks[];
    .ack == 0 and .keep_alive_frame == .packet - 1 and
    (.keep_alive_delay_ticks|tonumber) > 0)
elif $trial == "disputed" then
  [.[] | select(.kind == "tcp_expert")] as $rows |
  ($rows|length) == 1 and
  ($rows[0] |
    .findings == [{"name":"tcp.keep_alive_ack","severity":"note"}] and
    ."tcp.analysis.keep_alive_candidates" == 2 and
    (has("tcp.analysis.keep_alive_frame")|not) and
    (has("tcp.analysis.keep_alive_delay")|not))
else false end
