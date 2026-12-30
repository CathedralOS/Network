.[-1] as $summary |
.[:-1] as $events |
($events | map(.packet)) == $repeats and
all($events[];
  .findings == [{"name":"tcp.spurious_retransmission","severity":"warning"}] and
  .["tcp.analysis.repeat_ack_frame"] == (.packet - 1) and
  .["tcp.analysis.repeated_bytes"] == 32768 and
  .["tcp.analysis.repeat_ack_delay"] == "0.001000000") and
($summary |
  .segments == ($blocks * 2 + 3 + ($repeats | length)) and
  .matching == .segments and .conversations == 1 and .pending == 0 and
  .timed_acks == ($blocks + 2) and .acknowledged == .timed_acks and
  .ambiguous == 0 and .untracked == 0 and .invalid == 0 and
  .coverage_unknown == 0 and .coverage_limit == 0 and
  .warnings == ($repeats | length) and .notes == 0 and
  .omitted_findings == 0 and .selected == .warnings and
  .new_bytes == ($blocks * 32768 | tostring) and
  .repeated_bytes == (.warnings * 32768 | tostring))
