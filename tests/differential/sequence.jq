# The selected TCP fixtures have microsecond resolution and small values.
def reference_rows:
  [$reference[0][]._source.layers |
   {packet:(.["frame.number"][0]|tonumber), seq:(.["tcp.seq_raw"][0]|tonumber),
    next:(.["tcp.nxtseq"][0]|tonumber), ack:(.["tcp.ack_raw"][0]|tonumber),
    window:(.["tcp.window_size_value"][0]|tonumber), length:(.["tcp.len"][0]|tonumber),
    ahead:(.["tcp.analysis.lost_segment"]!=null),
    acks_packet:((.["tcp.analysis.acks_frame"][0] // "0")|tonumber),
    rtt:(.["tcp.analysis.ack_rtt"][0] | if . == null then null else (sub("\\.";"") | tonumber / 1000) end)}];
def observed_rows:
  [.[] | select(.kind=="tcp_sequence") |
   {packet,seq,next,ack,window,length:.declared_payload,ahead:(.position=="ahead"),acks_packet,
    rtt:(if .ack_rtt_ticks==null then null else (.ack_rtt_ticks|tonumber) end)}];

reference_rows as $expected |
(length>1) and (.[-1].kind=="tcp_sequence_summary") and
(.[-1].packets==($expected|length)) and
(.[-1].samples==([$expected[]|select(.rtt!=null)]|length)) and
(.[-1].ahead==([$expected[]|select(.ahead)]|length)) and
(all(.[:-1][]; .kind=="tcp_sequence" and .first==$first and .captured_payload==.declared_payload and
     (if .ack_rtt_ticks==null then .timing=="none" else .resolution==6 and .timing=="measured" end))) and
(observed_rows==$expected)
