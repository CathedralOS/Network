# Dedicated fixtures have one scope, no VLANs and small epoch timestamps.
# Compute exact microseconds from TShark strings and preserve capture order.
def ticks: sub("\\.";"") | tonumber / 1000;
def endpoint($ip;$port):
  (reduce ($ip|split(".")[]|tonumber) as $n (0; . * 256 + $n)) as $v |
  {ip_low:($v|tostring), port:($port|tonumber)};
def frames:
  [$reference[0][]._source.layers |
   {stream:((.["tcp.stream"] // .["udp.stream"])[0]|tonumber),
    packet:(.["frame.number"][0]|tonumber), ticks:(.["frame.time_epoch"][0]|ticks),
    original:(.["frame.len"][0]|tonumber), captured:(.["frame.cap_len"][0]|tonumber),
    src:endpoint(.["ip.src"][0];(.["tcp.srcport"] // .["udp.srcport"])[0]),
    dst:endpoint(.["ip.dst"][0];(.["tcp.dstport"] // .["udp.dstport"])[0]),
    rtt:(.["tcp.analysis.initial_rtt"][0] | if . == null then null else ticks end)}]
   | group_by(.stream) | sort_by(.[0].packet);
def side($addr):
  [.[]|select(.src==$addr)] |
  $addr + {packets:length,captured:(map(.captured)|add // 0),original:(map(.original)|add // 0),
           truncated:([.[]|select(.captured < .original)]|length)};
def expected:
  (map(.ticks)|min) as $lo | (map(.ticks)|max) as $hi |
  {stream:.[0].stream,first:.[0].packet,last:.[-1].packet,a:side(.[0].src),b:side(.[0].dst),
   timed_packets:length,untimed_packets:0,
   time:{resolution:6, offset_seconds:"0", earliest_ticks:($lo|tostring),latest_ticks:($hi|tostring),
         span_ticks:(($hi-$lo)|tostring),regressions:0},
   rtt:([.[].rtt | select(.!=null) | tostring] | first)};
def observed:
  {stream,first,last,a:(.a|del(.ip_high,.payload)),b:(.b|del(.ip_high,.payload)),
   timed_packets,untimed_packets,time,rtt:.tcp.initial_rtt_ticks};

frames as $groups |
(.[-1].conversations == ($groups|length) and .[-1].skipped_packets == 0 and .[-1].limited_packets == 0) and
([.[]|select(.kind=="conversation")|observed] == ($groups|map(expected))) and
all(.[]|select(.kind=="conversation");
  .first_match==.first and .last_match==.last and .matched_packets==(.a.packets+.b.packets)) and
($filtered|length==2) and ($filtered[-1].conversations==1 and $filtered[-1].matched_packets==1 and
  $filtered[-1].tracked_conversations==($groups|length)) and
($filtered[0].first_match==2 and $filtered[0].last_match==2 and $filtered[0].matched_packets==1) and
(($filtered[0]|observed) == ($groups[]|select(any(.[];.packet==2))|expected)) and
(if .[0].tcp.opening == "complete" then
 .[0].tcp.syn_packet==1 and .[0].tcp.syn_ack_packet==2 and .[0].tcp.ack_packet==3 and
 .[0].tcp.fin_a and .[0].tcp.fin_b and (.[0].tcp.reset|not) else true end)
