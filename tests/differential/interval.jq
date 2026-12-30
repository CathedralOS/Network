# IO statistics uses intervals measured from the first observed timestamp.
# Preserve leading empty intervals by matching on interval start.
def columns:
  [split("\n")[] |
    capture("^\\| +(?<start>[0-9]+(?:\\.0+)?) +<>[^|]+\\| +(?<frames>[0-9]+) +\\| +(?<bytes>[0-9]+) +\\| +(?<matched>[0-9]+) +\\| +(?<matched_bytes>[0-9]+) +\\|") |
    [.start,.frames,.bytes,.matched,.matched_bytes] | map(tonumber)];

def selected($p;$b):
  [ .[] | select(.[$p]>0) | [.[0], .[$p], .[$b]] ];

def intervals:
  [ .[] | select(.kind=="interval") |
    [((.index|tonumber)*(.seconds|tonumber)), .packets, (.original|tonumber)] ];

def valid($num):
  .[-1].kind=="interval_summary" and .[-1].scanned==9 and
  .[-1].packets==$num and .[-1].omitted==0 and .[-1].late==0 and
  .[-1].untimed==0 and .[-1].saturated==false and
  all(.[] | select(.kind=="interval");
    .origin=="1000000" and .resolution==6 and .late==false and
    .captured==.original and .truncated==0);

($reference|columns) as $bins |
($bins|length)==3 and valid(9) and ($filtered|valid(4)) and
intervals==($bins|selected(1;2)) and ($filtered|intervals)==($bins|selected(3;4))
