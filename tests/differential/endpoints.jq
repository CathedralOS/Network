# Both fixtures have exactly two IPv4 endpoints and one conversation.
def ip: reduce (split(".")[]|tonumber) as $octet (0; . * 256 + $octet);
def expected:
  $endpoints | split("\n") |
  map([scan("[^[:space:]]+")] |
      select(length == 8 and (.[0]|test("^[0-9.]+$"))) |
      [(.[0]|ip), (.[1]|tonumber), (.[4:][]|tonumber)]) | sort;
def observed:
  [.[] | select(.kind=="endpoint") |
      [(.ip_low|tonumber), .port, .sent.packets, (.sent.original|tonumber),
       .received.packets, (.received.original|tonumber)]] | sort;
(.[-1].endpoints == 2) and (.[-1].conversations == 1) and
(.[-1].limited_packets == 0) and (.[-1].skipped_packets == 0) and
((expected|length) == 2) and (expected == observed)
