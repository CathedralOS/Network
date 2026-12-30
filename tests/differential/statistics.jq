# Compare the hierarchy on the common vocabulary. TShark omits link versions,
# IPv6 extension headers and DNS subfields in -z io,phs. Its "data" leaves
# and internal diagnostic nodes have no counterpart here.
def paths:
    reduce (split("\n")[] | capture("^(?<spaces> *)(?<name>[^ ]+) +frames:(?<n>[0-9]+) +bytes:(?<b>[0-9]+)")) as $row
      ({stack:[], rows:[]};
        .stack = (.stack[:($row.spaces|length)/2]+[$row.name]) |
        if $row.name == "data" or ($row.name | startswith("_ws.")) then .
        else .rows += [{path:.stack, packets:($row.n|tonumber), original:($row.b|tonumber)}] end)
    | .rows | sort_by(.path);

def observed:
    reduce (.[] | select(.kind=="protocol_stats")) as $p
      ({stack:[[]], rows:[]};
        .stack[$p.id] = (.stack[$p.parent] +
            (if $p.name == "frame" or $p.name == "ndp" or $p.name == "icmp.quote" or ($p.name|startswith("ipv6.") or startswith("dns.")) then []
             else [({"ethernet":"eth","ipv4":"ip","loop":"null","sll2":"sll"}[$p.name] // $p.name)] end)) |
        if .stack[$p.id] == .stack[$p.parent] or $p.span_bytes == "0" then .
        else .rows += [{path:.stack[$p.id], packets:$p.packets, original:($p.original|tonumber)}] end)
    | .rows | group_by(.path) | map({path:.[0].path, packets:(map(.packets)|add), original:(map(.original)|add)});

def agrees($frames):
  .packets == ($frames|length)
  and (.captured|tonumber) == (($frames | map(.captured) | add) // 0)
  and (.original|tonumber) == (($frames | map(.original) | add) // 0)
  and .truncated == ([$frames[] | select(.captured < .original)] | length)
  and .minimum == ($frames|map(.original)|min)
  and .maximum == ($frames|map(.original)|max);

. as $all |
[.[]|select(.kind=="size_stats")] as $bins |
($all[0] | .kind == "capture_stats" and agrees($frames) and .scanned == .packets
  and .omitted_layers == 0 and .omitted_interface_packets == 0 and .missing_trees == 0
  and .bad_checksum == ([$frames[].fields | select(.["ipv4.checksum_valid"] == ["0"]
    or .["udp.checksum_status"] == ["3"] or .["tcp.checksum_status"] == ["3"] or .["icmp.checksum_status"] == ["3"])]|length))
and ([$bins[].lower] == [0,20,40,80,160,320,640,1280,2560,5120])
and all($bins[]; . as $b | agrees([$frames[]|select(.original >= $b.lower and .original <= ($b.upper // 4294967295))]))
and (([.[]|select(.kind=="interface_stats")|.packets]|add) == ($frames|length))
and (observed == ($phs | paths))
