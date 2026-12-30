# These captures use small decimal microsecond timestamps with epoch offset zero.
if .time.resolution != 6 or .time.offset_seconds != "0" then error("timestamp") else . end |
{
  packet,
  nanoseconds: ((.time.ticks | tonumber) * 1000),
  original,
  captured,
  fields: (reduce .fields[] as $f ({}; .[$f.name] += [$f.value]))
}
