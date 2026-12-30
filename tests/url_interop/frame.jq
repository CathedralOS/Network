# Exact byte counts preserve embedded NULs, tabs, newlines and non-ASCII input.
def size: utf8bytelength |
  if . > 8192 then error("fixture length exceeds harness capacity")
  else ("0000" + tostring)[-4:] end;
.mode + (.base|size) + (.input|size) + .base + .input
