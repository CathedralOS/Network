def scope:
  if .source != "urltestdata" then "domain"
  elif .protocol == "http:" or .protocol == "https:" then "web"
  elif .protocol != null then "other"
  elif (.input | test("^https?:"; "i")) then "web"
  elif (.base | test("^https?://"; "i")) and (.input|test("^[A-Za-z][A-Za-z0-9+.-]*:")|not) then "web"
  else "other" end;
def compare:
  if .observed != null and .expected == null then "accepted_invalid"
  elif .observed != null and (.observed != .expected or (.origin != null and .origin != .observed_origin)) then "different"
  elif .scope == "other" then "out_of_scope"
  elif .expected == null then "reject_both"
  elif .observed == null then "stricter"
  else "same" end;
($output|split("\n")|.[0:-1]) as $lines |
if ($lines|length) != length then error("row count mismatch") else
  to_entries[] | $lines[.key] as $row | .value |
  .scope = scope |
  if ($row|startswith("+")) then
    if .mode == "D" then .observed = $row[1:]
    else ($row[1:] | split("\t")) as $parts |
      if ($parts|length) != 2 or ($parts[1]|startswith("/")|not) then error("bad origin and path split") end |
      .observed_origin = $parts[0] | .observed = ($parts|join(""))
    end
  elif (["INVALID","UNSUPPORTED","LIMIT","BASE"]|index($row)) != null then .observed = null | .refusal = $row
  else error("invalid harness row") end |
  .result = compare
end
