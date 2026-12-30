# Normalize TShark's hexadecimal fields and dotted addresses to unsigned integers.
def number:
  if . == "" then null
  elif startswith("0x") then
    reduce (.[2:] | ascii_downcase | split("")[]) as $n
      (0; . * 16 + ("0123456789abcdef" | index($n) // error("bad hex")))
  elif contains(".") then
    reduce (split(".")[] | tonumber) as $b (0; . * 256 + $b)
  else tonumber end;
split(",") |
if length != 27 then error("field count") else . end |
.[1] |= (sub("\\."; "") | tonumber) |
map(if type == "string" then number else . end)
